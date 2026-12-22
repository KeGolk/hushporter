import Foundation
import Network
import Testing
@testable import GateCore

/// 1.0.3: a loopback gate answers only requests addressed to itself. A web page that points its own name at 127.0.0.1
/// (DNS rebinding) reaches the gate's port as a same-origin page: its name is in Host, and in Origin when the browser
/// sends one. Neither header can be set by the page itself. So the gate takes origin-form requests whose Host is its
/// own address with its exact port, and refuses any Origin but its own ("null" included), before any decision.
@Suite(.serialized) struct LocalAddressTests {
    let secret = "sk-test-" + String(repeating: "w", count: 24)

    final class Upstream: @unchecked Sendable {
        let listener: NWListener
        private let l = NSLock()
        private var n = 0
        var hits: Int { l.lock(); defer { l.unlock() }; return n }
        var port: Int { Int(listener.port?.rawValue ?? 0) }
        init() throws {
            listener = try NWListener(using: .loopback())
            let ok = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".utf8)
            listener.newConnectionHandler = { [self] c in
                c.start(queue: .global())
                c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, _, _ in
                    self.l.lock(); self.n += 1; self.l.unlock()
                    c.send(content: ok, isComplete: true, completion: .contentProcessed { _ in c.cancel() })
                }
            }
            let ready = DispatchSemaphore(value: 0)
            listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
            listener.start(queue: .global())
            _ = ready.wait(timeout: .now() + 5)
        }
    }

    func start(approveBase: String? = nil) async throws -> (Server, Int, String, Upstream) {
        let up = try Upstream()
        let gate = try Gate(grants: [Grant(name: "SITE_KEY", value: secret, hosts: ["api.example.test"])])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        s.testUpstream = "http://127.0.0.1:\(up.port)/{host}"
        s.approveBase = approveBase
        return (s, try await s.start(), gate.placeholder(for: "SITE_KEY")!, up)
    }

    func send(_ port: Int, _ head: String) -> String {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 30, tv_usec: 0)   // a busy Mac answers late; no test waits for this
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        let all = Data(head.utf8)
        _ = all.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
        var out = Data(), buf = [UInt8](repeating: 0, count: 65536)
        while true { let n = recv(fd, &buf, buf.count, 0); if n <= 0 { break }; out.append(contentsOf: buf[0..<n]) }
        return String(decoding: out, as: UTF8.self)
    }

    /// Stand-in 1.0.3 (7.1, C57): a plain 403 text, with no STI-Refusal, no receipt and no handle.
    func refused(_ r: String) -> Bool {
        r.hasPrefix("HTTP/1.1 403") && !r.lowercased().contains("sti-refusal") && r.lowercased().contains("content-type: text/plain")
    }

    /// With no Origin, a Sec-Fetch-Site that is not same-origin or none is a web page's request too.
    @Test func aCrossSiteFetchWithoutOriginIsRefused() async throws {
        let (s, port, h, up) = try await start()
        for site in ["cross-site", "same-site", "CROSS-SITE", "anything"] {
            let f = send(port, "GET /api.example.test/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nSec-Fetch-Site: \(site)\r\nAuthorization: Bearer \(h)\r\n\r\n")
            #expect(refused(f), "Sec-Fetch-Site \(site): \(f.prefix(60))")
        }
        #expect(up.hits == 0)
        for site in ["same-origin", "none"] {
            let f = send(port, "GET /api.example.test/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nSec-Fetch-Site: \(site)\r\nAuthorization: Bearer \(h)\r\n\r\n")
            #expect(f.hasPrefix("HTTP/1.1 200"), "Sec-Fetch-Site \(site): \(f.prefix(60))")
        }
        let http10 = send(port, "GET /.well-known/stand-in HTTP/1.0\r\n\r\n")
        #expect(refused(http10) && !http10.contains(h), "HTTP/1.0 without Host: \(http10.prefix(60))")
        withExtendedLifetime(s) {}
    }

    /// Stand-in 1.0.3 (7.6, C60): other /.well-known/ paths are 404, the manifest under another method 405 with Allow.
    @Test func wellKnownPathsAndMethods() async throws {
        let (s, port, h, up) = try await start()
        for p in ["/.well-known/other", "/.well-known/stand-in/x", "/.well-known/"] {
            let r = send(port, "GET \(p) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n")
            #expect(r.hasPrefix("HTTP/1.1 404") && !r.contains(h), "\(p): \(r.prefix(60))")
        }
        for m in ["POST", "PUT", "DELETE"] {
            let r = send(port, "\(m) /.well-known/stand-in HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nContent-Length: 0\r\n\r\n")
            #expect(r.hasPrefix("HTTP/1.1 405") && r.lowercased().contains("allow: get") && !r.contains(h), "\(m): \(r.prefix(80))")
        }
        #expect(up.hits == 0)
        withExtendedLifetime(s) {}
    }

    @Test func aForeignHostGetsNoManifestAndNoSwap() async throws {
        let (s, port, h, up) = try await start()
        for host in ["evil.example:\(port)", "evil.example", "127.0.0.1", "127.0.0.1:\(port + 1)", "localhost", "127.0.0.2:\(port)",
                     "0.0.0.0:\(port)", "127.0.0.1:\(port).evil.example", "evil.example:\(port)@127.0.0.1"] {
            let m = send(port, "GET /.well-known/stand-in HTTP/1.1\r\nHost: \(host)\r\n\r\n")
            #expect(refused(m), "manifest with Host \(host): \(m.prefix(60))")
            #expect(!m.contains(h), "the handle went out with Host \(host)")
            let f = send(port, "GET /api.example.test/v1/me HTTP/1.1\r\nHost: \(host)\r\nAuthorization: Bearer \(h)\r\n\r\n")
            #expect(refused(f), "request with Host \(host): \(f.prefix(60))")
        }
        // No Host, and two of them.
        #expect(refused(send(port, "GET /.well-known/stand-in HTTP/1.1\r\n\r\n")))
        #expect(refused(send(port, "GET /.well-known/stand-in HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nHost: evil.example\r\n\r\n")))
        #expect(up.hits == 0, "a refused request reached the upstream")
        withExtendedLifetime(s) {}
    }

    @Test func aForeignOriginIsRefusedEvenWithTheRightHost() async throws {
        let (s, port, h, up) = try await start()
        for origin in ["http://evil.example:\(port)", "null", "https://127.0.0.1:\(port)", "http://127.0.0.1:\(port + 1)", "http://127.0.0.1"] {
            let m = send(port, "GET /.well-known/stand-in HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nOrigin: \(origin)\r\n\r\n")
            #expect(refused(m), "manifest with Origin \(origin): \(m.prefix(60))")
            let f = send(port, "POST /api.example.test/v1/x HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nOrigin: \(origin)\r\nAuthorization: Bearer \(h)\r\nContent-Length: 0\r\n\r\n")
            #expect(refused(f), "request with Origin \(origin): \(f.prefix(60))")
        }
        #expect(up.hits == 0)
        withExtendedLifetime(s) {}
    }

    @Test func theGatesOwnAddressStillWorks() async throws {
        let (s, port, h, up) = try await start()
        for host in ["127.0.0.1:\(port)", "localhost:\(port)", "LOCALHOST:\(port)", "[::1]:\(port)"] {
            let m = send(port, "GET /.well-known/stand-in HTTP/1.1\r\nHost: \(host)\r\n\r\n")
            #expect(m.hasPrefix("HTTP/1.1 200") && m.contains(h), "manifest with Host \(host): \(m.prefix(60))")
        }
        let own = send(port, "GET /.well-known/stand-in HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nOrigin: http://127.0.0.1:\(port)\r\n\r\n")
        #expect(own.hasPrefix("HTTP/1.1 200"), "own Origin: \(own.prefix(60))")
        let f = send(port, "GET /api.example.test/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\n\r\n")
        #expect(f.hasPrefix("HTTP/1.1 200"), "\(f.prefix(60))")
        #expect(up.hits == 1)
        withExtendedLifetime(s) {}
    }

    @Test func onlyOriginFormTargets() async throws {
        let (s, port, h, up) = try await start()
        let r = send(port, "GET http://api.example.test/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\n\r\n")
        #expect(refused(r), "\(r.prefix(60))")
        #expect(up.hits == 0)
        withExtendedLifetime(s) {}
    }

    /// The S2 approval page may be reached by the approve-base the user set (a tunnel to the phone, say): that address
    /// is the gate's own for the page only, never for a key.
    @Test func theApproveBaseIsOwnForTheApprovalPageOnly() async throws {
        let (s, port, h, _) = try await start(approveBase: "https://approve.example.test")
        let page = send(port, "GET /_hushporter/approve/\(String(repeating: "a", count: 64)) HTTP/1.1\r\nHost: approve.example.test\r\nOrigin: https://approve.example.test\r\n\r\n")
        #expect(page.hasPrefix("HTTP/1.1 404"), "the page answered by token, not refused: \(page.prefix(60))")
        let m = send(port, "GET /.well-known/stand-in HTTP/1.1\r\nHost: approve.example.test\r\n\r\n")
        #expect(refused(m) && !m.contains(h))
        withExtendedLifetime(s) {}
    }
}
