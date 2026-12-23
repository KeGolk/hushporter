import Foundation
import Network
import Testing
@testable import GateCore

/// Stand-in 8 at the server: a request that needs approval, on a gate with no approver and no notification channel,
/// is refused at once with a plain reason, never held until a timeout, and spends nothing. A real Server on an
/// ephemeral loopback port; nothing is forwarded.
@Suite(.serialized) struct ApprovalServerTests {
    let secret = "sk-test-" + String(repeating: "q", count: 24)

    func start(_ edit: (inout Grant) -> Void) async throws -> (Server, Int, String) {
        var g = Grant(name: "PAY_KEY", value: secret, hosts: ["pay.example.test"])
        g.header = "Authorization"; g.format = "Bearer {value}"
        edit(&g)
        let gate = try Gate(grants: [g])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        // A test upstream skips the address check (S27) for the made-up host; nothing reaches it here.
        s.testUpstream = "http://127.0.0.1:9/{host}"
        return (s, try await s.start(), gate.placeholder(for: "PAY_KEY")!)
    }

    func send(_ port: Int, _ head: String, body: String = "") -> String {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var tv = timeval(tv_sec: 30, tv_usec: 0)   // a busy Mac answers late; no test waits for this
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        let all = Data((head + body).utf8)
        _ = all.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
        shutdown(fd, SHUT_WR)
        var out = Data(), buf = [UInt8](repeating: 0, count: 65536)
        while true { let n = recv(fd, &buf, buf.count, 0); if n <= 0 { break }; out.append(contentsOf: buf[0..<n]) }
        return String(decoding: out, as: UTF8.self)
    }

    @Test(arguments: ["each", "writes"])
    func withNoApproverAHeldRequestIsRefusedAtOnce(_ mode: String) async throws {
        let (s, port, h) = try await start { if mode == "each" { $0.approve = true } else { $0.approveWrites = true }; $0.quota = 1 }
        for _ in 0..<2 {
            let t0 = Date()
            let r = send(port, "POST /pay.example.test/v1/charges HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\nContent-Length: 2\r\n\r\n", body: "{}")
            #expect(Date().timeIntervalSince(t0) < 20, "it waited")   // a card would wait a minute or more
            #expect(r.hasPrefix("HTTP/1.1 403"), "\(r.prefix(40))")
            #expect(r.lowercased().contains("sti-refusal: approval-denied"), "\(r.replacingOccurrences(of: "\r\n", with: " | ").prefix(400))")
            #expect(r.contains("needs approval and no notification channel is set"))
            // The second try is refused the same way, not for a spent quota of 1.
            #expect(!r.lowercased().contains("sti-refusal: quota"))
        }
        #expect(!send(port, "POST /pay.example.test/v1/x HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\nContent-Length: 1\r\n\r\n", body: "1").contains(secret))
        withExtendedLifetime(s) {}   // `_ = s` does not keep the server alive in an optimised build
    }
}
