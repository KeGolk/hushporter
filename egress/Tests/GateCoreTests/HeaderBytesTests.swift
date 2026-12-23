import Foundation
import Network
import Testing
@testable import GateCore

/// A header is bytes. A value goes out in it as its UTF-8 (SPEC 7.5), and what an upstream sends in one comes back byte for
/// byte, with the values in it marked. Until 1.0.3 a value whose characters all fit in Latin-1 went out as one byte each, and
/// a header that was not UTF-8 came back rewritten, after which one spelling of a value was not found in it.
@Suite(.serialized) struct HeaderBytesTests {
    /// Answers with a header of the bytes it is given, and keeps the request it got.
    final class Upstream: @unchecked Sendable {
        let listener: NWListener, q = DispatchQueue(label: "header-bytes")
        private var kept = Data(), echo = Data()
        var got: Data { q.sync { kept } }
        func answer(_ d: Data) { q.sync { echo = d } }
        init() throws {
            listener = try NWListener(using: .loopback())
            listener.newConnectionHandler = { [weak self, q] c in
                c.start(queue: q)
                c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { d, _, _, _ in
                    guard let self else { return }
                    self.kept = d ?? Data()
                    c.send(content: Data("HTTP/1.1 200 X\r\nX-Echo: ".utf8) + self.echo + Data("\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok".utf8), isComplete: true, completion: .contentProcessed { _ in c.cancel() })
                }
            }
            let ready = DispatchSemaphore(value: 0)
            listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
            listener.start(queue: q)
            _ = ready.wait(timeout: .now() + 5)
        }
        deinit { listener.cancel() }
    }

    func get(_ port: Int, _ handle: String, extra: Data = Data()) -> Data {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var tv = timeval(tv_sec: 30, tv_usec: 0), one: Int32 = 1   // a busy Mac answers late; no test waits for this
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        let req = Data("GET /api.example.test/v HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(handle)\r\n".utf8) + extra + Data("\r\n".utf8)
        _ = req.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        var out = Data(), buf = [UInt8](repeating: 0, count: 65536)
        while true { let n = recv(fd, &buf, buf.count, 0); if n <= 0 { break }; out.append(contentsOf: buf[0..<n]) }
        return out
    }

    @Test func headersAreBytesBothWays() async throws {
        func letters(_ n: Int) -> String { String((0..<n).map { _ in "GHJKMNPQRSTUVWXYZghjkmpqstvwyz".randomElement()! }) }
        for (letter, single) in [("é", 0xE9 as UInt8?), ("€", 0x80), ("š", 0x9A), ("č", nil), ("🔑", nil), ("Ã©", nil)] {
            let a = letters(8), b = letters(20), v = a + letter + b
            var g = Grant(name: "K", value: v, hosts: ["api.example.test"])
            g.headers = ["X-Also": "k={value}"]
            let gate = try Gate(grants: [g]), up = try Upstream()
            let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
            s.reportRejections = false
            s.testUpstream = "http://127.0.0.1:\(up.listener.port!.rawValue)/{host}"
            let port = try await s.start(), handle = try #require(gate.placeholder(for: "K"))
            func has(_ d: Data, _ t: String) -> Bool { d.range(of: Data(t.utf8)) != nil }

            _ = get(port, handle, extra: Data("X-Mine: caf".utf8) + Data([0xE9]) + Data("\r\nX-Text: café\r\n".utf8))
            #expect(has(up.got, "Bearer " + v + "\r\n") && has(up.got, "k=" + v + "\r\n"), "\(letter): not sent as UTF-8")
            #expect(up.got.range(of: Data("caf".utf8) + Data([0xE9, 0x0D])) != nil && has(up.got, "X-Text: café\r\n"), "the caller's own bytes changed")

            var echoes = [Data(v.utf8)]
            if let single { echoes.append(Data(a.utf8) + Data([single]) + Data(b.utf8)) }
            for (k, e) in echoes.enumerated() {
                up.answer(Data("you sent ".utf8) + e)
                let r = get(port, handle)
                #expect(has(r, "X-Echo: ") && has(r, "[secret K]") && !has(r, a) && !has(r, b), "\(letter), answer \(k)")
            }
            // What is no value comes back as it was sent, UTF-8 or not.
            for own in [Data("caf".utf8) + Data([0xE9, 0x80]), Data("café €".utf8)] {
                up.answer(own)
                #expect(get(port, handle).range(of: Data("X-Echo: ".utf8) + own + Data("\r\n".utf8)) != nil)
            }
            _ = s
        }
    }
}
