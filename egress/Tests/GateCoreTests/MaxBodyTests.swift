import Foundation
import Network
import Testing
@testable import GateCore

/// Stand-in 6 and C23 (item 3): max_body is the body alone, refused from Content-Length before the body is read, and
/// the gate serves its manifest at /.well-known/stand-in. A real Server on an ephemeral loopback port.
@Suite(.serialized) struct MaxBodyTests {
    let secret = "sk-test-" + String(repeating: "m", count: 24)

    func start(relay: [RelayConsumer]? = nil) async throws -> (Server, Int) {
        let gate = try Gate(grants: [Grant(name: "GITHUB_TOKEN", value: secret, hosts: ["api.example.test"])])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: relay, audit: Audit(url: nil))
        s.reportRejections = false
        return (s, try await s.start())
    }

    /// Sends `head` and then `body` (if any) on a plain socket; the first status line back, or nil on a timeout.
    func exchange(_ port: Int, head: String, body: Data = Data(), timeout: TimeInterval = 5) -> (String?, Data) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var tv = timeval(tv_sec: Int(timeout), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        let all = Data(head.utf8) + body
        _ = all.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        // Done sending, as a client is: a gate that drains an upload after a 413 then closes at once.
        shutdown(fd, SHUT_WR)
        var out = Data(), buf = [UInt8](repeating: 0, count: 65536)
        while true { let n = recv(fd, &buf, buf.count, 0); if n <= 0 { break }; out.append(contentsOf: buf[0..<n]) }
        let text = String(decoding: out, as: UTF8.self)
        return (text.components(separatedBy: "\r\n").first.flatMap { $0.isEmpty ? nil : $0 }, out)
    }

    @Test func aBodyOfExactlyMaxBodyIsDecidedNotRefused() async throws {
        let (s, port) = try await start()
        let body = Data(repeating: 0x61, count: Server.maxBody)
        // An unbound host: the decision runs (403 host-not-bound) only if the whole body was taken.
        let (status, _) = exchange(port, head: "POST /unbound.example/x HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nContent-Length: \(body.count)\r\n\r\n", body: body)
        #expect(status?.hasPrefix("HTTP/1.1 403") == true, "\(status ?? "no answer")")
        withExtendedLifetime(s) {}   // `_ = s` does not keep the server alive in an optimised build
    }

    @Test func aBodyOverMaxBodyIsRefusedFromItsLengthBeforeAnyOfItIsSent() async throws {
        let (s, port) = try await start()
        let t0 = Date()
        let (status, raw) = exchange(port, head: "POST /api.example.test/x HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nContent-Length: \(Server.maxBody + 1)\r\n\r\n", timeout: 3)
        #expect(status?.hasPrefix("HTTP/1.1 413") == true, "\(status ?? "no answer")")
        #expect(String(decoding: raw, as: UTF8.self).lowercased().contains("sti-refusal: too-large"))
        #expect(Date().timeIntervalSince(t0) < 2)
        withExtendedLifetime(s) {}   // `_ = s` does not keep the server alive in an optimised build
    }

    @Test func theManifestHasMaxBodyHandlesAndNoValue() async throws {
        let (s, port) = try await start()
        let (status, raw) = exchange(port, head: "GET /.well-known/stand-in HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n")
        #expect(status?.hasPrefix("HTTP/1.1 200") == true, "\(status ?? "no answer")")
        let text = String(decoding: raw, as: UTF8.self)
        #expect(!text.contains(secret))
        let json = try #require(text.range(of: "\r\n\r\n").map { Data(text[$0.upperBound...].utf8) })
        let m = try #require(try JSONSerialization.jsonObject(with: json) as? [String: Any])
        #expect(m["stand_in"] as? String == "1.0")
        let max = try #require(m["max_body"] as? Int)
        #expect(max >= 1 << 20 && max <= 64 << 20 && max == Server.maxBody)
        let k = try #require((m["keys"] as? [[String: Any]])?.first)
        #expect((k["handle"] as? String)?.hasPrefix("sti1_GITHUB_TOKEN_") == true)
        #expect(k["base_url"] as? String == "http://127.0.0.1:\(port)/api.example.test")
        for member in ["name", "locations", "site", "actions", "paths", "limits", "approval", "exposure"] { #expect(k[member] != nil, "\(member)") }
        withExtendedLifetime(s) {}   // `_ = s` does not keep the server alive in an optimised build
    }

    @Test func aRelayDoesNotGiveItsManifestAway() async throws {
        let (s, port) = try await start(relay: [])
        let (status, raw) = exchange(port, head: "GET /.well-known/stand-in HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n")
        #expect(status?.hasPrefix("HTTP/1.1 401") == true, "\(status ?? "no answer")")
        #expect(!String(decoding: raw, as: UTF8.self).contains("GITHUB_TOKEN"))
        withExtendedLifetime(s) {}   // `_ = s` does not keep the server alive in an optimised build
    }
}
