import Foundation
import Testing
@testable import GateCore

/// Item 2a at the server: while locked, a request for a key is refused with `locked` (423) and the value never goes
/// anywhere; once unlocked the same gate serves again, no restart.
@Suite(.serialized) struct LockedServerTests {
    let secret = "sk-test-" + String(repeating: "l", count: 24)

    @Test func aLockedGateRefusesAndServesAgainAfterTheUnlock() async throws {
        var g = Grant(name: "LOCK_KEY", value: secret, hosts: ["lock.example.test"])
        g.header = "Authorization"; g.format = "Bearer {value}"
        let gate = try Gate(grants: [g])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        s.testUpstream = "http://127.0.0.1:9/{host}"
        let port = try await s.start()
        let h = try #require(gate.placeholder(for: "LOCK_KEY"))
        let req = "GET /lock.example.test/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\n\r\n"
        let send = ApprovalServerTests().send
        s.locked = true
        let r = send(port, req, "")
        #expect(r.hasPrefix("HTTP/1.1 423"), "\(r.prefix(40))")
        #expect(r.lowercased().contains("sti-refusal: locked"))
        #expect(!r.contains(secret))
        s.locked = false
        let r2 = send(port, req, "")
        #expect(!r2.hasPrefix("HTTP/1.1 423") && !r2.lowercased().contains("sti-refusal: locked"), "\(r2.prefix(60))")
        withExtendedLifetime(s) {}   // `_ = s` does not keep the server alive in an optimised build
    }
}
