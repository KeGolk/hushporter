import Foundation
import Network
import Testing
@testable import GateCore

/// 1.0.3: a request whose token mint fails sent nothing upstream, so it spends none of the key's quota (it was
/// charged when the request was decided, before the mint).
@Suite(.serialized) struct MintQuotaTests {
    @Test func aFailedMintGivesItsQuotaBack() async throws {
        var g = Grant(name: "MINT_KEY", value: "ghr_" + String(repeating: "m", count: 30), hosts: ["api.mint.example"])
        g.processor = "oauth_refresh"; g.tokenURL = "https://token.mint.example/oauth/token"; g.clientId = "client"
        g.quota = 2
        let gate = try Gate(grants: [g])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        s.resolve = { _ in ["93.184.215.14"] }
        s.dial = { _, _ in .hostPort(host: "127.0.0.1", port: 1) }   // nothing listens: every connection fails
        let port = try await s.start()
        let h = try #require(gate.placeholder(for: "MINT_KEY"))
        var codes: [String] = []
        for _ in 0..<4 {
            let out = ApprovalServerTests().send(port, "GET /api.mint.example/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\n\r\n")
            codes.append(String(out.prefix(12)))
        }
        #expect(codes == Array(repeating: "HTTP/1.1 502", count: 4), "\(codes)")
        withExtendedLifetime(s) {}
    }
}
