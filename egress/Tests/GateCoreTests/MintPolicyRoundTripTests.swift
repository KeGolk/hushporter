import Foundation
import Testing
import VaultCore
@testable import GateCore

struct MintPolicyRoundTripTests {
    @Test func theGateDecodesTheBrokerClaims() throws {
        var gateRule = GateRule()
        let audience = "https://issuer.example.test"
        let subject = "service@example.test"
        #expect(gateRule.setMint(["oauth_jwt_bearer", audience + "/token", "client", "--audience", audience, "--subject", subject]) == nil)
        var policy = Policy()
        var key = KeyRule(hosts: ["api.example.test"])
        key.gate = gateRule
        policy.keys["SAMPLE"] = key
        let lines = try GateGrants.build(policy, values: [("SAMPLE", "")])
        let grant = try JSONDecoder().decode(Grant.self, from: Data(lines.utf8))
        #expect(grant.mintAudience == audience)
        #expect(grant.mintSubject == subject)
        // An empty stand-in fails the independent RSA intake check. No live signing key is needed.
        #expect(Gate.mintRefusal(grant) == "the value is an RSA private key of at least 2048 bits")
    }
}
