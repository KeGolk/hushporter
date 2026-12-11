import Foundation
import Testing
@testable import VaultCore

struct MintPolicyTests {
    static let audience = "https://issuer.example.test"
    static let subject = "service@example.test"
    static let url = "https://issuer.example.test/token"
    static let client = "sample-client"

    @Test func policyAndTeamRoundTripCarryClaimsToGate() throws {
        let fields = ["processor": "oauth_jwt_bearer", "tokenURL": Self.url, "clientId": Self.client,
                      "mintAudience": Self.audience, "mintSubject": Self.subject]
        let gate = try JSONDecoder().decode(GateRule.self, from: JSONEncoder().encode(fields))
        var rule = KeyRule()
        rule.hosts = ["api.example.test"]
        rule.gate = gate
        var policy = Policy()
        policy.keys["SAMPLE"] = rule
        let persisted = try JSONDecoder().decode(Policy.self, from: JSONEncoder().encode(policy))
        let shared = try Team.decode(Team.encode(Team.export(persisted, team: "example")))
        let restored = Team.merge(Policy(), shared).0
        // Use only an empty stand-in. No assertion is signed and no credential is needed.
        let encoded = try GateGrants.build(restored, values: [("SAMPLE", "")])
        let line = try #require(try JSONSerialization.jsonObject(with: Data(encoded.utf8)) as? [String: Any])
        #expect(line["mintAudience"] as? String == Self.audience)
        #expect(line["mintSubject"] as? String == Self.subject)
    }

    @Test func oldRulesAndPositionalBodyKeepTheirMeaning() throws {
        var gate = try JSONDecoder().decode(GateRule.self, from: Data(#"{"processor":"oauth_jwt_bearer","clientId":"sample-client","mintBody":"read"}"#.utf8))
        #expect(gate.mintAudience == nil && gate.mintSubject == nil)
        gate.header = "X-Example"
        #expect(gate.setMint(["oauth_jwt_bearer", Self.url, Self.client, "read"]) == nil)
        #expect(gate.processor == "oauth_jwt_bearer" && gate.tokenURL == Self.url)
        #expect(gate.clientId == Self.client && gate.mintBody == "read" && gate.header == "X-Example")
        #expect(gate.mintAudience == nil && gate.mintSubject == nil)
    }

    @Test func optionalClaimsAreIndependentAndReplacementClearsThem() {
        var gate = GateRule()
        let jwt = ["oauth_jwt_bearer", Self.url, Self.client]
        #expect(gate.setMint(jwt + ["--subject", Self.subject]) == nil)
        #expect(gate.mintSubject == Self.subject && gate.mintAudience == nil && gate.mintBody == nil)
        #expect(gate.setMint(jwt + ["--audience", Self.audience]) == nil)
        #expect(gate.mintAudience == Self.audience && gate.mintSubject == nil)
        #expect(gate.setMint(jwt + ["read", "--subject", Self.subject, "--audience", Self.audience + "/issuer"]) == nil)
        #expect(gate.mintBody == "read" && gate.mintAudience == Self.audience + "/issuer" && gate.mintSubject == Self.subject)
        #expect(gate.setMint(["oauth_refresh", Self.url, Self.client]) == nil)
        #expect(gate.mintBody == nil && gate.mintAudience == nil && gate.mintSubject == nil)
        #expect(gate.setMint(jwt + ["--subject"]) == nil)
        #expect(gate.mintBody == "--subject" && gate.mintSubject == nil)
    }

    @Test func invalidOptionsLeaveTheOldRuleIntact() {
        let jwt = ["oauth_jwt_bearer", Self.url, Self.client]
        var gate = GateRule()
        #expect(gate.setMint(jwt + ["--subject", Self.subject]) == nil)
        let before = gate
        let bad = [
            jwt + ["read", "--subject"], jwt + ["--audience", Self.audience, "--audience", Self.audience],
            jwt + ["read", "--typo", "x"], jwt + ["--subject", "two words"], jwt + ["--subject", ""],
            jwt + ["--subject", String(repeating: "s", count: 257)], jwt + ["--subject", "line\nbreak"],
            jwt + ["--audience", "http://issuer.example.test"], jwt + ["--audience", Self.audience + "?q"],
            jwt + ["--audience", Self.audience + "#fragment"], jwt + ["--audience", Self.audience + "/a/../b"],
            jwt + ["--audience", "https://user@issuer.example.test"],
            ["github_app", Self.url, Self.client, "--subject", Self.subject],
        ]
        for args in bad {
            #expect(gate.setMint(args) != nil)
            #expect(gate == before)
        }
    }

    @Test func aGateURLRefusalAlsoRejectsTheAudience() {
        var checked: String?
        let refusal = MintAssertion.refusal(kind: "oauth_jwt_bearer", audience: Self.audience, subject: nil) { url in
            checked = url
            return false
        }
        #expect(checked == Self.audience + "/")
        #expect(refusal != nil)
    }

    @Test func claimChangesNeedApprovalForAnExistingKey() throws {
        let jwt = ["oauth_jwt_bearer", Self.url, Self.client]
        var gate = GateRule()
        #expect(gate.setMint(jwt) == nil)
        var key = KeyRule()
        key.gate = gate
        var local = Policy()
        local.keys["SAMPLE"] = key
        for option in [["--audience", Self.audience], ["--subject", Self.subject]] {
            let args = ["SAMPLE", "mint"] + jwt + option
            #expect(RuleChange.needsTouchID(args, alwaysAsk: false))
            #expect(FullPass.classify(args, before: key, existing: true) == .widen("how and where SAMPLE is sent"))
            var shared = Team.export(local, team: "example")
            #expect(gate.setMint(jwt + option) == nil)
            shared.rules["SAMPLE"]?.gate = gate
            let change = try #require(Team.merge(local, shared).1.first)
            #expect(change.widens)
        }
    }
}
