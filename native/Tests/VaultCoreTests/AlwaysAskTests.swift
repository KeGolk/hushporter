import Foundation
import Testing
@testable import VaultCore

/// Pass step 2: a key marked "always ask" is outside every pass, and its rules and the mark change only with Touch ID,
/// never while a pass runs.
@Suite struct AlwaysAskTests {
    let tool = "/opt/homebrew/bin/terraform"

    func policy(alwaysAsk: Bool?) -> Policy {
        var p = Policy()
        p.keys["K"] = KeyRule(mode: .ask, programs: [tool])
        p.keys["K"]!.pins = [tool: "cdhash:aa"]
        p.keys["K"]!.alwaysAsk = alwaysAsk
        return p
    }

    @Test func aPassNeverCoversAnAlwaysAskKey() {
        #expect(policy(alwaysAsk: nil).passCovers(key: "K", program: tool, args: [], fingerprint: "cdhash:aa"))   // control
        #expect(policy(alwaysAsk: false).passCovers(key: "K", program: tool, args: [], fingerprint: "cdhash:aa"))
        #expect(!policy(alwaysAsk: true).passCovers(key: "K", program: tool, args: [], fingerprint: "cdhash:aa"))
        // The key still works the way it did: it asks.
        #expect(policy(alwaysAsk: true).decide(key: "K", program: tool, args: [], fingerprint: "cdhash:aa") == .ask)
    }

    @Test func theMarkSurvivesASaveAndAnOldPolicyHasNone() throws {
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        let p = policy(alwaysAsk: true)
        let back = try dec.decode(Policy.self, from: enc.encode(p))
        #expect(back.keys["K"]?.alwaysAsk == true)
        var old = try JSONSerialization.jsonObject(with: enc.encode(policy(alwaysAsk: nil))) as! [String: Any]
        var keys = old["keys"] as! [String: Any]; var k = keys["K"] as! [String: Any]
        k.removeValue(forKey: "alwaysAsk"); keys["K"] = k; old["keys"] = keys
        #expect(try dec.decode(Policy.self, from: JSONSerialization.data(withJSONObject: old)).keys["K"]?.alwaysAsk == nil)
    }

    @Test func narrowingAnOrdinaryKeyNeedsNoTouchIDButAnAlwaysAskKeyAlwaysDoes() {
        for narrow in [["K", "ask"], ["K", "unbind", "curl"], ["K", "pg-temp-role", "reader"]] {
            #expect(!RuleChange.needsTouchID(narrow, alwaysAsk: false), "\(narrow)")   // control
            #expect(RuleChange.needsTouchID(narrow, alwaysAsk: true), "\(narrow)")
        }
        #expect(RuleChange.needsTouchID(["K", "hosts", "api.example.com"], alwaysAsk: false))
        #expect(RuleChange.needsTouchID(["K", "pg-temp-role", "off"], alwaysAsk: false))
    }

    /// The first temporary role narrows; another one in its place can be a stronger one.
    @Test func anotherDatabaseRoleNeedsTouchID() {
        #expect(!RuleChange.needsTouchID(["K", "pg-temp-role", "reader"], alwaysAsk: false, role: nil))
        #expect(!RuleChange.needsTouchID(["K", "pg-temp-role", "reader"], alwaysAsk: false, role: "reader"))
        #expect(RuleChange.needsTouchID(["K", "pg-temp-role", "owner"], alwaysAsk: false, role: "reader"))
        #expect(!RuleChange.needsTouchID(["K", "ask"], alwaysAsk: false, role: "reader"))   // control
    }

    @Test func theMarkChangesOnlyWithTouchIDBothWays() {
        #expect(RuleChange.needsTouchID(["K", "always-ask", "on"], alwaysAsk: false))
        #expect(RuleChange.needsTouchID(["K", "always-ask", "off"], alwaysAsk: true))
    }

    @Test func theMarkDoesNotMoveWhileAPassRuns() {
        #expect(RuleChange.alwaysAskRefusal(pass: .running(pass: "3f9c0a7e51d2b864", span: .hour, until: 0, writes: false, used: 0, writesUsed: 0)) != nil)
        #expect(RuleChange.alwaysAskRefusal(pass: PassAnswer.none) == nil)
        #expect(RuleChange.alwaysAskRefusal(pass: nil) == nil)
    }
}

/// Stand-in 4cfb863 in Hushporter: the gate refuses "always ask" on a grant that never shows a card, so the grant
/// line carries the mark only when the gate asks for that key. A key that asks only through `run` keeps its mark in
/// the policy (the broker honours it) and its gate grant starts as before. The card never offers to remember an
/// answer for a marked key, since the gate would not keep it.
@Suite struct AlwaysAskAtTheGateTests {
    func line(approve: Bool?, ops: [ApiOp]? = nil, alwaysAsk: Bool? = true) throws -> [String: Any] {
        var p = Policy()
        var r = KeyRule(mode: .ask, programs: [])
        r.hosts = ["api.example.test"]
        r.alwaysAsk = alwaysAsk
        var g = GateRule()
        g.approve = approve
        g.operations = ops
        r.gate = g
        p.keys["K"] = r
        let text = try GateGrants.build(p, values: [("K", "sk-test-" + String(repeating: "q", count: 24))])
        return try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    @Test func theMarkGoesToTheGateOnlyWhenTheGateAsks() throws {
        #expect(try line(approve: true)["alwaysAsk"] as? Bool == true)
        #expect(try line(approve: nil, ops: [ApiOp(method: "POST", path: "/v1/charges", policy: "ask")])["alwaysAsk"] as? Bool == true)
        #expect(try line(approve: nil)["alwaysAsk"] == nil)
        #expect(try line(approve: false)["alwaysAsk"] == nil)
        #expect(try line(approve: nil, ops: [ApiOp(method: "GET", path: "/v1/x", policy: "allow")])["alwaysAsk"] == nil)
        // Control: an unmarked key never carries it.
        #expect(try line(approve: true, alwaysAsk: nil)["alwaysAsk"] == nil)
    }

    @Test func theCardOffersToRememberOnlyAReadOfAnUnmarkedKey() {
        #expect(ApprovalCard.offersRemember(method: "GET", alwaysAsk: false))
        #expect(!ApprovalCard.offersRemember(method: "GET", alwaysAsk: true))
        #expect(!ApprovalCard.offersRemember(method: "HEAD", alwaysAsk: true))
        #expect(!ApprovalCard.offersRemember(method: "POST", alwaysAsk: false))
    }
}
