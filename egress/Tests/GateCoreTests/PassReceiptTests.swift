import Foundation
import Testing
import VaultCore
@testable import GateCore

/// Pass step 2 at the gate (docs/specs/pass-design.md, SPEC 8.2 and 9): an approval the Mac's use pass gave carries
/// the pass id into the receipt, and every refusal is handed to the broker as a framed line so three end the pass.
@Suite(.serialized) struct PassReceiptTests {
    static let pass = "3f9c0a7e51d2b864"
    let secret = "sk-test-" + String(repeating: "p", count: 24)
    let path = FileManager.default.temporaryDirectory.appendingPathComponent("pass-receipts-\(UUID().uuidString).jsonl").path

    @Test func anUnsignedApprovalCarriesAWellFormedPassId() async {
        let s = CA.Stub(), c = CA.card("GET", path: "/v1/balance")
        s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "pass": Self.pass] }
        #expect(await CA.approver(s).decide(c, audience: CA.aud, now: { CA.now }) == .approved(digest: c.digest, jws: nil, pass: Self.pass))
        for bad in ["", "ABCDEF0123456789", "3f9c0a7e51d2b86", "3f9c0a7e51d2b8640", "3f9c0a7e51d2b86g", "3f9c 0a7e51d2b86"] {
            s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "pass": bad] }
            #expect(await CA.approver(s).decide(c, audience: CA.aud, now: { CA.now }) == .approved(digest: c.digest, jws: nil), "\(bad)")
        }
        s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "pass": 7] }
        #expect(await CA.approver(s).decide(c, audience: CA.aud, now: { CA.now }) == .approved(digest: c.digest, jws: nil))
    }

    @Test func aSignedApprovalIgnoresAnUnsignedPassField() async throws {
        let k = GKey()
        let s = CA.Stub(), a = CA.approver(s, devices: [k.jwk]), c = CA.card()
        s.answer = { ["jws": CA.signed(k, digest: $0["digest"] as! String), "pass": Self.pass] }
        guard case .approved(_, let jws, let pass) = await a.decide(c, audience: CA.aud, now: { CA.now }) else {
            Issue.record("a signed approval was refused"); return
        }
        #expect(jws != nil && pass == nil)
    }

    @Test func theReceiptCarriesThePassAndOnlyWhenSet() throws {
        let g = try Gate(grants: [Grant(name: "K", value: secret, hosts: ["h.example.test"])])
        let s = try Server(gate: g, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.use(receipts: try Receipts(path: path, key: Data(repeating: 7, count: 32), head: nil, sync: false))
        let raw = HTTP.Raw(method: "GET", target: "/h.example.test/a", headers: [], body: Data())
        #expect(s.receipt(raw, host: "h.example.test", path: "/a", consumer: "local", name: "K", code: nil, approved: "d", pass: Self.pass) != nil)
        #expect(s.receipt(raw, host: "h.example.test", path: "/a", consumer: "local", name: "K", code: nil) != nil)
        let ls = try String(contentsOfFile: path, encoding: .utf8).split(separator: "\n")
            .map { try #require(try JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any]) }
        #expect(ls.count == 2 && ls[0]["pass"] as? String == Self.pass && ls[1]["pass"] == nil)
    }

    @Test func everyRefusalIsHandedOnWithItsConsumer() async throws {
        let up = try NoticeUpstream()
        var gr = Grant(name: "GITHUB_TOKEN", value: secret, hosts: ["api.example.test"])
        gr.quota = 1
        let gate = try Gate(grants: [gr])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        s.testUpstream = "http://127.0.0.1:\(up.port)/{host}"
        final class Seen: @unchecked Sendable { let l = NSLock(); var v: [String] = []; func add(_ c: String) { l.withLock { v.append(c) } } }
        let seen = Seen()
        s.onRefuse = { seen.add($0) }
        let port = try await s.start()
        defer { s.stop() }
        let t = NoticeTests()
        #expect(try t.get(port, gate, "/a").status.contains(" 200 "))   // control: a forward is no refusal
        #expect(seen.l.withLock { seen.v }.isEmpty)
        #expect(try t.get(port, gate, "/b").headers["sti-refusal"] == "quota")
        #expect(try t.get(port, gate, "/x/./y").headers["sti-refusal"] == "path-not-plain")
        #expect(seen.l.withLock { seen.v } == ["local", "local"])
    }
}

/// SPEC 8.2 at the swap point: a pass answer is approved once and never remembered (a revoked pass stops the next
/// request), and a key marked "always ask" is never approved by one.
@Suite struct PassStandingApprovalTests {
    static let pass = PassReceiptTests.pass

    @Test func aPassAnswerIsNeverRemembered() async {
        let s = CA.Stub(), a = CA.approver(s), c = CA.card("GET", path: "/v1/balance")
        s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "pass": Self.pass, "remember": 600, "uses": 20] }
        #expect(await a.decide(c, audience: CA.aud, now: { CA.now }) == .approved(digest: c.digest, jws: nil, pass: Self.pass))
        // The pass was revoked at the approver: the next identical read is a new card, and is denied.
        s.answer = { ["decision": "deny", "digest": $0["digest"] as! String] }
        if case .refused(let code, _) = await a.decide(c, audience: CA.aud, now: { CA.now }) { #expect(code == "approval-denied") }
        else { Issue.record("a pass answer was remembered") }
        #expect(s.cards.count == 2)
        // Control: the same answer without a pass is remembered as before.
        s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "remember": 600, "uses": 20] }
        _ = await a.decide(c, audience: CA.aud, now: { CA.now })
        _ = await a.decide(c, audience: CA.aud, now: { CA.now })
        #expect(s.cards.count == 3)
    }

    @Test func aPassNeverApprovesAnAlwaysAskKey() async {
        let s = CA.Stub(), a = CA.approver(s), c = CA.card("GET", path: "/v1/balance")
        s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "pass": Self.pass] }
        guard case .refused(let code, _) = await a.decide(c, audience: CA.aud, now: { CA.now }, alwaysAsk: true) else {
            Issue.record("a pass approved an always-ask key"); return
        }
        #expect(code == "approval-denied")
        // Control: the person's own approval still counts for it.
        s.answer = { ["decision": "allow", "digest": $0["digest"] as! String] }
        #expect(await a.decide(c, audience: CA.aud, now: { CA.now }, alwaysAsk: true) == .approved(digest: c.digest, jws: nil))
    }

    /// Stand-in 4cfb863: no answer for an "always ask" key is remembered, the person's own included, and a remembered
    /// answer from before the mark is not used for it either.
    @Test func noAnswerForAnAlwaysAskKeyIsRemembered() async {
        let s = CA.Stub(), a = CA.approver(s), c = CA.card("GET", path: "/v1/balance")
        s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "remember": 600, "uses": 20] }
        #expect(await a.decide(c, audience: CA.aud, now: { CA.now }, alwaysAsk: true) == .approved(digest: c.digest, jws: nil))
        s.answer = { ["decision": "deny", "digest": $0["digest"] as! String] }
        if case .refused(let code, _) = await a.decide(c, audience: CA.aud, now: { CA.now }, alwaysAsk: true) { #expect(code == "approval-denied") }
        else { Issue.record("an answer for an always-ask key was remembered") }
        #expect(s.cards.count == 2)
        // Control: without the mark the same answer is remembered, and the next read asks nobody.
        s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "remember": 600, "uses": 20] }
        _ = await a.decide(c, audience: CA.aud, now: { CA.now })
        #expect(await a.decide(c, audience: CA.aud, now: { CA.now }) == .approved(digest: c.digest, jws: nil))
        #expect(s.cards.count == 3)
        // The key is marked now: the read remembered before the mark is asked again.
        s.answer = { ["decision": "deny", "digest": $0["digest"] as! String] }
        if case .refused = await a.decide(c, audience: CA.aud, now: { CA.now }, alwaysAsk: true) {} else { Issue.record("a remembered read approved an always-ask key") }
        #expect(s.cards.count == 4)
    }

    /// Stand-in 4cfb863: "always ask" with no card to ask on promises nothing, so the gate does not start with it.
    @Test func alwaysAskNeedsACardToAskOn() throws {
        let secret = "sk-test-" + String(repeating: "a", count: 24)
        var g = Grant(name: "K", value: secret, hosts: ["k.example.test"])
        g.alwaysAsk = true
        #expect(throws: GateError.self) { try Gate(grants: [g]) }
        var each = g; each.approve = true
        var writes = g; writes.approveWrites = true
        var op = g; op.operations = [ApiOperation(method: "POST", path: "/v1/charges", policy: "ask")]
        for ok in [each, writes, op] { #expect(throws: Never.self) { try Gate(grants: [ok]) } }
        var allowOnly = g; allowOnly.operations = [ApiOperation(method: "GET", path: "/v1/x", policy: "allow")]
        #expect(throws: GateError.self) { try Gate(grants: [allowOnly]) }
        // Control: the same grant without the mark starts.
        g.alwaysAsk = false
        #expect(throws: Never.self) { try Gate(grants: [g]) }
    }

    @Test func theMarkReachesTheGateAndAnUnknownSpellingIsRefused() throws {
        let line = #"{"name":"K","value":"v","hosts":["h.example"],"approve":true,"alwaysAsk":true}"#
        #expect(try JSONDecoder().decode(Grant.self, from: Data(line.utf8)).alwaysAsk)
        #expect(try !JSONDecoder().decode(Grant.self, from: Data(#"{"name":"K","value":"v","hosts":["h.example"]}"#.utf8)).alwaysAsk)
        #expect(throws: (any Error).self) { try JSONDecoder().decode(Grant.self, from: Data(#"{"name":"K","value":"v","hosts":["h.example"],"alwaysask":true}"#.utf8)) }
    }
}
