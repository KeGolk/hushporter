import Foundation
import Testing
import VaultCore
@testable import GateCore

/// Stand-in 8 and 8.1 with a stubbed approver: no network, no person. The conformance suite (C11, C16, C25) checks
/// the same through the harness over HTTP.
enum CA {
    static let aud = "https://gate.example"
    static let now = Date(timeIntervalSince1970: 1_800_000_000)
    static func card(_ method: String = "POST", path: String = "/v1/charges?amount=5", consumer: String = "local") -> ApprovalCard {
        ApprovalCard(name: "PAY_KEY", consumer: consumer, method: method, origin: "https://pay.example.com", path: path,
                     bodySHA256: String(repeating: "0", count: 64), bodyBytes: 2, agentSays: "pay the bill")
    }
    /// An approver that answers each card with `answer(card)` as JSON, and counts the cards.
    final class Stub: @unchecked Sendable {
        private let lock = NSLock(); private var shown: [[String: Any]] = []
        /// Read from the test while the approver appends, so behind a lock.
        var cards: [[String: Any]] { lock.withLock { shown } }
        var answer: ([String: Any]) -> [String: Any]? = { _ in nil }
        var delay: UInt64 = 0
        func post(_ d: Data) async -> (status: Int, body: Data)? {
            let c = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] ?? [:]
            lock.withLock { shown.append(c) }
            if delay > 0 { try? await Task.sleep(nanoseconds: delay) }
            guard let a = answer(c) else { return (408, Data()) }
            return (200, try! JSONSerialization.data(withJSONObject: a))
        }
    }
    static func approver(_ s: Stub, devices: [Any] = []) -> CardApprover {
        CardApprover(url: URL(string: "http://127.0.0.1:9/approve")!, devices: try! ApprovalDevices(jwks: devices), post: { await s.post($0) })
    }
    static func signed(_ k: GKey, digest: String, aud: String = CA.aud, iat: Int = Int(CA.now.timeIntervalSince1970),
                       decision: String = "allow", jti: String = UUID().uuidString) -> String {
        GK.jws(header: ["typ": "sti-approval+jwt", "alg": "ES256"],
               claims: ["aud": aud, "digest": digest, "decision": decision, "iat": iat, "exp": iat + 120, "jti": jti], key: k.key)
    }
}

@Test func theCardCarriesTheRequestAndNoValue() async {
    let s = CA.Stub()
    s.answer = { ["decision": "allow", "digest": $0["digest"] as! String] }
    let c = CA.card()
    #expect(await CA.approver(s).decide(c, audience: CA.aud, now: { CA.now }) == .approved(digest: c.digest, jws: nil))
    let sent = s.cards[0]
    #expect(sent["path"] as? String == "/v1/charges?amount=5" && sent["digest"] as? String == c.digest)
    #expect(sent["agent_says"] as? String == "pay the bill" && sent["exposure"] as? String == "E0" && sent["body_bytes"] as? Int == 2)
    #expect(Set(sent.keys) == ["name", "consumer", "method", "origin", "path", "body_sha256", "body_bytes", "agent_says", "exposure", "digest"])
}

@Test func anotherDigestADenialAndNoAnswerAreRefused() async {
    let s = CA.Stub(), a = CA.approver(s), c = CA.card()
    s.answer = { _ in ["decision": "allow", "digest": String(repeating: "f", count: 64)] }
    #expect(await a.decide(c, audience: CA.aud, now: { CA.now }) == .refused(code: "approval-denied", reason: "the user did not approve this request"))
    s.answer = { ["decision": "deny", "digest": $0["digest"] as! String] }
    if case .refused(let code, _) = await a.decide(c, audience: CA.aud, now: { CA.now }) { #expect(code == "approval-denied") } else { Issue.record("a denial approved") }
    s.answer = { _ in nil }
    if case .refused(let code, _) = await a.decide(c, audience: CA.aud, now: { CA.now }) { #expect(code == "approval-timeout") } else { Issue.record("no answer approved") }
    s.answer = { _ in ["digest": "x"] }   // no decision without device keys: a timeout
    if case .refused(let code, _) = await a.decide(c, audience: CA.aud, now: { CA.now }) { #expect(code == "approval-timeout") } else { Issue.record("an empty answer approved") }
}

@Test func aReadIsRememberedForItsDigestAndUsesAWriteNever() async {
    let s = CA.Stub(), a = CA.approver(s)
    s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "remember": 600, "uses": 2] }
    let read = CA.card("GET", path: "/v1/files?name=readme")
    for _ in 0..<3 { _ = await a.decide(read, audience: CA.aud, now: { CA.now }) }
    #expect(s.cards.count == 2)   // uses 2 counts the approved one
    _ = await a.decide(CA.card("GET", path: "/v1/files?name=payroll"), audience: CA.aud, now: { CA.now })
    #expect(s.cards.count == 3)   // another query asks again
    let w = CA.card("POST")
    _ = await a.decide(w, audience: CA.aud, now: { CA.now })
    _ = await a.decide(w, audience: CA.aud, now: { CA.now })
    #expect(s.cards.count == 5)   // a write is approved once, whatever the answer asks
    // The time limit: past min(remember, 3600) the read asks again.
    s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "remember": 999_999, "uses": 20] }
    let r2 = CA.card("GET", path: "/v1/x")
    _ = await a.decide(r2, audience: CA.aud, now: { CA.now })
    _ = await a.decide(r2, audience: CA.aud, now: { CA.now.addingTimeInterval(3601) })
    #expect(s.cards.count == 7)
}

@Test func anOptionsAnswerIsNeverRemembered() async {
    // OPTIONS is a write for the gate (Gate.isWrite): the hold asks for it, so its answer is used once, like a POST.
    let s = CA.Stub(), a = CA.approver(s)
    s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "remember": 600, "uses": 20] }
    let o = CA.card("OPTIONS", path: "/v1/files")
    for _ in 0..<3 { #expect(await a.decide(o, audience: CA.aud, now: { CA.now }) == .approved(digest: o.digest, jws: nil)) }
    #expect(s.cards.count == 3)
}

@Test func aSecondCardForTheSameConsumerAndKeyIsRefusedAtOnce() async {
    let s = CA.Stub(), a = CA.approver(s)
    // The first card stays open for 2 s. Wait until it is really shown (a fixed sleep lost that race on a loaded
    // machine), then a second card for the same consumer and key must come back well before the first is answered.
    s.delay = 2_000_000_000
    s.answer = { ["decision": "deny", "digest": $0["digest"] as! String] }
    async let first = a.decide(CA.card(), audience: CA.aud, now: { CA.now })
    let shown = Date().addingTimeInterval(10)
    while s.cards.isEmpty && Date() < shown { try? await Task.sleep(nanoseconds: 5_000_000) }
    #expect(s.cards.count == 1, "the first card is shown")
    let t = Date()
    let second = await a.decide(CA.card(path: "/v1/other"), audience: CA.aud, now: { CA.now })
    #expect(Date().timeIntervalSince(t) < 1.0, "refused at once, not after the first card's answer")
    if case .refused(let code, _) = second { #expect(code == "approval-timeout") } else { Issue.record("a second card was shown") }
    // Another consumer has its own slot.
    s.answer = { ["decision": "allow", "digest": $0["digest"] as! String] }
    if case .approved = await a.decide(CA.card(consumer: "grant:bot:1"), audience: CA.aud, now: { CA.now }) {} else { Issue.record("another consumer waited") }
    _ = await first
    #expect(s.cards.count == 2)
}

@Test func withDeviceKeysOnlyAFreshSignedApprovalCounts() async {
    let phone = GKey(), other = GKey()
    let s = CA.Stub(), a = CA.approver(s, devices: [phone.jwk])
    let c = CA.card()
    s.answer = { ["jws": CA.signed(phone, digest: $0["digest"] as! String)] }
    if case .approved(_, let jws, _) = await a.decide(c, audience: CA.aud, now: { CA.now }) { #expect(jws != nil) } else { Issue.record("a signed approval was refused") }
    let bad: [(String, ([String: Any]) -> [String: Any])] = [
        ("unsigned", { ["decision": "allow", "digest": $0["digest"] as! String] }),
        ("wrong device", { ["jws": CA.signed(other, digest: $0["digest"] as! String)] }),
        ("other swap point", { ["jws": CA.signed(phone, digest: $0["digest"] as! String, aud: "https://other.example")] }),
        ("other digest", { _ in ["jws": CA.signed(phone, digest: String(repeating: "f", count: 64))] }),
        ("stale", { ["jws": CA.signed(phone, digest: $0["digest"] as! String, iat: Int(CA.now.timeIntervalSince1970) - 600)] }),
        ("lying unsigned field", { ["decision": "allow", "jws": CA.signed(phone, digest: $0["digest"] as! String, decision: "deny")] }),
    ]
    for (what, f) in bad {
        s.answer = f
        if case .refused(let code, _) = await a.decide(c, audience: CA.aud, now: { CA.now }) { #expect(code == "approval-denied", "\(what)") }
        else { Issue.record("\(what): accepted") }
    }
    let saved = CA.signed(phone, digest: c.digest, jti: "once")
    s.answer = { _ in ["jws": saved] }
    if case .approved = await a.decide(c, audience: CA.aud, now: { CA.now }) {} else { Issue.record("a signed approval was refused") }
    if case .refused(let code, _) = await a.decide(c, audience: CA.aud, now: { CA.now }) { #expect(code == "approval-denied") } else { Issue.record("a replay approved") }
}

@Test func aDeviceListReplacesTheKeysAndAnEmptyOneLeavesNoWayToApprove() async throws {
    let phone = GKey(), next = GKey()
    let devices = try ApprovalDevices(jwks: [phone.jwk])
    #expect(devices.replace([["name": "phone", "jwk": next.jwk]], seq: 1) == nil)
    #expect(devices.replace([], seq: 1) == "a seq already used")
    let s = CA.Stub()
    let a = CardApprover(url: URL(string: "http://127.0.0.1:9/approve")!, devices: devices, post: { await s.post($0) })
    let c = CA.card()
    s.answer = { ["jws": CA.signed(phone, digest: $0["digest"] as! String)] }
    if case .refused = await a.decide(c, audience: CA.aud, now: { CA.now }) {} else { Issue.record("a removed device approved") }
    s.answer = { ["jws": CA.signed(next, digest: $0["digest"] as! String)] }
    if case .approved = await a.decide(c, audience: CA.aud, now: { CA.now }) {} else { Issue.record("the new device could not approve") }
    #expect(devices.replace([], seq: 2) == nil)
    s.answer = { ["jws": CA.signed(next, digest: $0["digest"] as! String)] }
    if case .refused = await a.decide(c, audience: CA.aud, now: { CA.now }) {} else { Issue.record("with no devices left an approval counted") }
    // Without device keys from the start, a plain answer counts.
    #expect(try ApprovalDevices(jwks: []).current.had == false)
}

/// The gate holds a request that needs approval without charging it: a denied request leaves the quota whole.
@Test func aHeldRequestSpendsNoQuotaUntilApproved() throws {
    var g = Grant(name: "PAY_KEY", value: "sk-test-not-a-real-value-0000", hosts: ["pay.example.com"])
    g.approve = true; g.quota = 1; g.header = "Authorization"; g.format = "Bearer {value}"
    let gate = try Gate(grants: [g])
    let h = try #require(gate.placeholder(for: "PAY_KEY"))
    var r = Request(method: "POST", host: "pay.example.com", path: "/v1/charges", headers: [("Authorization", "Bearer \(h)")], body: Data("{}".utf8))
    for _ in 0..<3 {
        guard case .refuse(_, "PAY_KEY", Gate.heldCode, _) = gate.decide(r) else { Issue.record("not held"); return }
    }
    r.approved = true
    guard case .forward = gate.decide(r) else { Issue.record("an approved request was not sent"); return }
    guard case .refuse(429, _, "quota", _) = gate.decide(r) else { Issue.record("the quota was not spent by the approved one"); return }
    // A writes key holds the write and lets the read through.
    var w = Grant(name: "W_KEY", value: "sk-test-not-a-real-value-1111", hosts: ["w.example.com"])
    w.approveWrites = true; w.header = "Authorization"; w.format = "Bearer {value}"
    let gw = try Gate(grants: [w])
    let hw = try #require(gw.placeholder(for: "W_KEY"))
    let read = Request(method: "GET", host: "w.example.com", path: "/x", headers: [("Authorization", "Bearer \(hw)")], body: Data())
    guard case .forward = gw.decide(read) else { Issue.record("a read on a writes key was held"); return }
    let write = Request(method: "POST", host: "w.example.com", path: "/x", headers: [("Authorization", "Bearer \(hw)")], body: Data("1".utf8))
    guard case .refuse(_, _, Gate.heldCode, _) = gw.decide(write) else { Issue.record("a write on a writes key was not held"); return }
}
