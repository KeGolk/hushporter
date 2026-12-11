import Foundation
import Network
import Testing
@testable import VaultCore

/// The Mac's approval panel (SPEC 8), the parts that need no window: the card read strictly, the answer for each
/// choice, the deadline rule, the token check and the peer check.
struct ApproverLinkTests {
    let zero = String(repeating: "0", count: 64)
    func card(method: String = "POST", says: String? = "pay the bill") -> ApprovalCard {
        ApprovalCard(name: "PAY_KEY", consumer: "grant:bot:abc123", method: method, origin: "https://pay.example.com",
                     path: "/v1/charges?amount=5", bodySHA256: zero, bodyBytes: 2, agentSays: says)
    }
    /// The JSON the gate sends, as a dictionary to change one field of.
    func wire(_ c: ApprovalCard) -> [String: Any] {
        let d = (try? JSONSerialization.jsonObject(with: wireData(c))) as? [String: Any]
        return d ?? [:]
    }
    func wireData(_ c: ApprovalCard) -> Data {
        let o: [String: Any] = ["name": c.name, "consumer": c.consumer, "method": c.method, "origin": c.origin, "path": c.path,
                                "body_sha256": c.bodySHA256, "body_bytes": c.bodyBytes,
                                "agent_says": c.agentSays.map { $0 as Any } ?? NSNull(), "exposure": c.exposure, "digest": c.digest]
        return try! JSONSerialization.data(withJSONObject: o)
    }
    func data(_ o: [String: Any]) -> Data { try! JSONSerialization.data(withJSONObject: o) }

    // MARK: the card

    @Test func aCardTheGateSendsIsRebuiltWithItsDigest() throws {
        let c = card()
        #expect(try ApproverCardJSON.parse(wireData(c)) == c)
        let none = card(says: nil)
        #expect(try ApproverCardJSON.parse(wireData(none)).agentSays == nil)
    }

    @Test func aForgedDigestOrChangedFieldIsRefused() {
        var w = wire(card())
        w["path"] = "/v1/charges?amount=999999"   // the digest is still the old card's
        #expect(throws: ApproverCardError.self) { try ApproverCardJSON.parse(data(w)) }
        var d = wire(card()); d["digest"] = zero
        #expect(throws: ApproverCardError.self) { try ApproverCardJSON.parse(data(d)) }
        var u = wire(card()); u["digest"] = (u["digest"] as! String).uppercased()
        #expect(throws: ApproverCardError.self) { try ApproverCardJSON.parse(data(u)) }
    }

    @Test func fieldsMustBeExactlyTheCardsAndOfTheirTypes() {
        let base = wire(card())
        var extra = base; extra["note"] = "hi"
        var missing = base; missing["exposure"] = nil
        var badBytes = base; badBytes["body_bytes"] = 2.5
        var boolBytes = base; boolBytes["body_bytes"] = true
        var negBytes = base; negBytes["body_bytes"] = -1
        var strBytes = base; strBytes["body_bytes"] = "2"
        var badName = base; badName["name"] = "a b; rm"
        var badOrigin = base; badOrigin["origin"] = "http://pay.example.com"
        var pathInOrigin = base; pathInOrigin["origin"] = "https://pay.example.com/x"
        var lower = base; lower["method"] = "post"
        var badSha = base; badSha["body_sha256"] = "abc"
        var badExp = base; badExp["exposure"] = "E9X"
        var badSays = base; badSays["agent_says"] = 5
        var badConsumer = base; badConsumer["consumer"] = "someone"
        var emptyPath = base; emptyPath["path"] = ""
        for (what, bad) in [("extra", extra), ("missing", missing), ("fraction", badBytes), ("bool", boolBytes), ("negative", negBytes),
                            ("string bytes", strBytes), ("name", badName), ("http origin", badOrigin), ("origin path", pathInOrigin),
                            ("lowercase method", lower), ("sha", badSha), ("exposure", badExp), ("says", badSays),
                            ("consumer", badConsumer), ("empty path", emptyPath)] {
            #expect(throws: ApproverCardError.self, "\(what)") { try ApproverCardJSON.parse(data(bad)) }
        }
        #expect(throws: ApproverCardError.self) { try ApproverCardJSON.parse(Data("[1]".utf8)) }
        #expect(throws: ApproverCardError.self) { try ApproverCardJSON.parse(Data("nope".utf8)) }
    }

    @Test func hiddenCharactersInTheReasonAreCountedAgainOnThisSide() throws {
        let c = card(says: "Refund\u{200B} now\u{202E}")
        let parsed = try ApproverCardJSON.parse(wireData(c))
        #expect(parsed.agentSays == "Refund  now " && parsed.agentSaysHidden == 2)
    }

    // MARK: the answer

    @Test func eachChoiceIsTheAnswerTheGateReads() throws {
        func obj(_ a: (status: Int, body: Data)) -> [String: Any]? { (try? JSONSerialization.jsonObject(with: a.body)) as? [String: Any] }
        let r = card(method: "GET"), w = card(method: "POST")
        let once = ApproverLink.answer(.once, for: r)
        #expect(once.status == 200 && obj(once)?["decision"] as? String == "allow" && obj(once)?["digest"] as? String == r.digest
                && obj(once)?["remember"] == nil && obj(once)?["uses"] == nil)
        let rem = ApproverLink.answer(.remember(3), for: r)
        #expect(rem.status == 200 && obj(rem)?["decision"] as? String == "allow" && obj(rem)?["remember"] as? Int == 3600 && obj(rem)?["uses"] as? Int == 3)
        #expect(obj(ApproverLink.answer(.remember(500), for: r))?["uses"] as? Int == 20)
        #expect(obj(ApproverLink.answer(.remember(0), for: r))?["uses"] as? Int == 1)
        let deny = ApproverLink.answer(.deny, for: r)
        #expect(deny.status == 200 && obj(deny)?["decision"] as? String == "deny" && obj(deny)?["digest"] as? String == r.digest)
        let timeout = ApproverLink.answer(.timedOut, for: r)
        #expect(timeout.status == 408 && timeout.body.isEmpty)
        // A write is approved once, whatever the panel said.
        let write = ApproverLink.answer(.remember(5), for: w)
        #expect(obj(write)?["decision"] as? String == "allow" && obj(write)?["remember"] == nil && obj(write)?["digest"] as? String == w.digest)
        // OPTIONS counts as a write too.
        let o = card(method: "OPTIONS"), opt = ApproverLink.answer(.remember(5), for: o)
        #expect(obj(opt)?["decision"] as? String == "allow" && obj(opt)?["remember"] == nil && obj(opt)?["uses"] == nil)
    }

    @Test func theViewsAnswersMapToChoices() {
        #expect(ApproverChoice(viewAnswer: "once") == .once)
        #expect(ApproverChoice(viewAnswer: "remember 10") == .remember(10))
        #expect(ApproverChoice(viewAnswer: "deny") == .deny)
        #expect(ApproverChoice(viewAnswer: nil) == .timedOut)
        for odd in ["", "remember", "remember x", "remember 0", "remember -2", "approve", "once please"] {
            #expect(ApproverChoice(viewAnswer: odd) == .deny, "\(odd)")
        }
    }

    // MARK: the deadline

    @Test func aCardGetsWhatIsLeftOfItsOwnHundredAndTenSeconds() {
        let t = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(ApproverLink.panelSeconds(arrived: t, now: t) == 110)
        #expect(ApproverLink.panelSeconds(arrived: t, now: t.addingTimeInterval(40)) == 70)
        #expect(ApproverLink.panelSeconds(arrived: t, now: t.addingTimeInterval(100)) == 10)
        // Under ten seconds left: not shown at all.
        #expect(ApproverLink.panelSeconds(arrived: t, now: t.addingTimeInterval(100.5)) == nil)
        #expect(ApproverLink.panelSeconds(arrived: t, now: t.addingTimeInterval(109)) == nil)
        #expect(ApproverLink.panelSeconds(arrived: t, now: t.addingTimeInterval(500)) == nil)
        // A clock that stepped back never gives more than the 110.
        #expect(ApproverLink.panelSeconds(arrived: t, now: t.addingTimeInterval(-30)) == 110)
    }

    // MARK: the token and the peer

    @Test func theTokenIsComparedWholeAndOnlyPostToTheCardPathRoutes() {
        let token = String(repeating: "ab", count: 32)
        #expect(ApproverLink.routes(method: "POST", target: "/card/" + token, token: token))
        var other = token; other.removeLast(); other += "c"
        for (m, t) in [("POST", "/card/" + other), ("POST", "/card/"), ("POST", "/card/" + token + "/"), ("POST", "/card/" + token + "?x=1"),
                       ("POST", "/cards/" + token), ("POST", "/"), ("GET", "/card/" + token), ("PUT", "/card/" + token), ("post", "/card/" + token)] {
            #expect(!ApproverLink.routes(method: m, target: t, token: token), "\(m) \(t)")
        }
        #expect(ApproverLink.constantTimeEqual("same", "same") && !ApproverLink.constantTimeEqual("same", "sama") && !ApproverLink.constantTimeEqual("", "x"))
    }

    @Test func onlyLoopbackPeersPass() {
        func ep(_ h: NWEndpoint.Host) -> NWEndpoint { .hostPort(host: h, port: 50000) }
        #expect(ApproverLink.isLoopback(ep(.ipv4(.loopback))))
        #expect(ApproverLink.isLoopback(ep(.ipv6(.loopback))))
        #expect(ApproverLink.isLoopback(ep("127.0.0.1")))
        for h in ["10.0.0.5", "192.168.1.20", "169.254.3.4", "127.0.0.2", "8.8.8.8", "0.0.0.0"] {
            #expect(!ApproverLink.isLoopback(ep(.ipv4(IPv4Address(h)!))), "\(h)")
        }
        for h in ["fe80::1", "2001:db8::1", "::", "::2"] {
            #expect(!ApproverLink.isLoopback(ep(.ipv6(IPv6Address(h)!))), "\(h)")
        }
        #expect(!ApproverLink.isLoopback(ep(.name("localhost", nil))))
        #expect(!ApproverLink.isLoopback(.service(name: "x", type: "_y._tcp", domain: "local", interface: nil)))
    }

    @Test func theIntakeLineHoldsTheAddressAndNothingElse() {
        let token = String(repeating: "0f", count: 32)
        let line = ApproverLink.intakeLine(port: 49152, token: token)
        #expect(line == #"{"approver":"http://127.0.0.1:49152/card/\#(token)"}"#)
        #expect(!line.contains("\n"))
    }

    #if DEBUG
    @Test func theDebugHookReadsItsFourAnswers() {
        #expect(ApproverTestHook.choice("once") == .once && ApproverTestHook.choice("deny") == .deny && ApproverTestHook.choice("timeout") == .timedOut)
        #expect(ApproverTestHook.choice("remember:7") == .remember(7))
        for bad in ["", "remember", "remember:0", "remember:x", "allow", "Once"] { #expect(ApproverTestHook.choice(bad) == nil, "\(bad)") }
        #expect(ApproverTestHook.presenter(environment: [:]) == nil)
    }
    #endif
}
