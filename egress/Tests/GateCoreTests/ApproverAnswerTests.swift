import Foundation
import Testing
@testable import GateCore

/// Stand-in 1.0.2, SPEC 8 and conformance case C11: only `allow` and `deny` are answers, the answer is one JSON object
/// and nothing else, and a `remember` or `uses` that is not a whole number remembers nothing.
@Suite struct ApproverAnswerTests {
    func code(_ o: CardApprover.Outcome) -> String? { if case .refused(let c, _) = o { c } else { nil } }

    /// An approver that answers with these exact bytes.
    func approver(_ raw: @escaping @Sendable (String) -> Data) -> CardApprover {
        CardApprover(url: URL(string: "http://127.0.0.1:9/approve")!, devices: try! ApprovalDevices(jwks: []), post: { card in
            let digest = ((try? JSONSerialization.jsonObject(with: card)) as? [String: Any])?["digest"] as? String ?? ""
            return (200, raw(digest))
        })
    }
    func json(_ o: Any) -> Data { try! JSONSerialization.data(withJSONObject: o, options: [.fragmentsAllowed]) }

    @Test func anythingButAllowOrDenyIsNoAnswer() async {
        let c = CA.card()
        let answers: [@Sendable (String) -> Any] = [{ ["digest": $0] }, { ["decision": "Allow", "digest": $0] },
                                                    { ["decision": ["allow"], "digest": $0] }, { [["decision": "allow", "digest": $0]] }]
        for f in answers {
            let a = approver { d in try! JSONSerialization.data(withJSONObject: f(d)) }
            #expect(code(await a.decide(c, audience: CA.aud, now: { CA.now })) == "approval-timeout")
        }
    }

    @Test func anAnswerThatIsNotOneJSONObjectIsNoAnswer() async {
        let c = CA.card()
        let shapes: [@Sendable (String) -> String] = [{ "\u{FEFF}" + $0 }, { $0 + "{}" }, { String($0.dropLast()) }]
        for f in shapes {
            let a = approver { d in Data(f(#"{"decision":"allow","digest":"\#(d)"}"#).utf8) }
            #expect(code(await a.decide(c, audience: CA.aud, now: { CA.now })) == "approval-timeout")
        }
        let plain = approver { d in Data(#"{"decision":"allow","digest":"\#(d)"}"#.utf8) }
        #expect(code(await plain.decide(c, audience: CA.aud, now: { CA.now })) == nil, "the control")
    }

    @Test func onlyWholeNumbersRemember() async {
        let read = CA.card("GET", path: "/v1/files?name=readme")
        let odd: [[String: Any]] = [["remember": "600"], ["remember": 600.5], ["remember": 600, "uses": "5"],
                                    ["remember": 600, "uses": NSNull()], ["remember": 600, "uses": 1.5], ["remember": true]]
        for o in odd {
            let s = CA.Stub()
            s.answer = { c in o.merging(["decision": "allow", "digest": c["digest"] as! String]) { a, _ in a } }
            let a = CA.approver(s)
            for _ in 0..<2 { #expect(code(await a.decide(read, audience: CA.aud, now: { CA.now })) == nil) }
            #expect(s.cards.count == 2, "\(o) was remembered")
        }
        let s = CA.Stub()
        s.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "remember": 600, "uses": 2] }
        let a = CA.approver(s)
        for _ in 0..<3 { #expect(code(await a.decide(read, audience: CA.aud, now: { CA.now })) == nil) }
        #expect(s.cards.count == 2, "the control: 2 uses ask twice in 3 reads")
    }
}
