import Foundation
import Testing
import VaultCore
@testable import GateCore

#if DEBUG
/// The Mac's approval listener (VaultCore) with a real `CardApprover` posting to it, and the debug hook in place of a
/// panel: no vault, no Touch ID, no window. `Presented` counts the calls to the panel-showing code, so a test can say
/// that a refused request never got near it.
final class Presented: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var cards: [ApprovalCard] = []
    var count: Int { lock.withLock { cards.count } }
    func presenter(_ inner: @escaping ApproverListener.Presenter) -> ApproverListener.Presenter {
        { [self] card, seconds, done in lock.withLock { cards.append(card) }; inner(card, seconds, done) }
    }
}

struct ApproverListenerTests {
    let token = String(repeating: "c3", count: 32)

    func card(_ method: String = "GET", name: String = "PAY_KEY", path: String = "/v1/charges?limit=5") -> ApprovalCard {
        ApprovalCard(name: name, consumer: "local", method: method, origin: "https://pay.example.com", path: path,
                     bodySHA256: String(repeating: "0", count: 64), bodyBytes: 0, agentSays: "checking the month")
    }

    /// A running listener whose presenter is the hook's answer for `answer`.
    func listener(_ answer: String, clock: @escaping @Sendable () -> Date = { Date() }) throws -> (ApproverListener, Presented, CardApprover) {
        let seen = Presented()
        let l = try ApproverListener(token: token, presenter: seen.presenter(ApproverTestHook.presenter(answering: ApproverTestHook.choice(answer)!)), clock: clock)
        let port = try l.start()
        let approver = CardApprover(url: URL(string: "http://127.0.0.1:\(port)/card/\(token)")!, devices: try ApprovalDevices(jwks: []), timeout: 20)
        return (l, seen, approver)
    }

    /// One raw POST to the listener, no proxy: the status it answers.
    func post(_ l: ApproverListener, path: String, body: Data, method: String = "POST") async -> Int {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        var q = URLRequest(url: URL(string: "http://127.0.0.1:\(l.port)\(path)")!, timeoutInterval: 20)
        q.httpMethod = method
        if method != "GET" { q.httpBody = body }   // URLSession refuses a GET with a body
        guard let (_, r) = try? await URLSession(configuration: cfg).data(for: q) else { return -1 }
        return (r as? HTTPURLResponse)?.statusCode ?? -1
    }

    @Test func approveOnceAnswersAllow() async throws {
        let (l, seen, approver) = try listener("once"); defer { l.stop() }
        let w = card("POST", path: "/v1/charges")
        #expect(await approver.decide(w, audience: "x", now: { Date() }) == .approved(digest: w.digest, jws: nil))
        #expect(seen.count == 1 && seen.cards[0] == w)
    }

    @Test func rememberCoversTheRequestedNumberOfReadsAndNoMore() async throws {
        let (l, seen, approver) = try listener("remember:3"); defer { l.stop() }
        let r = card("GET")
        // The approved one is the first of three: two more go through without a card, then the panel is asked again.
        for _ in 0..<3 { #expect(await approver.decide(r, audience: "x", now: { Date() }) == .approved(digest: r.digest, jws: nil)) }
        #expect(seen.count == 1)
        #expect(await approver.decide(r, audience: "x", now: { Date() }) == .approved(digest: r.digest, jws: nil))
        #expect(seen.count == 2)
    }

    @Test func rememberOnAWriteIsStillOneApproval() async throws {
        let (l, seen, approver) = try listener("remember:5"); defer { l.stop() }
        let w = card("DELETE", path: "/v1/charges/ch_1")
        for _ in 0..<2 { #expect(await approver.decide(w, audience: "x", now: { Date() }) == .approved(digest: w.digest, jws: nil)) }
        #expect(seen.count == 2)
    }

    @Test func denyIsRefusedAsDeniedAndTimeoutAsTimeout() async throws {
        let (l, _, approver) = try listener("deny"); defer { l.stop() }
        guard case .refused(let code, _) = await approver.decide(card(), audience: "x", now: { Date() }) else { Issue.record("approved"); return }
        #expect(code == "approval-denied")
        let (l2, seen2, approver2) = try listener("timeout"); defer { l2.stop() }
        guard case .refused(let code2, _) = await approver2.decide(card(), audience: "x", now: { Date() }) else { Issue.record("approved"); return }
        #expect(code2 == "approval-timeout" && seen2.count == 1)
    }

    @Test func aWrongTokenIsA404AndNeverReachesThePanel() async throws {
        let (l, seen, _) = try listener("once"); defer { l.stop() }
        let body = CardApprover.json(card())
        var wrong = token; wrong.removeLast(); wrong += "0"
        for (m, p) in [("POST", "/card/" + wrong), ("POST", "/card/"), ("POST", "/card"), ("POST", "/"), ("POST", "/card/" + token + "/x"),
                       ("POST", "/card/" + token + "?a=1"), ("GET", "/card/" + token), ("PUT", "/card/" + token), ("POST", "/cards/" + token)] {
            let got = await post(l, path: p, body: body, method: m)
            #expect(got == 404, "\(m) \(p.replacingOccurrences(of: token, with: "TOKEN")) gave \(got)")
        }
        // The real approver at a wrong address gets nothing it can use.
        let bad = CardApprover(url: URL(string: "http://127.0.0.1:\(l.port)/card/\(wrong)")!, devices: try ApprovalDevices(jwks: []), timeout: 20)
        guard case .refused(let code, _) = await bad.decide(card(), audience: "x", now: { Date() }) else { Issue.record("approved"); return }
        #expect(code == "approval-timeout")
        #expect(seen.count == 0)
        // And the right one still works afterwards (positive control).
        let ok = await post(l, path: "/card/" + token, body: body)
        #expect(ok == 200 && seen.count == 1)
    }

    @Test func aForgedDigestOrOddBodyIs400AndNeverReachesThePanel() async throws {
        let (l, seen, _) = try listener("once"); defer { l.stop() }
        let good = card("POST", path: "/v1/refunds?amount=5")
        var forged = (try JSONSerialization.jsonObject(with: CardApprover.json(good))) as! [String: Any]
        forged["path"] = "/v1/refunds?amount=999999"   // the digest is the 5-unit card's
        var fields = (try JSONSerialization.jsonObject(with: CardApprover.json(good))) as! [String: Any]
        fields["extra"] = "x"
        for body in [try JSONSerialization.data(withJSONObject: forged), try JSONSerialization.data(withJSONObject: fields),
                     Data("not json".utf8), Data("[]".utf8), Data()] {
            #expect(await post(l, path: "/card/" + token, body: body) == 400)
        }
        #expect(seen.count == 0)
        #expect(await post(l, path: "/card/" + token, body: CardApprover.json(good)) == 200 && seen.count == 1)
    }

    @Test func aBodyOver64KiBIs413AndNeverReachesThePanel() async throws {
        let (l, seen, _) = try listener("once"); defer { l.stop() }
        #expect(await post(l, path: "/card/" + token, body: Data(repeating: 0x61, count: 64 * 1024 + 1)) == 413)
        #expect(seen.count == 0)
    }

    /// A connection from anywhere but loopback cannot be made to a loopback bind, so the peer check is a function
    /// (ApproverLinkTests.onlyLoopbackPeersPass); here, that the socket is bound to 127.0.0.1 and not to the wildcard.
    @Test func theListenerIsBoundToLoopbackOnly() throws {
        let (l, _, _) = try listener("once"); defer { l.stop() }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        p.arguments = ["-nP", "-a", "-p", "\(getpid())", "-iTCP:\(l.port)", "-sTCP:LISTEN", "-Fn"]
        let out = Pipe()
        p.standardOutput = out; p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return }
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        let names = text.split(separator: "\n").filter { $0.hasPrefix("n") }
        guard !names.isEmpty else { return }   // lsof could not see it (a sandbox); the bind is in the source
        #expect(names.allSatisfy { $0 == "n127.0.0.1:\(l.port)" }, "\(names)")
    }

    @Test func cardsAreShownOneAtATimeInTheOrderTheyCame() async throws {
        let seen = Presented()
        let held = HeldPanels()
        let l = try ApproverListener(token: token, presenter: seen.presenter(held.presenter))
        defer { l.stop() }
        let port = try l.start()
        let approver = CardApprover(url: URL(string: "http://127.0.0.1:\(port)/card/\(token)")!, devices: try ApprovalDevices(jwks: []), timeout: 20)
        let a = card("POST", name: "KEY_A"), b = card("POST", name: "KEY_B")
        async let first = approver.decide(a, audience: "x", now: { Date() })
        try await waitFor { seen.count == 1 }
        async let second = approver.decide(b, audience: "x", now: { Date() })
        try await Task.sleep(nanoseconds: 400_000_000)
        #expect(seen.count == 1, "the second card waits while the first is on screen")
        held.answer(.once)
        #expect(await first == .approved(digest: a.digest, jws: nil))
        try await waitFor { seen.count == 2 }
        #expect(seen.cards[1] == b)
        held.answer(.deny)
        guard case .refused(let code, _) = await second else { Issue.record("approved"); return }
        #expect(code == "approval-denied")
    }

    @Test func aCardThatWaitedTooLongIsAnswered408WithoutBeingShown() async throws {
        let seen = Presented(), held = HeldPanels(), clock = Clock()
        let l = try ApproverListener(token: token, presenter: seen.presenter(held.presenter), clock: { clock.now })
        defer { l.stop() }
        let port = try l.start()
        let approver = CardApprover(url: URL(string: "http://127.0.0.1:\(port)/card/\(token)")!, devices: try ApprovalDevices(jwks: []), timeout: 20)
        async let first = approver.decide(card("POST", name: "KEY_A"), audience: "x", now: { Date() })
        try await waitFor { seen.count == 1 }
        async let second = approver.decide(card("POST", name: "KEY_B"), audience: "x", now: { Date() })
        try await Task.sleep(nanoseconds: 300_000_000)
        clock.advance(105)   // the first card stays up; the second has 5 s of its 110 left when its turn comes
        held.answer(.once)
        _ = await first
        guard case .refused(let code, _) = await second else { Issue.record("approved"); return }
        #expect(code == "approval-timeout")
        #expect(seen.count == 1, "the second card was never shown")
    }

    @Test func aPanelThatAnswersTwiceIsHeardOnce() async throws {
        let seen = Presented()
        let l = try ApproverListener(token: token, presenter: seen.presenter({ _, _, done in done(.deny); done(.once) }))
        defer { l.stop() }
        let port = try l.start()
        let approver = CardApprover(url: URL(string: "http://127.0.0.1:\(port)/card/\(token)")!, devices: try ApprovalDevices(jwks: []), timeout: 20)
        guard case .refused(let code, _) = await approver.decide(card(), audience: "x", now: { Date() }) else { Issue.record("approved"); return }
        #expect(code == "approval-denied")
    }

    func waitFor(_ cond: @Sendable () -> Bool) async throws {
        for _ in 0..<200 { if cond() { return }; try await Task.sleep(nanoseconds: 25_000_000) }
        Issue.record("timed out waiting")
    }
}

/// A presenter that leaves the panel "on screen" until the test answers it.
final class HeldPanels: @unchecked Sendable {
    private let lock = NSLock()
    private var open: [@Sendable (ApproverChoice) -> Void] = []
    var presenter: ApproverListener.Presenter { { [self] _, _, done in lock.withLock { open.append(done) } } }
    func answer(_ c: ApproverChoice) { let d = lock.withLock { open.isEmpty ? nil : open.removeFirst() }; d?(c) }
}

final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var t = Date()
    var now: Date { lock.withLock { t } }
    func advance(_ s: TimeInterval) { lock.withLock { t = t.addingTimeInterval(s) } }
}
#endif
