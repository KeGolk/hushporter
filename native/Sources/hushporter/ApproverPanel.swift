import AppKit
import SwiftUI
import VaultCore

/// The Mac's approval panel for `hushporter gate` (SPEC 8): the card, and Touch ID inside it.
enum ApproverPanel {
    nonisolated(unsafe) static var listener: ApproverListener?
    /// Item 5: when each agent last had a card approved (main thread only).
    nonisolated(unsafe) static var lastApproved: [String: Date] = [:]

    /// 32 random bytes as 64 hex digits: the secret in the card address. Nil if the system has no randomness.
    static func newToken() -> String? {
        var b = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess else { return nil }
        return b.map { String(format: "%02x", $0) }.joined()
    }

    /// Shows one card in its own panel, with its own TouchApproval (one LAContext per card), on the main thread. The
    /// listener calls this for the next card only after `done` for the one before, and PanelHost has taken the
    /// previous panel off the screen by then (a second evaluation running at once was cancelled with -4).
    /// Shown from the run loop (`PanelHost.onMain`), never from a DispatchQueue.main block: inside one, the card's
    /// Touch ID never started and every card timed out (2026-12-08, 0.5.0-rc.3 live).
    static let presenter: ApproverListener.Presenter = { card, seconds, done in show(card, seconds, nil, done) }

    /// Shows a card. With `shortcut`, the card offers "Start a 1 hour pass" (pass step 4); a click closes the card,
    /// answers nothing, and runs `shortcut` off the main thread with the seconds the request has left.
    typealias Shortcut = @Sendable (TimeInterval) -> Void
    typealias CardShow = @Sendable (ApprovalCard, TimeInterval, Shortcut?, @escaping @Sendable (ApproverChoice) -> Void) -> Void
    static let show: CardShow = { card, seconds, shortcut, done in
        // Read off the main thread, like the pass check in `passing`.
        let alwaysAsk = Store.policy().keys[card.name]?.alwaysAsk == true
        Loc.refreshSetting()
        PanelHost.onMain {
            let deadline = Date().addingTimeInterval(seconds)
            let wait = TouchTiming.armDelay(method: card.method, consumer: card.consumer, lastApproved: lastApproved, now: Date())
            let watch = TouchWatch()
            var watchAfter = wait + 3
            #if DEBUG
            if let w = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_TOUCH_WATCH_AFTER"].flatMap(Double.init) { watchAfter = w }
            #endif
            let answer = PanelHost.run(width: 440, timeout: seconds, touchWatch: (watch, watchAfter)) { finish in
                ApprovalCardView(card: card, deadline: deadline, armAfter: wait, watch: watch, offerPass: shortcut != nil,
                                 alwaysAsk: alwaysAsk, finish: finish)
            }
            if let shortcut, CardShortcut.isShortcut(answer) {
                let left = deadline.timeIntervalSinceNow
                DispatchQueue.global(qos: .userInitiated).async { shortcut(left) }
                return
            }
            let choice = ApproverChoice(viewAnswer: answer)
            if choice != .deny && choice != .timedOut { lastApproved[card.consumer] = Date() }
            audit(card, choice)
            done(choice)
        }
    }

    /// A use pass (docs/specs/pass-design.md) answers a card once, with no panel, when the menu bar app holds a running
    /// pass and says so over its socket: reads always, writes only when the pass's writes box was ticked and in its
    /// first hour, and only for the gate and consumer the pass is bound to (SPEC 8.2). A key marked "always ask" is
    /// never answered by a pass. Asked off the main thread (the listener's), one card at a time and never cached. No
    /// holder, any doubt: the card is shown as before.
    ///
    /// Pass step 4: with no pass running, a read card for a key that does not always ask offers "Start a 1 hour pass
    /// for AGENT (reads)". The click asks the holder to start a reads pass; the holder shows its own start panel, with
    /// its own Touch ID. Only the pass that panel started, asked about this card right after, answers it. Anything
    /// else (cancelled, no holder, a pass that does not cover the card) shows the card again for the time left.
    static func passing(_ show: @escaping CardShow) -> ApproverListener.Presenter {
        @Sendable func ask(_ card: ApprovalCard, _ seconds: TimeInterval, _ done: @escaping @Sendable (ApproverChoice) -> Void) {
            let deadline = Date().addingTimeInterval(seconds)
            let alwaysAsk = Store.policy().keys[card.name]?.alwaysAsk == true
            let use = UsePass.Use.card(method: card.method, consumer: card.consumer)
            if !alwaysAsk, let id = PassClient.covers(use) {
                audit(card, .passed(id))
                done(.passed(id))
                firstWrite(card, pass: id)
                return
            }
            let offer = CardShortcut.offers(method: card.method, alwaysAsk: alwaysAsk, status: PassClient.ask(.status))
            @Sendable func clicked(_ left: TimeInterval) {
                switch CardShortcut.follow(left: left, ask: { PassClient.ask($0, timeout: $1) }, covers: { PassClient.covers(use) },
                                           leftNow: { deadline.timeIntervalSinceNow }) {
                case .passed(let id): audit(card, .passed(id)); done(.passed(id))
                case .showCard(let s): ask(card, s, done)
                case .timedOut: audit(card, .timedOut); done(.timedOut)
                }
            }
            show(card, deadline.timeIntervalSinceNow, offer ? clicked : nil, done)
        }
        return { card, seconds, done in ask(card, seconds, done) }
    }

    /// Pass step 5: the first write a pass lets through to each host gets a quiet notice instead of a card. One
    /// broker serves one gate session, and a pass binds to one gate session, so this set is per pass in practice.
    nonisolated(unsafe) static var wroteTo: Set<String> = []
    static let wroteLock = NSLock()
    static func firstWrite(_ card: ApprovalCard, pass id: String) {
        guard let host = PassNotice.writeHost(method: card.method, origin: card.origin) else { return }
        let first = wroteLock.withLock { wroteTo.insert(id + " " + host).inserted }
        if first { Notifier.pass(.firstWrite(host: host, key: card.name, method: card.method)) }
    }

    /// One audit line per card answer, the timed-out and denied ones included. The key's name, the agent, the method
    /// and the site; never the path (its query can carry anything), the body or a value.
    static func audit(_ card: ApprovalCard, _ choice: ApproverChoice) {
        let (outcome, what): (String, String) = switch choice {
        case .once: ("allowed", "approved once")
        case .remember(let n): ("allowed", "approved for \(n) reads")
        case .deny: ("refused", "denied")
        case .timedOut: ("cancelled", "timed out, nobody answered")
        case .passed: ("allowed", "answered by the use pass")
        }
        // The agent and the site came from the gate's card, checked only for their shape: made safe for any terminal
        // or view that shows the log, as the card shows them.
        let pass: String? = if case .passed(let id) = choice { id } else { nil }
        Audit.log(.init(kind: "gate", key: card.name, program: Display.safe(card.consumer), outcome: outcome,
                        reason: "approval card \(what): \(card.method) \(Display.safe(card.origin))", pass: pass))
    }

    /// Runs the AppKit run loop on the main thread for good: panels are shown from it while `Spawn.run` waits for the
    /// gate on another thread, which ends the process with the gate's exit code. A blocked main thread froze a panel
    /// on screen (scripts/panelcheck).
    @MainActor static func serve() -> Never {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        PanelHost.installEditMenu(app)
        app.run()
        exit(1)   // run() returns only if something stops the app; the gate's end is `exit` from the waiting thread
    }
}
