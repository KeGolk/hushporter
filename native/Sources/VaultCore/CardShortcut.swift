import Foundation

/// Pass step 4 (docs/specs/pass-design.md): "Start a 1 hour pass for AGENT (reads)" on an approval card. Only ever a
/// use pass for reads, never the card's default. The click approves nothing: it asks the holder to start a pass, the
/// holder shows its own start panel with Touch ID, and the card is answered only by the pass that panel started.
public enum CardShortcut {
    /// What the shortcut asks the holder for.
    public static let request = PassRequest.start(.hour, writes: false)

    /// The card's own answer for the shortcut. `ApproverChoice` reads it as a denial, so it can never approve.
    public static let answer = "pass"
    public static func isShortcut(_ viewAnswer: String?) -> Bool { viewAnswer == answer }

    /// Below this many seconds left, the card is not shown again: the request times out as if nobody answered.
    public static let minimumLeft: TimeInterval = 3

    /// Offered on cards a reads pass would answer (GET and HEAD exactly, as `UsePass.Use.isWrite` has it), never for a
    /// key that always asks, and never while a pass runs (one that runs and did not answer this card would refuse).
    public static func offers(method: String, alwaysAsk: Bool, passRunning: Bool) -> Bool {
        !alwaysAsk && !passRunning && !UsePass.Use.card(method: method).isWrite
    }

    public enum Next: Equatable, Sendable {
        /// The pass just started answered the card.
        case passed(String)
        /// Show the card again, for the seconds the request has left.
        case showCard(seconds: TimeInterval)
        case timedOut
    }

    /// After the start panel: `start` is the holder's answer to `request`, `covered` its answer to the card asked
    /// right after. Only a pass this click started, covering this card, answers it.
    public static func next(start: PassAnswer?, covered: String?, left: TimeInterval) -> Next {
        if case .started(let id, _)? = start, covered == id { return .passed(id) }
        return left >= minimumLeft ? .showCard(seconds: left) : .timedOut
    }

    /// As the broker asks it: offered only when the holder answers that no pass runs. No answer means no holder to
    /// start one, so nothing is offered.
    public static func offers(method: String, alwaysAsk: Bool, status: PassAnswer?) -> Bool {
        status == PassAnswer.none && offers(method: method, alwaysAsk: alwaysAsk, passRunning: false)
    }

    /// The click, after the card has closed: ask the holder for `request` (it shows its own start panel, so the wait
    /// is up to the card's time left, 2 to 95 seconds), and only if it started a pass ask whether this card is covered.
    /// `leftNow` is the request's time left once the holder has answered.
    public static func follow(left: TimeInterval, ask: (PassRequest, TimeInterval) -> PassAnswer?,
                              covers: () -> String?, leftNow: () -> TimeInterval) -> Next {
        let start = ask(request, max(2, min(95, left)))
        var covered: String?
        if case .started? = start { covered = covers() }
        return next(start: start, covered: covered, left: leftNow())
    }
}
