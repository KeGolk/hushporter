/// What the per-use approval panel of `run` and `gate` answered (ApproveFlow in Flows.swift). The panel finishes with
/// "always" or "once" when it shows the "Always allow" tick box, with "ok" when it does not (any key set to ask every
/// time), and with nil for Cancel, the Esc key or the timeout. Until this type, "ok" read as cancelled: a good touch on
/// a panel for an ask-every-time key printed "you declined KEYS for PROGRAM" and the program never started (reported
/// 2026-10-29, hit again 2026-11-11 by Ninewave's crew roll, whose token asks every time).
public enum RunAnswer: Equatable, Sendable {
    case cancelled, once, always

    public init(panel answer: String?) {
        switch answer {
        case "always": self = .always
        case "once", "ok": self = .once
        default: self = .cancelled
        }
    }
}
