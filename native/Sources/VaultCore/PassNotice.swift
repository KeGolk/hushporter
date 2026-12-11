import Foundation

/// Pass step 5: the notifications when a pass starts and ends, and the quiet notice for the first write to each new
/// host in a pass. Worded as Ivan approved them (samples-ui-audit c955829, pass/step5/README.md). Names, hosts,
/// methods and counts only: never a value, a path or a request body.
public enum PassNotice {
    public enum Event: Equatable, Sendable {
        case started(UsePass)
        case ended(UsePass, PassBook.Ending, requests: Int, writes: Int, changes: Int)
        case firstWrite(host: String, key: String, method: String)
    }

    public struct Text: Equatable, Sendable {
        public var title: String
        public var body: String
        /// No sound.
        public var quiet: Bool
        public init(title: String, body: String, quiet: Bool) { self.title = title; self.body = body; self.quiet = quiet }
    }

    public static func text(_ e: Event) -> Text {
        switch e {
        case .started(let p):
            if let root = p.full {
                return .init(title: "Full pass started", body: "\(Display.safe(root.name)) can add, replace and forget keys for \(span(p.span)).", quiet: false)
            }
            let who = agent(p.asker)
            if !p.writes { return .init(title: "Pass started", body: "Reads for \(span(p.span)), for \(who). Rules still apply.", quiet: false) }
            if p.writesUntil < p.until {
                return .init(title: "Pass started", body: "Reads for \(span(p.span)) and writes for 1 hour, for \(who).", quiet: false)
            }
            return .init(title: "Pass started", body: "Reads and writes for \(span(p.span)), for \(who).", quiet: false)
        case .ended(let p, let why, let requests, let writes, let changes):
            let because = "It ended because \(reason(why))."
            if p.full != nil {
                let what = switch changes {
                case 0: "No vault changes."
                case 1: "1 vault change: review it in the summary."
                default: "\(changes) vault changes: review them in the summary."
                }
                return .init(title: "Full pass ended", body: "\(because) \(what)", quiet: false)
            }
            var counts = requests == 1 ? "1 request" : "\(requests) requests"
            if p.writes { counts += writes == 1 ? ", 1 write" : ", \(writes) writes" }
            return .init(title: "Pass ended", body: "\(because) \(counts).", quiet: false)
        case .firstWrite(let host, let key, let method):
            return .init(title: "Pass: first write to \(Display.safe(host))",
                         body: "\(Display.safe(key)), \(Display.safe(method)). More writes there go through without a card.", quiet: true)
        }
    }

    public static func reason(_ e: PassBook.Ending) -> String {
        switch e {
        case .time: "its time ran out"
        case .endPass: "you ended it"
        case .screenLocked: "the screen locked"
        case .slept: "the Mac slept"
        case .userSwitched: "another user took the screen"
        case .vaultLocked: "the vault was locked"
        case .gateClosed: "the gate that used it stopped"
        case .appQuit: "Hushporter quit"
        case .threeRefusals: "three requests were refused"
        case .agentExited: "the agent stopped"
        case .fullPassesOff: "full passes were switched off"
        }
    }

    static func span(_ s: UsePass.Span) -> String {
        switch s {
        case .quarter: "15 min"
        case .halfHour: "30 min"
        case .hour: "1 hour"
        case .fourHours: "4 hours"
        }
    }

    static let shells: Set<String> = ["zsh", "bash", "sh", "fish", "dash", "tcsh", "csh", "ksh", "login", "hushporter", "hushporter-gate"]

    /// The agent in a pass's asker chain ("Terminal > zsh > claude > hushporter"): the last program that is not a
    /// shell or ours. The names come from the kernel's paths, made safe to show.
    public static func agent(_ chain: String) -> String {
        let parts = chain.components(separatedBy: " > ")
        guard let name = parts.last(where: { !shells.contains($0) && !$0.isEmpty }) else { return "this agent" }
        return Display.safe(name)
    }

    /// The host a covered card writes to, or nil for a read (GET, HEAD) or an origin with no host.
    public static func writeHost(method: String, origin: String) -> String? {
        UsePass.Use.card(method: method).isWrite ? host(origin) : nil
    }

    /// The host of a gate card's origin ("https://api.stripe.com:8443" gives "api.stripe.com").
    public static func host(_ origin: String) -> String? {
        guard let h = URLComponents(string: origin)?.host, !h.isEmpty else { return nil }
        return h
    }
}
