import Foundation
import Security

/// One approval for a while (docs/specs/pass-design.md, build step 1: the use pass for reads). The menu bar app keeps
/// one `PassBook` in its memory and nowhere else: never a file, a setting or an environment variable (lesson 18:
/// nothing an agent can write grants a pass). Other processes ask the app over its socket, one decision at a time.
public struct UsePass: Equatable, Sendable {
    public enum Span: String, CaseIterable, Sendable {
        case quarter = "15m", halfHour = "30m", hour = "1h", fourHours = "4h"

        /// A use pass's command-line word, exactly: `15m`, `1h` or `4h`.
        public init?(argument: String) {
            guard let s = Span(rawValue: argument), s != .halfHour else { return nil }
            self = s
        }
        /// A full pass's: `15m`, `30m` or `1h`. A full pass changes the vault, so it is never longer than an hour.
        public init?(fullArgument: String) {
            guard let s = Span(rawValue: fullArgument), s != .fourHours else { return nil }
            self = s
        }
        public var seconds: TimeInterval {
            switch self {
            case .quarter: 900
            case .halfHour: 1800
            case .hour: 3600
            case .fourHours: 14400
            }
        }
        public var isFull: Bool { self != .fourHours }
        public static let standard = Span.hour
    }

    /// What a pass is asked to answer instead of a panel.
    public enum Use: Equatable, Sendable {
        case unlock
        /// A key handed to a program already bound to it, unchanged (`Policy.passCovers`), in `run` or a gate start.
        case key
        /// A held gate request's approval card. `consumer` is the card's own label (the agent can choose it): the
        /// pass binds to the first one it covers, so it can only narrow (SPEC 8.2: one gate session, one consumer).
        case card(method: String, consumer: String = "")
        /// An SSH signature: only with "also writes", as a write (a signature can be a git push or a login).
        case ssh

        var isWrite: Bool {
            switch self {
            case .unlock, .key: false
            case .card(let method, _): !(method == "GET" || method == "HEAD")
            case .ssh: true
            }
        }
    }

    public let id: String
    public let span: Span
    public let started: Date
    /// The program chain that asked for it, as the start panel showed it (from the kernel, not from the request).
    public let asker: String
    /// The end of the unlock window before the pass opened it, given back when the pass ends (`PassBook.unlockAfter`).
    public let priorUnlock: Date?
    /// "Also allow writes" was ticked in the start panel: write cards and SSH signs are covered until `writesUntil`.
    public let writes: Bool
    /// A full pass (step 3): the agent it is bound to. Vault changes from that agent's process tree are covered too.
    public let full: FullPass.RootID?

    public init(id: String, span: Span, started: Date, asker: String, priorUnlock: Date?, writes: Bool = false,
                full: FullPass.RootID? = nil) {
        self.id = id; self.span = span; self.started = started; self.asker = asker; self.priorUnlock = priorUnlock
        self.writes = writes; self.full = full
    }

    /// Writes are covered for the first hour at most (a 15 min pass: its whole span).
    public static let writeWindow: TimeInterval = 3600
    public var writesUntil: Date { started.addingTimeInterval(min(span.seconds, Self.writeWindow)) }

    public var until: Date { started.addingTimeInterval(span.seconds) }
    public func left(at now: Date) -> TimeInterval { max(0, until.timeIntervalSince(now)) }

    /// A card is a read when its method is GET or HEAD, exactly; OPTIONS and every other method count as writes, as
    /// `Gate.isWrite` and the card's own `isRead` have it. Writes and SSH signs need the writes tick, and only until
    /// `writesUntil`.
    func allows(_ use: Use, at now: Date) -> Bool {
        use.isWrite ? writes && now < writesUntil : true
    }

    /// A pass id as `newID` makes it: 16 lowercase hex digits. The gate takes nothing else into a receipt.
    public static func validID(_ s: String) -> Bool {
        s.utf8.count == 16 && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    public static func newID() -> String {
        var b = [UInt8](repeating: 0, count: 8)
        precondition(SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess, "no randomness")
        return b.map { String(format: "%02x", $0) }.joined()
    }
}

/// The holder's state: at most one pass, and how the last one ended.
public struct PassBook: Sendable {
    public enum Ending: String, Sendable, CaseIterable {
        case time = "its time ran out"
        case endPass = "ended by the user"
        case screenLocked = "the screen locked"
        case slept = "the Mac slept"
        case userSwitched = "another user took the screen"
        case vaultLocked = "the vault was locked"
        case gateClosed = "the gate that used it stopped"
        case appQuit = "Hushporter quit"
        case threeRefusals = "three requests were refused"
        case agentExited = "the agent stopped"
        case fullPassesOff = "full passes were switched off"
    }
    public enum Refusal: Error, Equatable, Sendable {
        /// A running pass is never extended or replaced: end it first.
        case running
    }
    /// What happens to the unlock window when a pass ends.
    public enum Unlock: Equatable, Sendable {
        case until(Date)
        case lock
        /// A lock, sleep or user switch already ended the window.
        case leave
    }

    public private(set) var current: UsePass?
    /// Decisions the running pass answered (keys, cards, SSH signs) and how many of them were writes. When either
    /// budget is spent the panels come back; the pass goes on for the rest.
    public private(set) var used = 0
    public private(set) var writesUsed = 0
    public static let requestBudget = 500
    public static let writeBudget = 50
    public private(set) var last: (id: String, ending: Ending)?

    public init() {}

    public mutating func start(_ span: UsePass.Span, asker: String, now: Date, priorUnlock: Date? = nil, writes: Bool = false,
                               full: FullPass.RootID? = nil, id: String = UsePass.newID()) throws -> UsePass {
        if let c = current {
            guard now >= c.until else { throw Refusal.running }
            end(.time)
        }
        let p = UsePass(id: id, span: span, started: now, asker: asker, priorUnlock: priorUnlock, writes: writes, full: full)
        current = p
        used = 0; writesUsed = 0
        return p
    }

    /// The pass that answers `use` now, or nil (then the panel shows). Time running out ends it here. A time before the
    /// start (the wall clock was set back) is not covered, so a clock change cannot stretch a pass.
    public mutating func covering(_ use: UsePass.Use, now: Date) -> UsePass? {
        guard let c = current else { return nil }
        if now >= c.until { end(.time); return nil }
        guard now >= c.started, c.allows(use, at: now) else { return nil }
        if use == .unlock { return c }
        guard used < Self.requestBudget, !use.isWrite || writesUsed < Self.writeBudget else { return nil }
        used += 1
        if use.isWrite { writesUsed += 1 }
        return c
    }

    @discardableResult
    public mutating func end(_ why: Ending) -> UsePass? {
        guard let c = current else { return nil }
        current = nil
        last = (c.id, why)
        return c
    }

    /// The unlock window a starting pass opens: at least its span, never shorter than a window already open.
    public static func unlockUntil(starting span: UsePass.Span, now: Date, current: Date?) -> Date {
        max(now.addingTimeInterval(span.seconds), current ?? .distantPast)
    }

    /// The unlock window after a pass ends: the one it found, if that has time left; otherwise locked. Endings that
    /// are themselves a lock leave it alone.
    public static func unlockAfter(_ why: Ending, prior: Date?, now: Date) -> Unlock {
        switch why {
        case .screenLocked, .slept, .userSwitched, .vaultLocked: return .leave
        case .time, .endPass, .gateClosed, .appQuit, .threeRefusals, .agentExited, .fullPassesOff:
            if let prior, prior > now { return .until(prior) }
            return .lock
        }
    }
}

/// No panel spam: one start panel waits at a time, and after a Deny or a timeout the same program chain is refused for
/// 60 seconds (every refusal is audited by the holder).
public struct PassStartGate: Sendable {
    public enum Wait: Equatable, Sendable {
        case panelOpen
        case coolingDown
    }
    public static let cooldown: TimeInterval = 60

    private var open: String?
    private var heldUntil: [String: Date] = [:]

    public init() {}

    public func mayAsk(chain: String, now: Date) -> Wait? {
        if open != nil { return .panelOpen }
        if let u = heldUntil[chain], now < u { return .coolingDown }
        return nil
    }

    public mutating func asking(chain: String) { open = chain }

    public mutating func answered(chain: String, approved: Bool, now: Date) {
        open = nil
        heldUntil = heldUntil.filter { $0.value > now }
        heldUntil[chain] = approved ? nil : now.addingTimeInterval(Self.cooldown)
    }
}

extension Policy {
    /// The `run` and gate-start hand-overs a use pass may answer: exactly those the rules would allow if the key did
    /// not ask every time. A program not bound to the key (`.ask`), a changed program (`.changed`), a curl host outside
    /// the rule and every refusal stay as they are. An automatic key that is already allowed needs no pass.
    public func passCovers(key: String, program: String, args: [String], fingerprint: String?) -> Bool {
        guard var rule = keys[key], rule.mode == .ask, rule.alwaysAsk != true else { return false }
        rule.mode = .automatic
        var p = self
        p.keys[key] = rule
        return p.decide(key: key, program: program, args: args, fingerprint: fingerprint) == .allow
    }
}

/// `hushporter rule NAME ...` and the "always ask" mark (pass step 2).
public enum RuleChange {
    /// Narrowing needs no Touch ID (ask, unbind, a Postgres temporary role), except on a key marked "always ask": every
    /// change to that one does, and so does setting or clearing the mark itself.
    /// `role`: the temporary database role the key has now. Another one can be a stronger one, so only the first is free.
    public static func needsTouchID(_ args: [String], alwaysAsk: Bool, role: String? = nil) -> Bool {
        guard args.count >= 2, !alwaysAsk, args[1] != "always-ask" else { return true }
        return !(args[1] == "ask" || args[1] == "unbind" || (args[1] == "pg-temp-role" && args.count == 3 && args[2] != "off" && (role == nil || role == args[2])))
    }

    /// "Always asks" must be true. A marked key that never asks (automatic for its programs, and no gate approval)
    /// would carry a mark that promises nothing, so the change that makes it so is refused. Nil: the rule is honest.
    public static func alwaysAskDishonest(_ r: KeyRule) -> String? {
        guard r.alwaysAsk == true, r.mode == .automatic, r.gate?.approve != true else { return nil }
        return "a key marked always-ask must ask: it is automatic and its gate approval is off. Make it ask first (hushporter rule NAME ask, or approve on), or turn always-ask off"
    }

    /// The mark does not move while a pass runs. `pass` is the holder's status answer; nil (no app) means no pass.
    public static func alwaysAskRefusal(pass: PassAnswer?) -> String? {
        if case .running? = pass { return "a pass is running: end it first (hushporter pass end), then change always-ask" }
        return nil
    }
}
