import Foundation

/// Pass step 3, the full pass (docs/specs/pass-step3-note.md): what it binds to and which rule changes it covers.
/// Pure: the holder and the commands call these with what the kernel and the policy say.
public enum FullPass {
    /// Vault changes a full pass answers; when they are spent the panels come back and the pass runs on.
    public static let changeBudget = 20

    /// Shells and launchers between an agent and the `hushporter` it runs, by real path, skipped on the way up.
    static let shells: Set<String> = [
        "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "/bin/ksh", "/bin/tcsh", "/bin/csh", "/usr/bin/env", "/usr/bin/login",
        "/opt/homebrew/bin/bash", "/opt/homebrew/bin/zsh", "/opt/homebrew/bin/fish", "/usr/local/bin/bash", "/usr/local/bin/zsh",
        "/usr/local/bin/fish",
    ]
    /// A root that would cover far more than one agent: a terminal (every tab), a multiplexer, a remote login, the system.
    static let tooWideNames: Set<String> = ["tmux", "screen", "sshd", "launchd", "loginwindow", "mosh-server"]
    static let tooWideApps = ["/Terminal.app/", "/iTerm.app/", "/Ghostty.app/", "/WezTerm.app/", "/kitty.app/", "/Alacritty.app/",
                              "/Warp.app/", "/Hyper.app/", "/Tabby.app/"]

    public enum Root: Equatable, Sendable {
        case agent(ProcInfo)
        /// The first process above the shells is a terminal, a multiplexer or the system; named for the refusal.
        case tooWide(String)
        case none
    }

    /// The agent a full pass binds to. `above`: the asking `hushporter`'s ancestors from the kernel, nearest first,
    /// starting at its parent. Shells, `env`, `login` and our own binary (`own`, its real path, from the kernel) are
    /// skipped; the first other process is the agent, unless it is too wide to stand for one. Another program that is
    /// only named hushporter is not skipped: it is the agent's own, so the pass binds to it, never to something above.
    public static func root(above chain: [ProcInfo], own: String? = nil) -> Root {
        for p in chain {
            let name = (p.path as NSString).lastPathComponent
            if p.pid <= 1 || tooWideNames.contains(name) || tooWideApps.contains(where: p.path.contains) { return .tooWide(name) }
            if shells.contains(p.path) || (own != nil && p.path == own) { continue }
            return .agent(p)
        }
        return .none
    }

    /// One process, named so a reused pid never matches: the pid and the kernel's start time.
    public struct RootID: Codable, Equatable, Sendable {
        public var pid: pid_t
        public var start: UInt64
        public var name: String
        public init(pid: pid_t, start: UInt64, name: String) { self.pid = pid; self.start = start; self.name = name }
    }

    /// Whether a chain of (pid, start time) pairs, from the kernel, holds the root. An unreadable start time never
    /// matches.
    public static func holds(_ root: RootID, chain: [(pid_t, UInt64?)]) -> Bool {
        chain.contains { $0.0 == root.pid && $0.1 == root.start }
    }

    public enum Verdict: Equatable, Sendable {
        /// The pass answers; no panel.
        case covered
        /// Widens an existing key: the one panel a full pass still shows, naming what is new.
        case widen(String)
        /// Asks as it would with no pass.
        case asks(String)
    }

    /// A `hushporter rule NAME ...` change in a full pass. `args` are the command's words after `rule`; `before` is the
    /// key's rule now; `existing` says the key was in the policy when the pass started. Unknown rules ask.
    public static func classify(_ args: [String], before: KeyRule?, existing: Bool) -> Verdict {
        guard args.count >= 2, args[0] != "gate" else { return .asks("not a key rule a pass covers") }
        let name = args[0], verb = args[1], rest = Array(args.dropFirst(2))
        if before?.alwaysAsk == true { return .asks("\(name) always asks") }
        // A template naming another key pulls a stored secret into this one: never covered, new key or not.
        if rest.contains(where: { referencesOtherKey($0, own: name) }) { return .asks("a template names another key") }
        switch verb {
        case "bitwarden", "item", "login": return .asks("\(verb) pulls a stored secret into \(name)")
        case "always-ask": return .asks("the always-ask mark changes only with Touch ID")
        case "ask", "unbind", "placeholder-prefix", "drop-header": return .covered
        case "automatic":
            guard existing, let r = before else { return .covered }
            return r.mode == .automatic ? .covered : .widen("automatic mode")
        case "approve":
            guard existing, let r = before else { return .covered }
            if rest.first == "on" { return .covered }
            if rest.first == "off" { return r.gate?.approve == true ? .widen("turning approval off") : .covered }
            return .asks("not a rule a pass covers")
        case "pg-temp-role":
            guard existing, let r = before else { return .covered }
            guard let target = rest.first else { return .asks("not a rule a pass covers") }
            if target == "off" || target == "clear" { return r.gate?.pgTempRole != nil ? .widen("removing temporary Postgres role") : .covered }
            if let old = r.gate?.pgTempRole, old != target { return .widen("changing temporary Postgres role to \(target)") }
            return .covered
        default: break
        }
        let known: Set = ["hosts", "env-allow", "subcommands", "scope", "expires", "header", "query", "format", "add-header", "env",
                          "base-env", "body-handles", "sign", "mint", "postgres"]
        guard known.contains(verb) else { return .asks("not a rule a pass covers") }
        guard existing, let r = before else { return .covered }   // a key added in the pass: its first rules
        switch verb {
        case "hosts":
            let new = rest.map { $0.lowercased() }
            guard !new.isEmpty else { return .widen("any host") }
            // HIGH-06: an empty host list prevents gate swap; adding hosts enables new gate origins.
            if r.hosts.isEmpty { return .widen(new.joined(separator: ", ")) }
            let added = new.filter { !r.hosts.contains($0) }
            return added.isEmpty ? .covered : .widen(added.joined(separator: ", "))
        case "env-allow":
            let old = Set(r.envAllow ?? [])
            let added = rest.map { $0.uppercased() }.filter { !old.contains($0) }
            return added.isEmpty ? .covered : .widen("variables " + added.joined(separator: ", "))
        case "subcommands":
            guard let prog = rest.first, rest.count >= 2 else { return .asks("not a rule a pass covers") }
            let progName = (prog as NSString).lastPathComponent
            let old = r.subcommands?[prog] ?? r.subcommands?[progName]
            if rest[1] == "clear" { return old == nil ? .covered : .widen("any subcommand of \(progName)") }
            guard let old, !old.isEmpty else {
                // HIGH-06: listed programs default to refusing all subcommands when unconfigured; adding any widens.
                return ListedProgram.isListed(progName) ? .widen("subcommands of \(progName)") : .covered
            }
            let new = rest.dropFirst().map { $0.split(separator: " ").map(String.init) }
            let narrower = new.allSatisfy { n in old.contains { o in n.count >= o.count && Array(n.prefix(o.count)) == o } }
            return narrower ? .covered : .widen("more subcommands of \(progName)")
        case "scope":
            var i = 0
            while i + 1 < rest.count {
                let raw = rest[i + 1]
                let list = raw.split(separator: ",").map(String.init)
                switch rest[i] {
                case "methods":
                    let old = r.gate?.methods ?? []
                    if list.isEmpty || (!old.isEmpty && !list.allSatisfy({ old.contains($0.uppercased()) })) { return .widen("more methods") }
                case "paths":
                    let old = r.gate?.pathPrefixes ?? []
                    if list.isEmpty || (!old.isEmpty && !list.allSatisfy({ p in old.contains { under(p, $0) } })) { return .widen("more paths") }
                case "rate":
                    if raw == "off" || raw == "none" || raw == "0" {
                        if r.gate?.perMinute != nil { return .widen("no rate limit") }
                    } else if let n = Int(raw), n > 0 {
                        if let old = r.gate?.perMinute, n > old { return .widen("higher rate limit") }
                    } else { return .asks("not a rule a pass covers") }
                case "quota":
                    if raw == "off" || raw == "none" || raw == "0" {
                        if r.gate?.quota != nil { return .widen("no quota") }
                    } else if let n = Int(raw), n > 0 {
                        if let old = r.gate?.quota, n > old { return .widen("higher quota") }
                    } else { return .asks("not a rule a pass covers") }
                case "hours":
                    if raw == "off" || raw == "none" || raw == "any" {
                        if r.gate?.hours != nil { return .widen("no hours limit") }
                    } else if let old = r.gate?.hours, raw != old {
                        return .widen("different allowed hours")
                    }
                default: return .asks("not a rule a pass covers")
                }
                i += 2
            }
            return .covered
        case "expires":
            guard let arg = rest.first else { return .asks("not a rule a pass covers") }
            let old = r.gate?.expiresAt
            if arg == "never" { return old == nil ? .covered : .widen("no expiry") }
            guard let d = ISO8601DateFormatter().date(from: arg) else { return .asks("not a rule a pass covers") }
            return old.map { d <= $0 } ?? true ? .covered : .widen("a later expiry")
        case "body-handles":
            return rest.first == "refuse" ? .covered : .widen("handles passed in request bodies")
        default:
            return .widen("how and where \(name) is sent")
        }
    }

    /// A path scope under another, by whole segments (`/repos/me` is under `/repos`, `/reposx` is not).
    static func under(_ p: String, _ scope: String) -> Bool {
        p == scope || p.hasPrefix(scope.hasSuffix("/") ? scope : scope + "/")
    }

    static func referencesOtherKey(_ s: String, own: String) -> Bool {
        var rest = Substring(s)
        while let r = rest.range(of: "{key:") {
            let after = rest[r.upperBound...]
            let ref = after.prefix { $0 != "}" }
            if String(ref) != own { return true }
            rest = after.dropFirst(ref.count)
        }
        return false
    }
}

/// What a full pass changed, written by the holder before each change so the summary can list it and Undo can put
/// it back. Kept in the keychain item `FullPassJournal.account`; replaced and forgotten values in sealed tombstones
/// (`tombstone(pass:seq:)`). Both names start with `_`, so no command that takes a key name can reach them.
public struct FullPassJournal: Codable, Equatable, Sendable {
    public static let account = "_pass.journal"
    public static func tombstone(pass: String, seq: Int) -> String { "_pass.t.\(pass).\(seq)" }

    public struct Entry: Codable, Equatable, Sendable {
        public enum Kind: String, Codable, Sendable { case added, replaced, forgot, rule }
        public var seq: Int
        public var pass: String
        public var kind: Kind
        public var key: String
        /// The summary line ("approve on", "api.github.com, uploads.example.net"). Never a value.
        public var what: String
        public var ruleBefore: KeyRule?
        public var hadValue: Bool
        public var tombstone: String?
        /// A person approved it in a panel (a widening, or a change that always asks); not counted in the budget.
        public var byPerson: Bool
        /// The `hushporter` process the seq was handed to (pid and kernel start time): the only one that may drop it.
        public var maker: Maker?
        public struct Maker: Codable, Equatable, Sendable {
            public var pid: pid_t
            public var start: UInt64
            public init(pid: pid_t, start: UInt64) { self.pid = pid; self.start = start }
        }
        public init(seq: Int, pass: String, kind: Kind, key: String, what: String, ruleBefore: KeyRule?, hadValue: Bool,
                    tombstone: String?, byPerson: Bool, maker: Maker? = nil) {
            self.seq = seq; self.pass = pass; self.kind = kind; self.key = key; self.what = what; self.ruleBefore = ruleBefore
            self.hadValue = hadValue; self.tombstone = tombstone; self.byPerson = byPerson; self.maker = maker
        }
    }

    public var pass: String
    public var agent: String
    public var started: Date
    public var ended: Date?
    public var ending: String?
    public var requests = 0
    public var writes = 0
    public var entries: [Entry] = []

    public init(pass: String, agent: String, started: Date) { self.pass = pass; self.agent = agent; self.started = started }

    public struct Mismatch: Error, Equatable {}

    public struct UndoStep: Equatable, Sendable {
        public enum Value: Equatable, Sendable { case keep, delete, restore(from: String) }
        public var key: String
        /// The rule to put back; nil: the key had none, so its rule goes.
        public var rule: KeyRule?
        public var value: Value
        public init(key: String, rule: KeyRule?, value: Value) { self.key = key; self.rule = rule; self.value = value }
    }

    /// One step per key the pass touched, back to how it was before the pass's first change to it. Throws if any
    /// entry or tombstone belongs to another pass: nothing is restored from a journal that is not wholly this pass's.
    public func undoSteps() throws -> [UndoStep] {
        for e in entries {
            guard e.pass == pass else { throw Mismatch() }
            if let t = e.tombstone, t != Self.tombstone(pass: pass, seq: e.seq) { throw Mismatch() }
        }
        var order: [String] = []
        var first: [String: Entry] = [:]
        var firstValue: [String: Entry] = [:]
        for e in entries.sorted(by: { $0.seq < $1.seq }) {
            if first[e.key] == nil { first[e.key] = e; order.append(e.key) }
            if firstValue[e.key] == nil, e.kind == .replaced || e.kind == .forgot { firstValue[e.key] = e }
        }
        return order.map { k in
            let f = first[k]!
            let value: UndoStep.Value
            if !f.hadValue { value = .delete }
            else if let v = firstValue[k], let t = v.tombstone { value = .restore(from: t) }
            else { value = .keep }
            return UndoStep(key: k, rule: f.ruleBefore, value: value)
        }
    }
}
