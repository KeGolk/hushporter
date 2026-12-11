import Foundation

// M14: the Get Started card, as plain logic. Facts in, six step states out. Nothing here reads the vault, a file or
// the keychain, and nothing here holds a key value: the card handles names, counts, hosts and dates only.

/// The six required steps, in order (spec m14 section 4). The raw value is the number on screen.
public enum SetupStep: Int, CaseIterable, Identifiable, Sendable {
    case touchID = 1, keys, agents, call, backup, locks
    public var id: Int { rawValue }

    /// English titles are the catalog keys; `SetupCopy.title` gives the shown text.
    public var titleKey: String {
        switch self {
        case .touchID: return "Check Touch ID"
        case .keys: return "Add your keys"
        case .agents: return "Connect your agents"
        case .call: return "Watch a protected call"
        case .backup: return "Back up your vault"
        case .locks: return "Choose when it locks"
        }
    }

    /// The one or two lines under an open step.
    public var lineKey: String {
        switch self {
        case .touchID: return "Touch ID approves every key an agent asks for. Check that it works on this device."
        case .keys: return "Move keys out of plain files, or add one by hand. Values go straight to your keychain."
        case .agents: return "Hushporter adds itself to each agent's settings. A backup of every file is kept."
        case .call: return "Ask your agent to use a key. You will see the call here; the agent only ever sees the key's name."
        case .backup: return "Encrypted with a passphrase you choose. Keep it on another disk."
        case .locks: return "Also locks when your device locks or sleeps."
        }
    }

    /// Touch ID is not skippable (every later step depends on it). Keys are not skippable either: the spec lets a user
    /// skip only once one key exists, and one key is already "done". The lock step finishes by picking an hour.
    public var skippable: Bool { self == .agents || self == .call || self == .backup }
}

public enum SetupMark: Equatable, Sendable { case open, done, skipped }

/// Names only: which key, through which program, to which host.
public struct SetupFirstCall: Codable, Equatable, Sendable {
    public var key: String
    public var program: String?
    public var host: String?
    public init(key: String, program: String? = nil, host: String? = nil) { self.key = key; self.program = program; self.host = host }
}

/// What the card remembers, in the policy settings (the policy lives in the keychain, so an agent cannot write it).
/// Dates, step numbers and names. Never a value. Every field is optional on disk, so a policy saved by an older build
/// decodes and this one never fails a whole policy read.
public struct SetupRecord: Codable, Equatable, Sendable {
    /// First window open after a fresh install. Set once; never back-filled for an install that already had keys.
    public var startedAt: Date?
    public var touchCheckedAt: Date?
    /// First allowed agent use after `startedAt`.
    public var firstCallAt: Date?
    public var firstCall: SetupFirstCall?
    /// A backup the card ran (a backup made elsewhere is read from the audit log).
    public var backupAt: Date?
    public var locksChosenAt: Date?
    /// Step numbers skipped.
    public var skipped: [Int]
    /// "Don't show again", or Done.
    public var hidden: Bool
    public var finishedAt: Date?
    /// Preferences, "Show again": the card shows even on an install that was already working.
    public var shownAgain: Bool

    public init(startedAt: Date? = nil, touchCheckedAt: Date? = nil, firstCallAt: Date? = nil, firstCall: SetupFirstCall? = nil,
                backupAt: Date? = nil, locksChosenAt: Date? = nil, skipped: [Int] = [], hidden: Bool = false,
                finishedAt: Date? = nil, shownAgain: Bool = false) {
        self.startedAt = startedAt; self.touchCheckedAt = touchCheckedAt; self.firstCallAt = firstCallAt
        self.firstCall = firstCall; self.backupAt = backupAt; self.locksChosenAt = locksChosenAt
        self.skipped = skipped; self.hidden = hidden; self.finishedAt = finishedAt; self.shownAgain = shownAgain
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        startedAt = try c.decodeIfPresent(Date.self, forKey: .startedAt)
        touchCheckedAt = try c.decodeIfPresent(Date.self, forKey: .touchCheckedAt)
        firstCallAt = try c.decodeIfPresent(Date.self, forKey: .firstCallAt)
        firstCall = try c.decodeIfPresent(SetupFirstCall.self, forKey: .firstCall)
        backupAt = try c.decodeIfPresent(Date.self, forKey: .backupAt)
        locksChosenAt = try c.decodeIfPresent(Date.self, forKey: .locksChosenAt)
        skipped = try c.decodeIfPresent([Int].self, forKey: .skipped) ?? []
        hidden = try c.decodeIfPresent(Bool.self, forKey: .hidden) ?? false
        finishedAt = try c.decodeIfPresent(Date.self, forKey: .finishedAt)
        shownAgain = try c.decodeIfPresent(Bool.self, forKey: .shownAgain) ?? false
    }

    /// Time to first protected call, whole minutes, or nil when it was not measured: no start (an install that already
    /// had keys), no call, or a clock that ran backwards. Local only; nothing sends it anywhere.
    public var minutesToFirstCall: Int? {
        guard let a = startedAt, let b = firstCallAt, b >= a else { return nil }
        return Int(b.timeIntervalSince(a) / 60)
    }
}

public enum SetupAgentKind: Equatable, Sendable { case connected, willAdd, byHand, modOff }

/// One agent chip. Agents that are not installed are never listed.
public struct SetupAgentFact: Equatable, Sendable, Identifiable {
    public var name: String
    public var kind: SetupAgentKind
    /// What to add by hand (a config snippet: names and a path, no value), for `.byHand`.
    public var snippet: String?
    public var id: String { name }
    public init(name: String, kind: SetupAgentKind, snippet: String? = nil) { self.name = name; self.kind = kind; self.snippet = snippet }
}

/// Everything the step logic is allowed to know.
public struct SetupFacts: Sendable {
    public var record: SetupRecord
    /// The build can read the vault. When it cannot, the red banner is the only message.
    public var vaultReadable = true
    public var storedKeys = 0
    public var agents: [SetupAgentFact] = []
    /// A backup found in the audit log, when the card did not run it.
    public var backupSeenAt: Date?
    public init(record: SetupRecord = SetupRecord(), vaultReadable: Bool = true, storedKeys: Int = 0,
                agents: [SetupAgentFact] = [], backupSeenAt: Date? = nil) {
        self.record = record; self.vaultReadable = vaultReadable; self.storedKeys = storedKeys; self.agents = agents; self.backupSeenAt = backupSeenAt
    }
}

public struct SetupResult: Equatable, Sendable {
    public var marks: [SetupStep: SetupMark]
    /// The first step still open.
    public var current: SetupStep?
    public var doneCount: Int
    /// The card is on screen (the end row counts).
    public var shows: Bool
    /// Every required step is done or skipped: the card shrinks to its one-row end state.
    public var ended: Bool
    public func mark(_ s: SetupStep) -> SetupMark { marks[s] ?? .open }
}

public enum SetupGuide {
    /// The six step states from facts. "Done" is a fact, never a guess (spec section 4); a step that does not apply is
    /// never shown as done.
    public static func evaluate(_ f: SetupFacts) -> SetupResult {
        let r = f.record
        var marks: [SetupStep: SetupMark] = [:]
        // A first call that predates the start of setup is not the first call of this setup.
        let callOK = r.firstCallAt.map { at in r.startedAt.map { at >= $0 } ?? true } ?? false
        let done: [SetupStep: Bool] = [
            .touchID: r.touchCheckedAt != nil,
            .keys: f.storedKeys >= 1,
            .agents: f.agents.contains { $0.kind == .connected },
            .call: callOK,
            .backup: r.backupAt != nil || f.backupSeenAt != nil,
            .locks: r.locksChosenAt != nil,
        ]
        for s in SetupStep.allCases {
            if done[s] == true { marks[s] = .done }
            else if s.skippable, r.skipped.contains(s.rawValue) { marks[s] = .skipped }
            else { marks[s] = .open }
        }
        let current = SetupStep.allCases.first { marks[$0] == .open }
        let doneCount = marks.values.filter { $0 == .done }.count
        let ended = current == nil

        // An install that was already working when this build arrived (keys stored, an agent connected, no setup started)
        // never sees the card, unless the person asks for it in Preferences.
        let working = r.startedAt == nil && !r.shownAgain && f.storedKeys >= 1 && f.agents.contains { $0.kind == .connected }
        let shows = f.vaultReadable && !r.hidden && r.finishedAt == nil && !working
        return SetupResult(marks: marks, current: current, doneCount: doneCount, shows: shows, ended: ended)
    }

    /// The first window open of a fresh install starts the clock: no record yet and nothing in the vault. An install
    /// that already holds keys is not back-filled, so the metric is only claimed for real first runs.
    public static func shouldStart(record: SetupRecord?, storedKeys: Int) -> Bool {
        record == nil && storedKeys == 0
    }

    /// A call counts only if it came after setup started. Returns the record with the call noted, or nil when there is
    /// nothing to change.
    public static func noting(call: SetupFirstCall, at: Date, in r: SetupRecord) -> SetupRecord? {
        guard r.firstCallAt == nil, !r.skipped.contains(SetupStep.call.rawValue), let start = r.startedAt, at >= start else { return nil }
        var out = r
        out.firstCallAt = at
        out.firstCall = call
        return out
    }

    /// Which audit lines are a protected call by an agent: a key handed to a program (`run`, which is also how the gate and
    /// the MCP server start) or filled by the browser, allowed, with a key name. A key test run from the card (`check`),
    /// a store or a rule change is not.
    public static func isProtectedCall(kind: String, outcome: String, key: String?) -> Bool {
        guard outcome == "allowed", let key, !key.isEmpty else { return false }
        return kind == "run" || kind == "gate"
    }

    // MARK: facts from files and plans (names only)

    public enum ClaudeCodeState: Equatable, Sendable { case notInstalled, connected, modOff }

    /// `files` maps a path as shown (`~/.claude/settings.json`) to its contents; missing files are left out. Claude Code
    /// counts as connected when the Hushporter mod is enabled (the same test as `doctor agents`).
    public static func claudeCode(files: [String: String]) -> ClaudeCodeState {
        let settings = ["~/.claude/settings.json", "~/.claude/settings.local.json"]
        guard (settings + ["~/.claude.json"]).contains(where: { files[$0] != nil }) else { return .notInstalled }
        let enabled = settings.contains { path in
            guard let t = files[path], let o = (try? JSONSerialization.jsonObject(with: Data(t.utf8))) as? [String: Any] else { return false }
            return (o["enabledPlugins"] as? [String: Any])?["hushporter@hushporter"] as? Bool == true
        }
        return enabled ? .connected : .modOff
    }

    /// The chips, Claude Code first, then the agents of `AgentConnect.plan` in its order. Not-installed agents are left out.
    public static func agentFacts(claude: ClaudeCodeState, plan: [AgentConnect.Step]) -> [SetupAgentFact] {
        var out: [SetupAgentFact] = []
        switch claude {
        case .notInstalled: break
        case .connected: out.append(.init(name: "Claude Code", kind: .connected))
        case .modOff: out.append(.init(name: "Claude Code", kind: .modOff))
        }
        for s in plan {
            switch s.state {
            case .notInstalled: continue
            case .connected: out.append(.init(name: s.agent.name, kind: .connected))
            case .willAdd: out.append(.init(name: s.agent.name, kind: .willAdd))
            case .byHand(let snippet): out.append(.init(name: s.agent.name, kind: .byHand, snippet: snippet))
            }
        }
        return out
    }

    /// The agent a program name stands for, or nil. Only names an agent runs under; any other program is "an agent".
    public static func agentName(program: String?) -> String? {
        guard let p = program.map({ ($0 as NSString).lastPathComponent.lowercased() }) else { return nil }
        switch p {
        case "claude": return "Claude Code"
        case "cursor", "cursor-agent": return "Cursor"
        case "codex": return "Codex"
        case "gemini": return "Gemini CLI"
        case "windsurf": return "Windsurf"
        case "zed": return "Zed"
        default: return nil
        }
    }

    /// The prompt to paste in an agent: a key name and a host, nothing else. English on purpose: the agent reads it.
    public static func prompt(key: String, host: String?) -> String {
        if host == "api.github.com" { return "Use \(key) to show my GitHub username." }
        if let host { return "Use \(key) to make one read request to \(host) and tell me the status." }
        return "Use \(key) once and tell me whether it worked."
    }

    /// `hushporter status` line, or nil for an install with no setup record.
    public static func statusLine(_ r: SetupRecord?) -> String? {
        guard let r else { return nil }
        guard r.hidden || r.finishedAt != nil else { return "setup: not finished" }
        if let m = r.minutesToFirstCall { return "setup: done, first protected call \(m) min after install" }
        return "setup: done"
    }
}

/// A found plain file: what the "Find keys in files" step lists (names and counts, never a value).
public struct SetupFileRow: Equatable, Sendable, Identifiable {
    /// `~/.secrets` for a whole folder, else the file as shown (`~/Projects/site/.env`).
    public var display: String
    public var keys: Int
    public var files: Int
    /// The files `import` is given when this row is moved, as shown (`~/...`).
    public var paths: [String]
    public var checked = true
    public var id: String { display }
    public init(display: String, keys: Int, files: Int, paths: [String], checked: Bool = true) {
        self.display = display; self.keys = keys; self.files = files; self.paths = paths; self.checked = checked
    }
}

public enum SetupFiles {
    /// Whether `import FILE` can move this file: a `.env` or `.env.*` file, or a file of the plain-secrets folder. Anything
    /// else (an `.npmrc`, a config) is listed by `find` but is not KEY=value, so the card leaves it out.
    static func movable(_ displayPath: String) -> Bool {
        let name = (displayPath as NSString).lastPathComponent
        return name == ".env" || name.hasPrefix(".env.") || displayPath.hasPrefix("~/.secrets/")
    }

    /// Rows from the names-only findings of `hushporter find`: one per `.env` file, and one for the plain-secrets folder.
    /// Test keys and protected or short-lived findings are not offered (the same `offered` rule the scanner uses).
    public static func rows(from findings: [SecretFinding]) -> [SetupFileRow] {
        var order: [String] = []
        var count: [String: Int] = [:]
        var paths: [String: Set<String>] = [:]
        for f in findings where f.offered && movable(f.path) {
            let group = f.path.hasPrefix("~/.secrets/") ? "~/.secrets" : f.path
            if count[group] == nil { order.append(group) }
            count[group, default: 0] += 1
            paths[group, default: []].insert(f.path)
        }
        return order.map { SetupFileRow(display: $0, keys: count[$0]!, files: paths[$0]!.count, paths: paths[$0]!.sorted()) }
    }

    /// The keys the checked rows would move.
    public static func total(_ rows: [SetupFileRow]) -> Int { rows.filter(\.checked).reduce(0) { $0 + $1.keys } }

    /// What `hushporter import` prints on success: `moved 12 keys: A B C`. Returns the count, or nil for any other line.
    public static func movedCount(_ line: String) -> Int? {
        let parts = line.split(separator: " ")
        guard parts.count >= 3, parts[0] == "moved", parts[2].hasPrefix("key"), let n = Int(parts[1]) else { return nil }
        return n
    }
}

/// Every word the card shows, from the catalog (`Localizable.xcstrings`) through `L`. The English text is the key.
public enum SetupCopy {
    public static func title(_ s: SetupStep) -> String { L(s.titleKey) }
    public static func line(_ s: SetupStep) -> String { L(s.lineKey) }

    public static let header = "Set up Hushporter"
    public static let subhead = "About five minutes. Ends with an agent making a call you can watch."

    /// Every plain English key the card uses (plurals and fills are in `pluralKeys`). A test checks each one has both Serbian texts.
    public static let keys: [String] = SetupStep.allCases.flatMap { [$0.titleKey, $0.lineKey] } + [
        header, subhead,
        "Hide for now", "Don't show again", "Setup options",
        "Find keys in files…", "Add a key", "Look in another folder…", "Looking…",
        "Skip for now", "Skipped", "Done", "You're set.",
        "Also:", "Import passwords from another app", "Check your logins' health",
        "Touch ID works", "Not approved. Try again when ready.", "This Mac approves with your Mac password",
        "%1$@ connected", "%1$@ and %2$@ connected", "Turn on the Claude Code mod", "No agents found on this device. Install one, then come back here.",
        "Add this to %1$@'s settings:", "Copy", "%1$@, add by hand", "%1$@, mod off", "%1$@, connected", "%1$@, will be connected",
        "Copy a prompt to try", "Copy again", "Copied", "Test from here",
        "Waiting for your agent. Paste the prompt in Claude Code.", "Waiting", "Prompt copied: %1$@",
        "%1$@ used", "with", "The value stayed in your keychain.", "See it in Activity", "An agent",
        "%1$@ used %2$@ %3$@ min after install", "%1$@ used %2$@",
        "%1$@ accepted %2$@ (%3$@)", "%1$@ turned %2$@ away (%3$@)", "No answer from %1$@ for %2$@",
        "Back up…", "Backed up today", "Backed up yesterday",
        "Keep %1$@ h", "Locks after %1$@ h", "%1$@ h", "Stay unlocked for",
        "No keys found in plain files. Pick a folder to look in.", "Could not look in those files.", "Not moved. Nothing was changed.",
        "The agents could not be connected. Nothing was changed.", "Could not turn the mod on.", "Not backed up.",
        "Pick a key with a host to test it.", "Add a key first.", "selected", "not selected",
        "Delete the files…", "The files were moved to the Trash.",
        "Move the files to the Trash?", "The keys are in your vault. You can take the files back out of the Trash.", "Move to Trash", "Cancel",
        "Your first protected call came %1$@ min after install.", "Your first protected call came under a minute after install.",
        "Setup done. Try a protected call any time from Keys.",
        "%1$@ in %2$@", "Step %1$@ of 6, %2$@, %3$@", "done", "done, %1$@", "skipped", "current", "to do",
        "Setup guide", "Walk through the first steps again.", "Show again",
    ]

    /// Plural entries and the English `one` and `other` forms they must have in the catalog.
    public static let pluralKeys: [String] = [
        "%lld keys in your vault", "%lld keys", "%lld files", "Move %lld keys into the vault", "Connect %lld agents",
        "%1$@, %2$@ and %lld more connected", "%lld of 6", "%lld of 6 steps done", "Moved %lld keys. The files are unchanged.",
        "Backed up %lld days ago",
    ]

    /// "Claude Code, Cursor and 4 more connected": at most two names, then "and N more" (Ivan's review fix 3).
    public static func connectedLine(_ names: [String]) -> String {
        switch names.count {
        case 0: return ""
        case 1: return L("%1$@ connected", names[0])
        case 2: return L("%1$@ and %2$@ connected", names[0], names[1])
        default: return L(plural: "%1$@, %2$@ and %lld more connected", names.count - 2, names[0], names[1])
        }
    }

    /// What VoiceOver says for the done agents row when the shown line is shortened: every name.
    public static func connectedSpoken(_ names: [String]) -> String? {
        names.count > 2 ? L("%1$@ connected", names.joined(separator: ", ")) : nil
    }

    public static func chipShown(_ a: SetupAgentFact) -> String {
        switch a.kind {
        case .connected, .willAdd: return a.name
        case .byHand: return L("%1$@, add by hand", a.name)
        case .modOff: return L("%1$@, mod off", a.name)
        }
    }

    public static func chipSpoken(_ a: SetupAgentFact) -> String {
        switch a.kind {
        case .connected: return L("%1$@, connected", a.name)
        case .willAdd: return L("%1$@, will be connected", a.name)
        case .byHand: return L("%1$@, add by hand", a.name)
        case .modOff: return L("%1$@, mod off", a.name)
        }
    }

    public static func rowLabel(_ s: SetupStep, mark: SetupMark, isCurrent: Bool, doneLine: String?) -> String {
        let state: String
        switch mark {
        case .done: state = doneLine.map { L("done, %1$@", $0) } ?? L("done")
        case .skipped: state = L("skipped")
        case .open: state = isCurrent ? L("current") : L("to do")
        }
        return L("Step %1$@ of 6, %2$@, %3$@", "\(s.rawValue)", title(s), state)
    }

    public static func progress(_ done: Int) -> String { L(plural: "%lld of 6", done) }
    public static func progressSpoken(_ done: Int) -> String { L(plural: "%lld of 6 steps done", done) }

    public static func keysInVault(_ n: Int) -> String { L(plural: "%lld keys in your vault", n) }
    public static func moveButton(_ n: Int) -> String { L(plural: "Move %lld keys into the vault", n) }
    public static func connectButton(_ n: Int) -> String { L(plural: "Connect %lld agents", n) }
    public static func moved(_ n: Int) -> String { L(plural: "Moved %lld keys. The files are unchanged.", n) }

    /// `9 keys in 4 files` for the plain-secrets folder, `3 keys` for one file.
    public static func fileDetail(_ row: SetupFileRow) -> String {
        let keys = L(plural: "%lld keys", row.keys)
        return row.files > 1 ? L("%1$@ in %2$@", keys, L(plural: "%lld files", row.files)) : keys
    }

    public static func backedUp(_ at: Date, now: Date, calendar: Calendar = .current) -> String {
        let days = calendar.dateComponents([.day], from: calendar.startOfDay(for: at), to: calendar.startOfDay(for: now)).day ?? 0
        switch days {
        case ..<1: return L("Backed up today")
        case 1: return L("Backed up yesterday")
        default: return L(plural: "Backed up %lld days ago", days)
        }
    }

    /// The short line at the right of a finished row.
    public static func doneLine(_ s: SetupStep, facts f: SetupFacts, hours: Double, now: Date) -> String? {
        let r = f.record
        switch s {
        case .touchID: return L("Touch ID works")
        case .keys: return keysInVault(f.storedKeys)
        case .agents: return connectedLine(f.agents.filter { $0.kind == .connected }.map(\.name))
        case .call:
            guard let c = r.firstCall else { return nil }
            let who = SetupGuide.agentName(program: c.program) ?? L("An agent")
            if let m = r.minutesToFirstCall { return L("%1$@ used %2$@ %3$@ min after install", who, c.key, "\(m)") }
            return L("%1$@ used %2$@", who, c.key)
        case .backup: return (r.backupAt ?? f.backupSeenAt).map { backedUp($0, now: now) }
        case .locks: return L("Locks after %1$@ h", "\(Int(hours))")
        }
    }

    /// The end row's second line.
    public static func endLine(_ r: SetupRecord) -> String {
        if r.skipped.contains(SetupStep.call.rawValue) || r.firstCallAt == nil { return L("Setup done. Try a protected call any time from Keys.") }
        guard let m = r.minutesToFirstCall else { return L("Setup done. Try a protected call any time from Keys.") }
        return m < 1 ? L("Your first protected call came under a minute after install.") : L("Your first protected call came %1$@ min after install.", "\(m)")
    }
}
