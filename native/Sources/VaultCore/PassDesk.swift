import Foundation

/// What the holder writes to its own keychain item while a pass holds the unlock window open, so a crash or a SIGKILL
/// cannot leave that window behind: at the next start the app gives back `prior` (or locks) if the window is still
/// the one the pass opened. An agent cannot write our keychain item, and the item can only shorten the window.
public struct PassMark: Codable, Equatable, Sendable {
    public var id: String
    public var opened: Date
    public var prior: Date?
    public init(id: String, opened: Date, prior: Date?) { self.id = id; self.opened = opened; self.prior = prior }
}

/// Who is asking, from the kernel: the peer's pid, its program chain (outermost first) and the full real path of the
/// program that ran it.
public struct PassAsker: Sendable {
    public var pid: pid_t
    public var chain: [String]
    public var path: String?
    /// RT-11 (5): the peer and its ancestors, nearest first, each named by pid, kernel start time and real path. Empty
    /// when the kernel could not be read.
    public var lineage: [PassProcess]
    public init(pid: pid_t, chain: [String], path: String? = nil, lineage: [PassProcess] = []) {
        self.pid = pid; self.chain = chain; self.path = path; self.lineage = lineage
    }
}

/// One process as the kernel names it: a pid can be reused, a (pid, start time, real path) triple cannot.
public struct PassProcess: Codable, Equatable, Sendable {
    public var pid: pid_t
    public var start: UInt64
    public var path: String
    public init(pid: pid_t, start: UInt64, path: String) { self.pid = pid; self.start = start; self.path = path }
}

/// RT-11 (5): the program a pass was started for. A key, SSH or unlock use is covered only when it comes from that
/// program's own process tree; a use from anything else gets its panel and is audited.
public enum PassOwner: Equatable, Sendable {
    /// The agent above the shells (as a full pass finds it), or for a person in a terminal the shell they typed in.
    case process(PassProcess)
    /// The kernel could not name the asker at start: only the very same pid, itself unnamed, matches. A named asker
    /// (every real one) never does, so this fails closed.
    case pidOnly(pid_t)

    /// Hushporter's own build is never the owner: every `hushporter pass start` and `run` is a fresh one.
    static func isOwn(_ path: String, own: String?) -> Bool {
        path == own || (path as NSString).lastPathComponent == "hushporter"
    }

    /// Who a pass started from `asker` belongs to.
    public static func of(_ asker: PassAsker, own: String?) -> PassOwner {
        let others = asker.lineage.filter { !isOwn($0.path, own: own) }
        guard let nearest = others.first else { return .pidOnly(asker.pid) }
        for p in others {
            let name = (p.path as NSString).lastPathComponent
            if p.pid <= 1 || FullPass.tooWideNames.contains(name) || FullPass.tooWideApps.contains(where: p.path.contains) { break }
            if FullPass.shells.contains(p.path) { continue }
            return .process(p)
        }
        // A person in a terminal: no agent above the shell, so the pass belongs to the shell they typed in.
        return .process(nearest)
    }

    /// The asker is the owner or runs under it.
    public func holds(_ asker: PassAsker) -> Bool {
        switch self {
        case .process(let p): return asker.lineage.contains(p)
        case .pidOnly(let pid): return asker.lineage.isEmpty && asker.pid == pid
        }
    }

    var label: String {
        switch self {
        case .process(let p): return "\((p.path as NSString).lastPathComponent) (pid \(p.pid))"
        case .pidOnly(let pid): return "pid \(pid)"
        }
    }
}

/// The use pass holder's logic (docs/specs/pass-design.md, build steps 1 and 2). The menu bar app runs one, in its
/// memory and nowhere else, behind the pass socket (`PassHolder`, same build only). Every answer is for one decision:
/// the book is read fresh each time, and so is the unlock window, so a lock or a sleep that removed it ends the pass
/// at the next question. The unlock window, the start panel, the clock, the exit watch, the crash mark and the audit
/// log come in as `Hooks`, so the app gives the real ones and the tests give fakes.
public final class PassDesk: @unchecked Sendable {
    public struct Hooks: Sendable {
        /// The end of the unlock window now, or nil when locked. Reads it fresh (in the app: `Session.current()`).
        public var unlockedUntil: @Sendable () -> Date?
        /// Opens the unlock window until the date. Throws when it cannot.
        public var openUntil: @Sendable (Date) throws -> Void
        public var lock: @Sendable () -> Void
        /// Shows the start panel and waits for it: the span and the writes tick the person approved with Touch ID, or
        /// nil. Given the asked span and tick, and who asked.
        public var ask: @Sendable (UsePass.Span, Bool, PassAsker) -> (span: UsePass.Span, writes: Bool)?
        /// Runs `body` after `delay` seconds (the pass's own end; telling the menu).
        public var after: @Sendable (TimeInterval, @escaping @Sendable () -> Void) -> Void
        /// Runs `body` once when the process `pid` exits (in the app: kqueue NOTE_EXIT).
        public var onExit: @Sendable (pid_t, @escaping @Sendable () -> Void) -> Void
        public var saveMark: @Sendable (PassMark) -> Void
        public var loadMark: @Sendable () -> PassMark?
        public var clearMark: @Sendable () -> Void
        public var now: @Sendable () -> Date
        public var audit: @Sendable (Audit.Entry) -> Void
        /// RT-11 (5): a pid's lineage from the kernel (an SSH use names the program that asked the agent).
        public var lineage: @Sendable (pid_t) -> [PassProcess]
        /// This build's own path, never a pass's owner.
        public var ownPath: String?

        public init(unlockedUntil: @escaping @Sendable () -> Date?, openUntil: @escaping @Sendable (Date) throws -> Void,
                    lock: @escaping @Sendable () -> Void,
                    ask: @escaping @Sendable (UsePass.Span, Bool, PassAsker) -> (span: UsePass.Span, writes: Bool)?,
                    after: @escaping @Sendable (TimeInterval, @escaping @Sendable () -> Void) -> Void,
                    onExit: @escaping @Sendable (pid_t, @escaping @Sendable () -> Void) -> Void = { _, _ in },
                    saveMark: @escaping @Sendable (PassMark) -> Void = { _ in }, loadMark: @escaping @Sendable () -> PassMark? = { nil },
                    clearMark: @escaping @Sendable () -> Void = {},
                    now: @escaping @Sendable () -> Date = { Date() }, audit: @escaping @Sendable (Audit.Entry) -> Void = { Audit.log($0) },
                    lineage: @escaping @Sendable (pid_t) -> [PassProcess] = { PassDesk.kernelLineage($0) },
                    ownPath: String? = Proc.realPath(getpid())) {
            self.unlockedUntil = unlockedUntil; self.openUntil = openUntil; self.lock = lock; self.ask = ask
            self.after = after; self.onExit = onExit; self.saveMark = saveMark; self.loadMark = loadMark; self.clearMark = clearMark
            self.now = now; self.audit = audit; self.lineage = lineage; self.ownPath = ownPath
        }
    }

    /// The full pass's own hooks (step 3). Nil: full passes cannot start here at all.
    public struct FullHooks: Sendable {
        /// "Allow full passes" in Preferences, read fresh.
        public var allowed: @Sendable () -> Bool
        /// The kernel's ancestors of `pid`, nearest first, starting at its parent (`Proc.ancestors`).
        public var chain: @Sendable (pid_t) -> [ProcInfo]
        /// The kernel's start time of `pid` (`Proc.startTime`).
        public var startTime: @Sendable (pid_t) -> UInt64?
        /// Shows the full pass start panel for the agent and waits: the span the person approved with Touch ID, or nil.
        public var ask: @Sendable (UsePass.Span, PassAsker, FullPass.RootID) -> UsePass.Span?
        /// The key's rule now, every key name in the vault, and a key's stored value (to seal it before it changes).
        public var rule: @Sendable (String) -> KeyRule?
        public var names: @Sendable () -> Set<String>
        public var value: @Sendable (String) -> Data?
        /// Sealed tombstones, in the keychain, under `FullPassJournal.tombstone(pass:seq:)`.
        public var writeTomb: @Sendable (String, Data) throws -> Void
        public var deleteTomb: @Sendable (String) -> Void
        /// A sealed copy, read back only to compare it with the key's value now (never shown, never sent).
        public var readTomb: @Sendable (String) -> Data?
        public var saveJournal: @Sendable (FullPassJournal) -> Void
        public var loadJournal: @Sendable () -> FullPassJournal?
        public var clearJournal: @Sendable () -> Void
        /// Shows the summary of a full pass that ended (Done, Undo).
        public var summary: @Sendable (FullPassJournal) -> Void
        /// Puts one key back as Undo says.
        public var undo: @Sendable (FullPassJournal.UndoStep) throws -> Void
        /// Our own binary's real path, from the kernel: the one ancestor skipped as ours when finding the agent.
        public var ownPath: String?

        public init(allowed: @escaping @Sendable () -> Bool, chain: @escaping @Sendable (pid_t) -> [ProcInfo],
                    startTime: @escaping @Sendable (pid_t) -> UInt64?,
                    ask: @escaping @Sendable (UsePass.Span, PassAsker, FullPass.RootID) -> UsePass.Span?,
                    rule: @escaping @Sendable (String) -> KeyRule?, names: @escaping @Sendable () -> Set<String>,
                    value: @escaping @Sendable (String) -> Data?, writeTomb: @escaping @Sendable (String, Data) throws -> Void,
                    deleteTomb: @escaping @Sendable (String) -> Void, readTomb: @escaping @Sendable (String) -> Data?,
                    saveJournal: @escaping @Sendable (FullPassJournal) -> Void,
                    loadJournal: @escaping @Sendable () -> FullPassJournal?, clearJournal: @escaping @Sendable () -> Void,
                    summary: @escaping @Sendable (FullPassJournal) -> Void,
                    undo: @escaping @Sendable (FullPassJournal.UndoStep) throws -> Void,
                    ownPath: String? = Proc.realPath(getpid())) {
            self.allowed = allowed; self.chain = chain; self.startTime = startTime; self.ask = ask; self.rule = rule
            self.names = names; self.value = value; self.writeTomb = writeTomb; self.deleteTomb = deleteTomb; self.readTomb = readTomb
            self.saveJournal = saveJournal; self.loadJournal = loadJournal; self.clearJournal = clearJournal
            self.summary = summary; self.undo = undo; self.ownPath = ownPath
        }
    }

    /// Three refused requests during a pass end it.
    public static let strikesToEnd = 3

    let hooks: Hooks
    private let lock = NSLock()
    private var book = PassBook()
    private var gate = PassStartGate()
    /// The unlock window the running pass opened, read back right after opening it. Any other window (a lock that did
    /// not go through `end`, then a new unlock) ends the pass: a lock must never be undone by the next unlock.
    private var opened: (id: String, until: Date)?
    /// SPEC 8.2: one gate session and one consumer. The first card the pass covers binds it to that gate broker (the
    /// kernel's pid) and that card's consumer; any other gets the panel. The consumer is a label the agent chooses, so
    /// binding to it only narrows.
    private var bound: (pid: pid_t, consumer: String)?
    /// RT-11 (5): the program the running pass was started for. Keys, SSH signs and unlocks answer only its tree.
    private var owner: PassOwner?
    private var strikes = 0
    /// Pass step 5: the start and end notifications (PassNotice). Set once, before the holder answers anything.
    public var noticed: (@Sendable (PassNotice.Event) -> Void)?
    /// Called (through `hooks.after`) when a pass starts or ends, so the menu and the icon follow.
    public var changed: (@Sendable () -> Void)?
    /// Set once, before the holder answers anything.
    public var full: FullHooks?
    /// Vault changes go one at a time, journal first, so two never share a number and none is lost at a crash.
    private let changes = NSRecursiveLock()
    /// The running full pass's journal, and the keys that were in the vault when it started.
    private var journal: FullPassJournal?
    private var existing: Set<String> = []

    public init(hooks: Hooks) { self.hooks = hooks }

    /// The running pass, or nil once its time is up.
    public var current: UsePass? {
        let now = hooks.now()
        return lock.withLock {
            guard let c = book.current, now < c.until else { return nil }
            return c
        }
    }

    /// Vault changes the running full pass answered (not those a person approved), for the menu.
    public var changesUsed: Int { changes.withLock { (journal?.entries ?? []).filter { !$0.byPerson }.count } }

    /// Decisions answered and writes among them, for the menu.
    public var usage: (used: Int, writes: Int) { lock.withLock { (book.used, book.writesUsed) } }

    /// One request from the socket.
    public func handle(_ req: PassRequest, from asker: PassAsker) -> PassAnswer {
        switch req {
        case .covered(let use): return covered(use, from: asker)
        case .coveredFor(let use, let pid):
            // The SSH agent proxy (our build, checked by the socket) names the program that asked it to sign.
            return covered(use, from: PassAsker(pid: pid, chain: [], lineage: hooks.lineage(pid)))
        case .refused(let consumer): return struck(consumer: consumer, from: asker.pid)
        case .status:
            guard let c = current else { return PassAnswer.none }
            let u = usage
            return .running(pass: c.id, span: c.span, until: Int(c.until.timeIntervalSince1970), writes: c.writes, used: u.used, writesUsed: u.writes)
        case .end:
            end(.endPass)
            return .ended
        case .start(let span, let writes): return startAsked(span, writes: writes, asker: asker)
        case .startFull(let span): return startFullAsked(span, asker: asker)
        case .change(let c): return change(c, from: asker.pid)
        case .drop(let seq): return drop(seq, from: asker.pid)
        }
    }

    public func covered(_ use: UsePass.Use, from pid: pid_t) -> PassAnswer { covered(use, from: PassAsker(pid: pid, chain: [])) }

    public func covered(_ use: UsePass.Use, from asker: PassAsker) -> PassAnswer {
        let pid = asker.pid
        let now = hooks.now()
        guard let running = lock.withLock({ book.current }) else { return .notCovered }
        if case .card = use {} else {
            // RT-11 (5): a key, SSH sign or unlock is covered only for the program the pass was started for.
            let mine = lock.withLock { () -> PassOwner? in book.current?.id == running.id ? owner : nil }
            guard let mine, mine.holds(asker) else {
                let others = asker.lineage.filter { !PassOwner.isOwn($0.path, own: hooks.ownPath) }
                let who = (others.first { !FullPass.shells.contains($0.path) } ?? others.first)?.path ?? asker.path
                hooks.audit(.init(kind: "pass", program: who, outcome: "refused",
                                  reason: "pass use refused: the asker is not \(mine?.label ?? "the program the pass was started for") or under it",
                                  pass: running.id))
                return .notCovered
            }
        }
        if now >= running.until { end(.time); return .notCovered }
        // The pass opened the unlock window. No window, or another one (a lock and then a fresh unlock, whichever way
        // the lock came), means the vault was locked since: the pass goes with it.
        let window = hooks.unlockedUntil()
        let mine = lock.withLock { opened?.id == running.id ? opened?.until : nil }
        guard let window, let mine, abs(window.timeIntervalSince(mine)) <= 1 else { end(.vaultLocked); return .notCovered }
        var bindNow = false
        let p: UsePass? = lock.withLock {
            guard book.current?.id == running.id else { return nil }
            if case .card(_, let consumer) = use {
                if let b = bound, b.pid != pid || b.consumer != consumer { return nil }
                guard let p = book.covering(use, now: now) else { return nil }
                if bound == nil { bound = (pid, consumer); bindNow = true }
                return p
            }
            return book.covering(use, now: now)
        }
        if bindNow {
            let id = running.id
            hooks.onExit(pid) { [self] in
                if lock.withLock({ book.current?.id == id && bound?.pid == pid }) { end(.gateClosed) }
            }
        }
        return p.map { .covered(pass: $0.id) } ?? .notCovered
    }

    /// A refused request: from the bound gate session and consumer, from a gate before any card bound the pass, or
    /// from a refused `run` (no consumer). The third ends the pass.
    func struck(consumer: String?, from pid: pid_t) -> PassAnswer {
        let third: Bool = lock.withLock {
            guard book.current != nil else { return false }
            if let consumer, let b = bound, b.pid != pid || b.consumer != consumer { return false }
            strikes += 1
            return strikes >= Self.strikesToEnd
        }
        if third { end(.threeRefusals) }
        return .noted
    }

    public func startAsked(_ span: UsePass.Span, writes: Bool, asker: PassAsker) -> PassAnswer {
        let who = asker.chain.joined(separator: " > ")
        let now = hooks.now()
        let refusal: String? = lock.withLock {
            if let c = book.current, now < c.until { return "a pass is already running; end it first" }
            switch gate.mayAsk(chain: who, now: now) {
            case .panelOpen?: return "a start panel is already open"
            case .coolingDown?: return "asked again within a minute of a Deny or a timeout"
            case nil: gate.asking(chain: who); return nil
            }
        }
        if let refusal {
            hooks.audit(.init(kind: "pass", program: who, outcome: "refused", reason: "start refused: \(refusal)"))
            return .refused(reason: refusal)
        }
        let chosen = hooks.ask(span, writes, asker)
        lock.withLock { gate.answered(chain: who, approved: chosen != nil, now: hooks.now()) }
        guard let chosen else {
            hooks.audit(.init(kind: "pass", program: who, outcome: "cancelled", reason: "start panel declined or timed out"))
            return .refused(reason: "declined")
        }
        return begin(chosen.span, writes: chosen.writes, asker: who, owner: PassOwner.of(asker, own: hooks.ownPath))
    }

    /// A full pass (step 3): only when Preferences allow it, only for an agent (the first process above the shells that
    /// is not a terminal, a multiplexer or the system), at most an hour, and only after its own panel.
    public func startFullAsked(_ span: UsePass.Span, asker: PassAsker) -> PassAnswer {
        let who = asker.chain.joined(separator: " > ")
        func refuse(_ why: String) -> PassAnswer {
            hooks.audit(.init(kind: "pass", program: who, outcome: "refused", reason: "full pass refused: \(why)"))
            return .refused(reason: why)
        }
        guard let full else { return refuse("full passes are not available here") }
        guard full.allowed() else { return refuse("full passes are off in Preferences") }
        guard span.isFull else { return refuse("a full pass lasts an hour at most") }
        if full.loadJournal() != nil { return refuse("the last full pass's summary is still open; close it first") }
        let root: FullPass.RootID
        let rootOwner: PassOwner
        switch FullPass.root(above: full.chain(asker.pid), own: full.ownPath) {
        case .agent(let p):
            guard let t = full.startTime(p.pid) else { return refuse("the agent could not be read") }
            root = .init(pid: p.pid, start: t, name: (p.path as NSString).lastPathComponent)
            rootOwner = .process(PassProcess(pid: p.pid, start: t, path: p.path))
        case .tooWide(let name): return refuse("a full pass is for one agent; \(name) would cover more than that")
        case .none: return refuse("a full pass is for an agent; none was found above this command")
        }
        let now = hooks.now()
        let refusal: String? = lock.withLock {
            if let c = book.current, now < c.until { return "a pass is already running; end it first" }
            switch gate.mayAsk(chain: who, now: now) {
            case .panelOpen?: return "a start panel is already open"
            case .coolingDown?: return "asked again within a minute of a Deny or a timeout"
            case nil: gate.asking(chain: who); return nil
            }
        }
        if let refusal { return refuse(refusal) }
        let chosen = full.ask(span, asker, root)
        lock.withLock { gate.answered(chain: who, approved: chosen != nil, now: hooks.now()) }
        guard let chosen, chosen.isFull else {
            hooks.audit(.init(kind: "pass", program: who, outcome: "cancelled", reason: "full pass panel declined or timed out"))
            return .refused(reason: "declined")
        }
        return begin(chosen, writes: true, asker: who, full: root, owner: rootOwner)
    }

    /// After the person's Touch ID in the start panel.
    func begin(_ span: UsePass.Span, writes: Bool, asker: String, full root: FullPass.RootID? = nil, owner who: PassOwner = .pidOnly(-1)) -> PassAnswer {
        let now = hooks.now()
        let prior = hooks.unlockedUntil()
        let until = PassBook.unlockUntil(starting: span, now: now, current: prior)
        let names = root == nil ? [] : full?.names() ?? []
        guard let pass = lock.withLock({ () -> UsePass? in
            guard let p = try? book.start(span, asker: asker, now: now, priorUnlock: prior, writes: writes, full: root) else { return nil }
            bound = nil; strikes = 0; owner = who
            return p
        }) else {
            return .refused(reason: "a pass is already running; end it first")
        }
        do {
            try hooks.openUntil(until)
            guard let w = hooks.unlockedUntil() else { throw CocoaError(.fileReadUnknown) }
            lock.withLock { opened = (pass.id, w) }
            hooks.saveMark(PassMark(id: pass.id, opened: w, prior: prior))
        } catch {
            lock.withLock { _ = book.end(.vaultLocked) }
            hooks.audit(.init(kind: "pass", program: asker, outcome: "failed", reason: "could not open the unlock window", pass: pass.id))
            return .refused(reason: "could not open the vault")
        }
        let id = pass.id
        if let root {
            changes.withLock { journal = nil; existing = names }
            hooks.audit(.init(kind: "pass", program: asker, outcome: "allowed",
                              reason: "full pass started: \(span.rawValue), for \(root.name) (pid \(root.pid)) and its commands", pass: id))
            hooks.onExit(root.pid) { [self] in
                if lock.withLock({ book.current?.id }) == id { end(.agentExited) }
            }
        } else {
            hooks.audit(.init(kind: "pass", program: asker, outcome: "allowed",
                              reason: "use pass started: \(span.rawValue), " + (writes ? "reads and writes (writes for \(Self.writesWord(pass)))" : "reads only"),
                              pass: id))
        }
        hooks.after(span.seconds + 0.5) { [self] in
            if lock.withLock({ book.current?.id }) == id { end(.time) }
        }
        notify()
        noticed?(.started(pass))
        return .started(pass: pass.id, until: Int(pass.until.timeIntervalSince1970))
    }

    /// A pid and its ancestors, nearest first, each with its kernel start time. A process whose start time cannot be
    /// read ends the lineage there: nothing above an unnamed process is trusted to be its ancestor.
    public static func kernelLineage(_ pid: pid_t) -> [PassProcess] {
        var out: [PassProcess] = []
        for p in Proc.ancestors(of: pid, limit: 12) {
            guard let t = Proc.startTime(p.pid), Proc.realPath(p.pid) == p.path else { break }
            out.append(PassProcess(pid: p.pid, start: t, path: p.path))
        }
        return out
    }

    static func writesWord(_ p: UsePass) -> String { p.writesUntil == p.until ? "all of it" : "the first hour" }

    /// The running pass, checked as `covered` checks it: in time, and the unlock window still the one it opened.
    private func live() -> UsePass? {
        let now = hooks.now()
        guard let running = lock.withLock({ book.current }) else { return nil }
        if now >= running.until { end(.time); return nil }
        let window = hooks.unlockedUntil()
        let mine = lock.withLock { opened?.id == running.id ? opened?.until : nil }
        guard let window, let mine, abs(window.timeIntervalSince(mine)) <= 1 else { end(.vaultLocked); return nil }
        return running
    }

    /// A vault change from a `hushporter` command (step 3). Covered only in a running full pass, only from the bound
    /// agent's own process tree (pid and start time, from the kernel), only within the budget, and only when it does
    /// not widen an existing key or touch one that always asks. The journal entry, and the sealed copy of any value it
    /// replaces or forgets, are written before the answer: a change the holder could not record is not covered.
    public func change(_ c: FullChange, from pid: pid_t) -> PassAnswer {
        changes.lock(); defer { changes.unlock() }
        let refuse: PassAnswer = c.person ? .none : .notCovered
        guard let full, let running = live(), let root = running.full, now(in: running) else { return refuse }
        guard full.allowed() else { end(.fullPassesOff); return refuse }
        let tree = full.chain(pid).map { ($0.pid, full.startTime($0.pid)) }
        guard FullPass.holds(root, chain: tree) else { return refuse }
        let before = full.rule(c.key)
        if !c.person {
            if before?.alwaysAsk == true { return .panel(widen: nil, reason: "\(c.key) always asks") }
            if c.kind == .rule {
                switch FullPass.classify(c.args, before: before, existing: existing.contains(c.key)) {
                case .covered: break
                case .widen(let what): return .panel(widen: what, reason: nil)
                case .asks(let why): return .panel(widen: nil, reason: why)
                }
            }
            let spent = (journal?.entries ?? []).filter { !$0.byPerson }.count
            if spent >= FullPass.changeBudget {
                return .panel(widen: nil, reason: "the full pass's \(FullPass.changeBudget) vault changes are used")
            }
        }
        var j = journal ?? FullPassJournal(pass: running.id, agent: root.name, started: running.started)
        let seq = (j.entries.map(\.seq).max() ?? 0) + 1
        let old = c.kind == .rule ? nil : full.value(c.key)
        var tomb: String?
        if let old {
            let t = FullPassJournal.tombstone(pass: running.id, seq: seq)
            do { try full.writeTomb(t, old) } catch {
                hooks.audit(.init(kind: "pass", key: c.key, outcome: "failed", reason: "full pass could not seal the old value", pass: running.id))
                return refuse
            }
            tomb = t
        }
        let kind: FullPassJournal.Entry.Kind
        let what: String
        switch c.kind {
        case .rule: kind = .rule; what = Audit.typed(c.args.dropFirst().joined(separator: " "), limit: 200)
        case .put: kind = old == nil ? .added : .replaced; what = old == nil ? "added" : "new value"
        case .forget: kind = .forgot; what = "forgotten"
        }
        j.entries.append(.init(seq: seq, pass: running.id, kind: kind, key: c.key, what: what, ruleBefore: before,
                               hadValue: old != nil || (c.kind == .rule && full.names().contains(c.key)),
                               tombstone: tomb, byPerson: c.person,
                               maker: full.startTime(pid).map { .init(pid: pid, start: $0) }))
        journal = j
        full.saveJournal(j)
        hooks.audit(.init(kind: "pass", key: c.key, outcome: "allowed",
                          reason: (c.person ? "full pass recorded a change a person approved: " : "full pass covered a vault change: ") + "\(kind.rawValue) \(what)",
                          pass: running.id))
        return c.person ? .recorded(seq: seq) : .change(pass: running.id, seq: seq)
    }

    /// Drops journal entry `seq` of the running full pass, and its sealed copy: the `hushporter` command that asked
    /// for it could not make the change (the write failed, or the person cancelled). From the bound agent's tree only,
    /// only the newest entry for its key, and only when the vault shows the change did not happen: a value, a rule or
    /// a key that changed keeps its entry, so the summary and Undo still see it.
    public func drop(_ seq: Int, from pid: pid_t) -> PassAnswer {
        changes.lock(); defer { changes.unlock() }
        guard let full, let running = live(), let root = running.full, now(in: running), var j = journal,
              j.pass == running.id, let i = j.entries.firstIndex(where: { $0.seq == seq }) else { return PassAnswer.none }
        let tree = full.chain(pid).map { ($0.pid, full.startTime($0.pid)) }
        guard FullPass.holds(root, chain: tree) else { return PassAnswer.none }
        let e = j.entries[i]
        // Only the very process the seq was handed to: a sibling in the agent's tree could otherwise drop the entry
        // in the window before that process writes, and the write would land with no entry and no sealed copy.
        guard let maker = e.maker, maker.pid == pid, full.startTime(pid) == maker.start else {
            hooks.audit(.init(kind: "pass", key: e.key, outcome: "refused",
                              reason: "full pass kept change \(seq): the drop did not come from the command that made it", pass: running.id))
            return .refused(reason: "not the command that was given this change")
        }
        guard !j.entries.contains(where: { $0.key == e.key && $0.seq > e.seq }), notMade(e, full) else {
            hooks.audit(.init(kind: "pass", key: e.key, outcome: "refused",
                              reason: "full pass kept change \(seq): it was made, or a later change to the key follows it", pass: running.id))
            return PassAnswer.none
        }
        j.entries.remove(at: i)
        journal = j
        full.saveJournal(j)
        if let t = e.tombstone { full.deleteTomb(t) }
        hooks.audit(.init(kind: "pass", key: e.key, outcome: "cancelled",
                          reason: "full pass dropped change \(seq): \(e.kind.rawValue) \(e.what) was not made", pass: running.id))
        return .noted
    }

    /// The vault as it was before entry `e`: same value (or still none), same rule.
    private func notMade(_ e: FullPassJournal.Entry, _ full: FullHooks) -> Bool {
        switch e.kind {
        case .rule: return full.rule(e.key) == e.ruleBefore
        case .added: return full.value(e.key) == nil
        case .replaced, .forgot:
            guard let t = e.tombstone, let sealed = full.readTomb(t), let now = full.value(e.key) else { return false }
            return now == sealed
        }
    }

    private func now(in p: UsePass) -> Bool { hooks.now() >= p.started }

    /// "Allow full passes" was switched off: a running full pass ends now, with its summary.
    public func fullPassesSwitchedOff() {
        if lock.withLock({ book.current?.full }) != nil { end(.fullPassesOff) }
    }

    /// The summary's Done (undo false) or Undo. Undo first puts every key the pass touched back as it was before the
    /// pass's first change to it; a journal with any entry or tombstone of another pass restores nothing and stays.
    /// Then the journal and its tombstones go.
    public func closeSummary(undo: Bool) throws {
        guard let full else { return }
        changes.lock(); defer { changes.unlock() }
        guard let j = full.loadJournal() else { return }
        if lock.withLock({ book.current?.id }) == j.pass { return }   // still running: only an ended pass has a summary
        if undo {
            let steps = try j.undoSteps()
            for s in steps { try full.undo(s) }
            hooks.audit(.init(kind: "pass", outcome: "allowed", reason: "full pass undone: \(steps.count) keys put back", pass: j.pass))
        }
        for e in j.entries { if let t = e.tombstone { full.deleteTomb(t) } }
        full.clearJournal()
    }

    /// Ends the running pass, if any, and gives the unlock window back to what it was before (PassBook.unlockAfter).
    public func end(_ why: PassBook.Ending) {
        changes.lock(); defer { changes.unlock() }
        let counts = usage
        guard let ended = lock.withLock({ () -> UsePass? in
            opened = nil; bound = nil; strikes = 0
            return book.end(why)
        }) else { return }
        let changed = ended.full == nil ? 0 : (journal?.entries.count ?? 0)
        if ended.full != nil, let full {
            if var j = journal, !j.entries.isEmpty {
                j.ended = hooks.now(); j.ending = why.rawValue; j.requests = counts.used; j.writes = counts.writes
                full.saveJournal(j)
                full.summary(j)
            } else {
                full.clearJournal()
            }
            journal = nil; existing = []
        }
        switch PassBook.unlockAfter(why, prior: ended.priorUnlock, now: hooks.now()) {
        case .until(let d): try? hooks.openUntil(d)
        case .lock: hooks.lock()
        case .leave: break
        }
        hooks.clearMark()
        hooks.audit(.init(kind: "pass", program: ended.asker, outcome: "allowed", reason: "use pass ended: \(why.rawValue)", pass: ended.id))
        noticed?(.ended(ended, why, requests: counts.used, writes: counts.writes, changes: changed))
        notify()
    }

    /// At app start: a mark left by a pass the app never ended (a crash, SIGKILL). If the unlock window is still the
    /// one that pass opened, give back the window it found (or lock); then forget the mark either way.
    public func recover() {
        // A full pass's journal left behind: the summary shows, so the person can keep or undo what it changed.
        if let full, var j = full.loadJournal() {
            if j.ended == nil { j.ended = hooks.now(); j.ending = PassBook.Ending.appQuit.rawValue; full.saveJournal(j) }
            full.summary(j)
        }
        guard let m = hooks.loadMark() else { return }
        hooks.clearMark()
        guard let w = hooks.unlockedUntil(), abs(w.timeIntervalSince(m.opened)) <= 1 else { return }
        let now = hooks.now()
        if let prior = m.prior, prior > now { try? hooks.openUntil(prior) } else { hooks.lock() }
        hooks.audit(.init(kind: "pass", outcome: "allowed", reason: "use pass ended: Hushporter stopped while it ran; unlock window given back",
                          pass: m.id))
    }

    private func notify() {
        guard let changed else { return }
        hooks.after(0, changed)
    }
}
