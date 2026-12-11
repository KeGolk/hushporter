import Foundation
import Testing
@testable import VaultCore

/// Pass step 3 at the holder: starting a full pass, which vault changes it answers and for whom, the journal and its
/// sealed tombstones, the budget, the endings, and Done and Undo.
@Suite struct FullPassDeskTests {
    static let claude = "/Users/you/.local/share/claude/versions/2.4.1/claude"

    final class Fake: @unchecked Sendable {
        let lock = NSLock()
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        var window: Date?
        var allowed = true
        var answer: UsePass.Span? = .hour
        var asked: [FullPass.RootID] = []
        var timers: [(TimeInterval, @Sendable () -> Void)] = []
        var exits: [(pid_t, @Sendable () -> Void)] = []
        var audit: [Audit.Entry] = []
        /// pid -> its parent chain (nearest first), and every process's start time.
        var parents: [pid_t: [ProcInfo]] = [:]
        var starts: [pid_t: UInt64] = [:]
        var rules: [String: KeyRule] = [:]
        var values: [String: Data] = [:]
        var tombs: [String: Data] = [:]
        var tombFails = false
        var journal: FullPassJournal?
        var summaries: [FullPassJournal] = []
        var undone: [FullPassJournal.UndoStep] = []

        func proc(_ pid: pid_t, _ path: String) -> ProcInfo { ProcInfo(pid: pid, ppid: 0, path: path, args: []) }

        init() {
            // The agent tree: Terminal(10) > login(20) > zsh(30) > claude(40) > zsh(50) > hushporter(60, 61, 62...)
            let up = [proc(50, "/bin/zsh"), proc(40, FullPassDeskTests.claude), proc(30, "/bin/zsh"), proc(20, "/usr/bin/login"),
                      proc(10, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")]
            for pid: pid_t in [60, 61, 62] { parents[pid] = up }
            // Another agent in another tab: Terminal(10) > login(21) > zsh(31) > codex(41) > hushporter(70)
            parents[70] = [proc(41, "/opt/homebrew/bin/codex"), proc(31, "/bin/zsh"), proc(21, "/usr/bin/login"), proc(10, "/x/Terminal.app/T")]
            // The person typing in a terminal: Terminal(10) > login(22) > zsh(32) > hushporter(80)
            parents[80] = [proc(32, "/bin/zsh"), proc(22, "/usr/bin/login"), proc(10, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")]
            for pid: pid_t in [10, 20, 21, 22, 30, 31, 32, 40, 41, 50, 60, 61, 62, 70, 80] { starts[pid] = UInt64(pid) * 1000 }
            var gh = KeyRule(mode: .automatic, programs: ["/opt/homebrew/bin/gh"]); gh.hosts = ["api.github.com"]; gh.added = .init(timeIntervalSince1970: 0)
            rules["GITHUB_TOKEN"] = gh; values["GITHUB_TOKEN"] = Data("old-value-github".utf8)
            var live = KeyRule(mode: .ask); live.alwaysAsk = true; live.added = .init(timeIntervalSince1970: 0)
            rules["LIVE"] = live; values["LIVE"] = Data("old-value-live".utf8)
        }

        lazy var desk: PassDesk = {
            let d = PassDesk(hooks: .init(
                unlockedUntil: { [unowned self] in lock.withLock { window.flatMap { $0 > now ? $0 : nil } } },
                openUntil: { [unowned self] d in lock.withLock { window = d } },
                lock: { [unowned self] in lock.withLock { window = nil } },
                ask: { _, _, _ in nil },
                after: { [unowned self] d, body in lock.withLock { timers.append((d, body)) } },
                onExit: { [unowned self] pid, body in lock.withLock { exits.append((pid, body)) } },
                now: { [unowned self] in lock.withLock { now } },
                audit: { [unowned self] e in lock.withLock { audit.append(e) } }))
            d.full = .init(
                allowed: { [unowned self] in lock.withLock { allowed } },
                chain: { [unowned self] pid in lock.withLock { parents[pid] ?? [] } },
                startTime: { [unowned self] pid in lock.withLock { starts[pid] } },
                ask: { [unowned self] span, _, root in lock.withLock { asked.append(root); return answer.map { min($0.seconds, span.seconds) == $0.seconds ? $0 : span } } },
                rule: { [unowned self] n in lock.withLock { rules[n] } },
                names: { [unowned self] in lock.withLock { Set(rules.keys).union(values.keys) } },
                value: { [unowned self] n in lock.withLock { values[n] } },
                writeTomb: { [unowned self] a, v in try lock.withLock { if tombFails { throw CocoaError(.fileWriteUnknown) }; tombs[a] = v } },
                deleteTomb: { [unowned self] a in lock.withLock { tombs[a] = nil } },
                readTomb: { [unowned self] a in lock.withLock { tombs[a] } },
                saveJournal: { [unowned self] j in lock.withLock { journal = j } },
                loadJournal: { [unowned self] in lock.withLock { journal } },
                clearJournal: { [unowned self] in lock.withLock { journal = nil } },
                summary: { [unowned self] j in lock.withLock { summaries.append(j) } },
                undo: { [unowned self] s in lock.withLock { undone.append(s) } })
            return d
        }()

        func start(from pid: pid_t = 60, _ span: UsePass.Span = .hour) -> PassAnswer {
            desk.handle(.startFull(span), from: PassAsker(pid: pid, chain: ["Terminal", "zsh", "claude", "zsh", "hushporter"]))
        }
        func change(_ kind: FullChange.Kind, _ key: String, _ args: [String] = [], from pid: pid_t = 61, person: Bool = false) -> PassAnswer {
            desk.handle(.change(FullChange(kind: kind, key: key, args: args, person: person)), from: PassAsker(pid: pid, chain: []))
        }
        func seq(_ a: PassAnswer) -> Int? { if case .change(_, let s) = a { return s }; return nil }
    }

    // Starting

    @Test func offInPreferencesRefusesWithoutAPanel() {
        let f = Fake(); f.allowed = false
        guard case .refused = f.start() else { Issue.record("started while off"); return }
        #expect(f.asked.isEmpty && f.desk.current == nil)
    }

    @Test func aPersonAtATerminalIsRefusedWithoutAPanel() {
        let f = Fake()
        guard case .refused(let why) = f.start(from: 80) else { Issue.record("a terminal got a full pass"); return }
        #expect(why.contains("agent") && f.asked.isEmpty)
    }

    @Test func theAgentAboveTheShellsIsAskedForAndBound() throws {
        let f = Fake()
        guard case .started(let id, _) = f.start() else { Issue.record("no start"); return }
        #expect(f.asked == [FullPass.RootID(pid: 40, start: 40_000, name: "claude")])
        let c = try #require(f.desk.current)
        #expect(c.id == id && c.full?.pid == 40 && c.writes && c.writesUntil == c.until)
        #expect(f.exits.contains { $0.0 == 40 })
        #expect(f.audit.contains { $0.pass == id && $0.reason?.contains("full pass started") == true })
    }

    @Test func aFullPassIsAtMostAnHourAndADeclineStartsNothing() {
        let f = Fake()
        guard case .refused = f.start(.fourHours) else { Issue.record("a 4 hour full pass"); return }
        let g = Fake(); g.answer = nil
        guard case .refused = g.start() else { Issue.record("started after a decline"); return }
        #expect(g.desk.current == nil)
    }

    // Covering

    @Test func aNarrowingRuleFromTheTreeIsCoveredAndJournaledFirst() throws {
        let f = Fake(); _ = f.start()
        let s = try #require(f.seq(f.change(.rule, "GITHUB_TOKEN", ["GITHUB_TOKEN", "approve", "on"])))
        let e = try #require(f.journal?.entries.first { $0.seq == s })
        #expect(e.kind == .rule && e.key == "GITHUB_TOKEN" && e.ruleBefore == f.rules["GITHUB_TOKEN"] && !e.byPerson && e.tombstone == nil)
    }

    @Test func aProcessOutsideTheTreeGetsThePanel() {
        let f = Fake(); _ = f.start()
        #expect(f.change(.rule, "GITHUB_TOKEN", ["GITHUB_TOKEN", "ask"], from: 70) == .notCovered)   // another agent
        #expect(f.change(.rule, "GITHUB_TOKEN", ["GITHUB_TOKEN", "ask"], from: 80) == .notCovered)   // the person's own shell
        #expect(f.journal?.entries.isEmpty ?? true)
    }

    @Test func aReusedPidIsNotTheAgent() {
        let f = Fake(); _ = f.start()
        f.starts[40] = 99_999   // claude exited and another process took pid 40
        #expect(f.change(.rule, "GITHUB_TOKEN", ["GITHUB_TOKEN", "ask"]) == .notCovered)
    }

    @Test func wideningAnExistingKeyShowsTheWidenPanel() {
        let f = Fake(); _ = f.start()
        #expect(f.change(.rule, "GITHUB_TOKEN", ["GITHUB_TOKEN", "hosts", "api.github.com", "uploads.example.net"]) == .panel(widen: "uploads.example.net", reason: nil))
    }

    @Test func pullingAStoredSecretShowsTheUsualPanel() {
        let f = Fake(); _ = f.start()
        guard case .panel(nil, _) = f.change(.rule, "NEW", ["NEW", "bitwarden", "bank"]) else { Issue.record("covered"); return }
    }

    @Test func aReplacedValueIsSealedBeforeTheChange() throws {
        let f = Fake(); _ = f.start()
        let s = try #require(f.seq(f.change(.put, "GITHUB_TOKEN")))
        let id = try #require(f.desk.current?.id)
        #expect(f.tombs[FullPassJournal.tombstone(pass: id, seq: s)] == Data("old-value-github".utf8))
        #expect(f.journal?.entries.last?.kind == .replaced)
    }

    @Test func aNewKeyIsAddedWithNoTombstone() throws {
        let f = Fake(); _ = f.start()
        _ = try #require(f.seq(f.change(.put, "NEW_KEY")))
        let e = try #require(f.journal?.entries.last)
        #expect(e.kind == .added && !e.hadValue && e.tombstone == nil && f.tombs.isEmpty)
    }

    @Test func aForgottenKeyIsSealed() throws {
        let f = Fake(); _ = f.start()
        _ = try #require(f.seq(f.change(.forget, "GITHUB_TOKEN")))
        #expect(f.journal?.entries.last?.kind == .forgot && f.tombs.values.contains(Data("old-value-github".utf8)))
    }

    @Test func anAlwaysAskKeyIsNeverCovered() {
        let f = Fake(); _ = f.start()
        for (k, a) in [(FullChange.Kind.put, [String]()), (.forget, []), (.rule, ["LIVE", "scope", "rate", "1"])] {
            guard case .panel = f.change(k, "LIVE", a) else { Issue.record("\(k) covered on an always-ask key"); continue }
        }
        #expect(f.tombs.isEmpty)
    }

    @Test func aTombstoneThatCannotBeWrittenCoversNothing() {
        let f = Fake(); _ = f.start(); f.tombFails = true
        #expect(f.change(.put, "GITHUB_TOKEN") == .notCovered)
        #expect(f.journal?.entries.isEmpty ?? true)
    }

    @Test func theTwentyFirstChangeAsksAndThePassRunsOn() {
        let f = Fake(); _ = f.start()
        for i in 0..<FullPass.changeBudget { #expect(f.seq(f.change(.put, "K\(i)")) != nil) }
        #expect(f.change(.put, "K_MORE") == .panel(widen: nil, reason: "the full pass's 20 vault changes are used"))
        #expect(f.desk.current != nil)
    }

    @Test func aChangeAPersonApprovedIsRecordedOutsideTheBudget() throws {
        let f = Fake(); _ = f.start()
        #expect(f.change(.rule, "GITHUB_TOKEN", ["GITHUB_TOKEN", "hosts", "uploads.example.net"], person: true) == .recorded(seq: 1))
        let e = try #require(f.journal?.entries.last)
        #expect(e.byPerson && e.ruleBefore == f.rules["GITHUB_TOKEN"])
        for i in 0..<FullPass.changeBudget { #expect(f.seq(f.change(.put, "K\(i)")) != nil) }
    }

    @Test func aRecordFromOutsideTheTreeOrWithoutAFullPassIsIgnored() {
        let f = Fake()
        #expect(f.change(.put, "X", person: true) == PassAnswer.none)
        _ = f.start()
        #expect(f.change(.put, "X", from: 70, person: true) == PassAnswer.none)
        #expect(f.journal?.entries.isEmpty ?? true)
    }

    @Test func aUsePassCoversNoVaultChange() {
        let f = Fake()
        _ = f.desk.begin(.hour, writes: true, asker: "claude")   // a use pass, after its own panel
        #expect(f.desk.current != nil && f.desk.current?.full == nil)
        #expect(f.change(.rule, "GITHUB_TOKEN", ["GITHUB_TOKEN", "ask"]) == .notCovered)
    }

    // A change that was not made

    @Test func aDroppedChangeLeavesTheJournalAndItsSealedCopyGoes() throws {
        let f = Fake(); _ = f.start()
        let a = try #require(f.seq(f.change(.put, "GITHUB_TOKEN")))
        let b = try #require(f.seq(f.change(.put, "NEW_KEY")))
        #expect(f.tombs.count == 1)
        #expect(f.desk.handle(.drop(seq: a), from: PassAsker(pid: 61, chain: [])) == .noted)
        #expect(f.journal?.entries.map(\.seq) == [b] && f.tombs.isEmpty)
        // No longer counted: the budget has its 20 again, less the one change that stays.
        for i in 0..<(FullPass.changeBudget - 1) { #expect(f.seq(f.change(.put, "K\(i)")) != nil) }
        #expect(f.change(.put, "K_MORE") != .notCovered && f.seq(f.change(.put, "K_MORE2")) == nil)
    }

    @Test func aDropFromOutsideTheTreeOrForAnotherSeqChangesNothing() throws {
        let f = Fake(); _ = f.start()
        let a = try #require(f.seq(f.change(.put, "GITHUB_TOKEN")))
        #expect(f.desk.handle(.drop(seq: a), from: PassAsker(pid: 70, chain: [])) == PassAnswer.none)
        #expect(f.desk.handle(.drop(seq: a + 5), from: PassAsker(pid: 61, chain: [])) == PassAnswer.none)
        #expect(f.journal?.entries.count == 1 && f.tombs.count == 1)
        f.desk.end(.endPass)
        #expect(f.desk.handle(.drop(seq: a), from: PassAsker(pid: 61, chain: [])) == PassAnswer.none)
        #expect(f.journal?.entries.count == 1)
    }

    @Test func aPersonsRecordCanBeDroppedToo() throws {
        let f = Fake(); _ = f.start()
        guard case .recorded(let s) = f.change(.forget, "GITHUB_TOKEN", person: true) else { Issue.record("not recorded"); return }
        #expect(f.desk.handle(.drop(seq: s), from: PassAsker(pid: 61, chain: [])) == .noted)
        #expect(f.journal?.entries.isEmpty == true && f.tombs.isEmpty)
    }

    func drop(_ f: Fake, _ seq: Int) -> PassAnswer { f.desk.handle(.drop(seq: seq), from: PassAsker(pid: 61, chain: [])) }

    @Test func aChangeThatWasMadeIsNeverDropped() throws {
        let f = Fake(); _ = f.start()
        // Replaced: the vault holds a new value.
        let a = try #require(f.seq(f.change(.put, "GITHUB_TOKEN")))
        f.values["GITHUB_TOKEN"] = Data("planted-new-value".utf8)
        #expect(drop(f, a) == PassAnswer.none)
        // Added: the key is there now.
        let b = try #require(f.seq(f.change(.put, "NEW_KEY")))
        f.values["NEW_KEY"] = Data("planted-added".utf8)
        #expect(drop(f, b) == PassAnswer.none)
        // Rule: the rule changed.
        let d = try #require(f.seq(f.change(.rule, "GITHUB_TOKEN", ["GITHUB_TOKEN", "hosts", "api.github.com"])))
        f.rules["GITHUB_TOKEN"]?.hosts = []
        #expect(drop(f, d) == PassAnswer.none)
        #expect(f.journal?.entries.map(\.seq).contains(a) == true && f.journal?.entries.map(\.seq).contains(b) == true)
        #expect(f.journal?.entries.map(\.seq).contains(d) == true)
        #expect(f.audit.contains { $0.outcome == "refused" && ($0.reason ?? "").contains("was made") })
    }

    @Test func aForgetThatHappenedIsNotDropped() throws {
        let f = Fake(); _ = f.start()
        let a = try #require(f.seq(f.change(.forget, "GITHUB_TOKEN")))
        f.values["GITHUB_TOKEN"] = nil
        #expect(drop(f, a) == PassAnswer.none)
        #expect(f.journal?.entries.count == 1 && f.tombs.count == 1)
    }

    /// Review of PR 91: between the journal entry and the command's write, the vault still looks unchanged. A sibling in
    /// the agent's tree must not drop the entry in that window, or the write lands with no entry and no sealed copy.
    @Test func onlyTheProcessThatWasGivenTheSeqCanDropIt() throws {
        let f = Fake(); _ = f.start()
        let a = try #require(f.seq(f.change(.put, "GITHUB_TOKEN", from: 61)))
        // A sibling (62, same tree) in the window before 61 writes: refused, entry and sealed copy stay.
        guard case .refused = f.desk.handle(.drop(seq: a), from: PassAsker(pid: 62, chain: [])) else { Issue.record("sibling drop not refused"); return }
        #expect(f.journal?.entries.map(\.seq) == [a] && f.tombs.count == 1)
        // 61 writes; the pass ends; the summary lists the change.
        f.values["GITHUB_TOKEN"] = Data("written-after-the-sibling-drop".utf8)
        f.desk.end(.endPass)
        #expect(f.summaries.last?.entries.map(\.key) == ["GITHUB_TOKEN"])
    }

    @Test func theOwnerCanDropAndAReusedPidCannot() throws {
        let f = Fake(); _ = f.start()
        let a = try #require(f.seq(f.change(.put, "GITHUB_TOKEN", from: 61)))
        let b = try #require(f.seq(f.change(.put, "NEW_KEY", from: 61)))
        // pid 61 exits and the kernel hands the number to a new process (another start time).
        f.starts[61] = 61_999
        guard case .refused = f.desk.handle(.drop(seq: b), from: PassAsker(pid: 61, chain: [])) else { Issue.record("reused pid not refused"); return }
        #expect(f.journal?.entries.count == 2)
        f.starts[61] = 61_000
        #expect(f.desk.handle(.drop(seq: b), from: PassAsker(pid: 61, chain: [])) == .noted)
        #expect(f.desk.handle(.drop(seq: a), from: PassAsker(pid: 61, chain: [])) == .noted)
        #expect(f.journal?.entries.isEmpty == true && f.tombs.isEmpty)
    }

    @Test func onlyTheNewestChangeToAKeyCanBeDropped() throws {
        let f = Fake(); _ = f.start()
        let a = try #require(f.seq(f.change(.put, "GITHUB_TOKEN")))
        let b = try #require(f.seq(f.change(.put, "GITHUB_TOKEN")))
        #expect(drop(f, a) == PassAnswer.none)
        #expect(drop(f, b) == .noted)
        #expect(drop(f, a) == .noted)
        #expect(f.journal?.entries.isEmpty == true && f.tombs.isEmpty)
    }

    // Notifications (pass step 5)

    final class Notices: @unchecked Sendable { var events: [PassNotice.Event] = [] }

    @Test func aPassSaysWhenItStartsAndEndsWithItsCounts() throws {
        let f = Fake()
        let n = Notices()
        f.desk.noticed = { e in n.events.append(e) }
        _ = f.start()
        guard case .started(let p)? = n.events.first else { Issue.record("no start notice"); return }
        #expect(p.full?.name == f.desk.current?.full?.name && p.full != nil)
        _ = try #require(f.seq(f.change(.put, "GITHUB_TOKEN")))
        _ = try #require(f.seq(f.change(.put, "NEW_KEY")))
        f.desk.end(.endPass)
        #expect(n.events.count == 2)
        guard case .ended(let q, let why, _, _, let changes)? = n.events.last else { Issue.record("no end notice"); return }
        #expect(q.id == p.id && why == .endPass && changes == 2)
        // A second end (nothing running) says nothing.
        f.desk.end(.endPass)
        #expect(n.events.count == 2)
    }

    // Ending, summary, Undo

    @Test func theAgentExitingEndsItAndShowsTheSummary() throws {
        let f = Fake(); _ = f.start()
        _ = f.change(.put, "NEW_KEY")
        try #require(f.exits.first { $0.0 == 40 }).1()
        #expect(f.desk.current == nil)
        let s = try #require(f.summaries.last)
        #expect(s.ending == PassBook.Ending.agentExited.rawValue && s.entries.count == 1 && f.journal == s)
    }

    @Test func switchingFullPassesOffEndsItAtOnce() {
        let f = Fake(); _ = f.start(); _ = f.change(.put, "NEW_KEY")
        f.desk.fullPassesSwitchedOff()
        #expect(f.desk.current == nil && f.summaries.last?.ending == PassBook.Ending.fullPassesOff.rawValue)
    }

    @Test func aNewFullPassWaitsUntilTheLastSummaryIsClosed() throws {
        let f = Fake(); _ = f.start(); _ = f.change(.put, "NEW_KEY")
        f.desk.end(.endPass)
        f.now = f.now.addingTimeInterval(120)
        guard case .refused(let why) = f.start() else { Issue.record("a second journal over the first"); return }
        #expect(why.contains("summary") && f.asked.count == 1)
        try f.desk.closeSummary(undo: false)
        guard case .started = f.start() else { Issue.record("no start after Done"); return }
    }

    @Test func aChangeAfterFullPassesWentOffEndsThePass() {
        let f = Fake(); _ = f.start(); _ = f.change(.put, "NEW_KEY")
        f.allowed = false   // switched off by `hushporter pass allow-full off`, not through the app
        #expect(f.change(.put, "OTHER") == .notCovered)
        #expect(f.desk.current == nil && f.summaries.last?.ending == PassBook.Ending.fullPassesOff.rawValue)
    }

    @Test func aFullPassThatChangedNothingLeavesNoJournal() {
        let f = Fake(); _ = f.start()
        f.desk.end(.endPass)
        #expect(f.summaries.isEmpty && f.journal == nil)
    }

    @Test func doneRemovesTheJournalAndEveryTombstone() throws {
        let f = Fake(); _ = f.start()
        _ = f.change(.put, "GITHUB_TOKEN"); _ = f.change(.forget, "GITHUB_TOKEN")
        f.desk.end(.endPass)
        #expect(f.tombs.count == 2)
        try f.desk.closeSummary(undo: false)
        #expect(f.tombs.isEmpty && f.journal == nil && f.undone.isEmpty)
    }

    @Test func undoRestoresThenCleansUp() throws {
        let f = Fake(); _ = f.start()
        let id = try #require(f.desk.current?.id)
        let s = try #require(f.seq(f.change(.put, "GITHUB_TOKEN")))
        _ = f.change(.put, "NEW_KEY")
        f.desk.end(.endPass)
        try f.desk.closeSummary(undo: true)
        #expect(f.undone.contains(.init(key: "GITHUB_TOKEN", rule: f.rules["GITHUB_TOKEN"], value: .restore(from: FullPassJournal.tombstone(pass: id, seq: s)))))
        #expect(f.undone.contains(.init(key: "NEW_KEY", rule: nil, value: .delete)))
        #expect(f.tombs.isEmpty && f.journal == nil)
    }

    @Test func undoOfAForeignJournalRestoresNothing() throws {
        let f = Fake(); _ = f.start(); _ = f.change(.put, "GITHUB_TOKEN")
        f.desk.end(.endPass)
        f.journal!.entries[0].pass = "fedcba9876543210"
        #expect(throws: FullPassJournal.Mismatch.self) { try f.desk.closeSummary(undo: true) }
        #expect(f.undone.isEmpty && f.journal != nil)
    }

    @Test func aJournalLeftByACrashShowsItsSummaryAtStart() {
        let f = Fake()
        f.journal = FullPassJournal(pass: "0123456789abcdef", agent: "claude", started: f.now)
        f.journal!.entries = [.init(seq: 1, pass: "0123456789abcdef", kind: .added, key: "N", what: "added", ruleBefore: nil, hadValue: false, tombstone: nil, byPerson: false)]
        f.desk.recover()
        #expect(f.summaries.count == 1 && f.summaries[0].ending == PassBook.Ending.appQuit.rawValue)
    }

    // Leak check: a planted value reaches nothing the holder emits

    @Test func aPlantedValueIsSealedAndAppearsInNoAnswerJournalAuditOrSummary() throws {
        let f = Fake()
        let notices = Notices()
        f.desk.noticed = { notices.events.append($0) }
        let planted = "hp-planted-" + UsePass.newID() + UsePass.newID()
        f.values["GITHUB_TOKEN"] = Data(planted.utf8)
        f.values["OTHER"] = Data(planted.utf8)
        var wire: [Data] = []
        func send(_ r: PassRequest, from pid: pid_t) {
            // Through the wire both ways, as the socket would carry it.
            let req = try! #require(PassRequest.decode(r.encoded()))
            let a = f.desk.handle(req, from: PassAsker(pid: pid, chain: ["Terminal", "zsh", "claude", "zsh", "hushporter"]))
            wire.append(r.encoded()); wire.append(a.encoded())
        }
        send(.startFull(.hour), from: 60)
        send(.change(FullChange(kind: .put, key: "GITHUB_TOKEN", args: [], person: false)), from: 61)
        send(.change(FullChange(kind: .forget, key: "OTHER", args: [], person: false)), from: 61)
        send(.change(FullChange(kind: .rule, key: "GITHUB_TOKEN", args: ["GITHUB_TOKEN", "hosts", "x.example"], person: false)), from: 61)
        send(.change(FullChange(kind: .rule, key: "GITHUB_TOKEN", args: ["GITHUB_TOKEN", "hosts", "x.example"], person: true)), from: 61)
        // Drops: OTHER is refused (its value changed), the newest rule entry is dropped (the rule was not changed).
        f.values["OTHER"] = Data((planted + "-changed").utf8)
        send(.drop(seq: 2), from: 61)
        send(.drop(seq: 4), from: 61)
        send(.status, from: 62)
        f.desk.end(.endPass)
        #expect(notices.events.count == 2)
        let out = wire + f.audit.map { try! JSONEncoder().encode($0) } + f.summaries.map { try! JSONEncoder().encode($0) }
            + notices.events.map { e in let t = PassNotice.text(e); return Data((t.title + t.body).utf8) }
            + [try JSONEncoder().encode(try #require(f.journal))]
        let needle = Data(planted.utf8)
        #expect(out.count > 10)
        for d in out { #expect(d.range(of: needle) == nil, "\(String(decoding: d, as: UTF8.self))") }
        // Positive control: the value is there to find, sealed in both tombstones.
        #expect(f.tombs.values.filter { $0.range(of: needle) != nil }.count == 2)
    }

    // Wire

    @Test func theWireCarriesFullPassRequestsAndAnswers() {
        #expect(PassRequest.decode(PassRequest.drop(seq: 3).encoded()) == .drop(seq: 3))
        for bad in [#"{"op":"drop","seq":"0"}"#, #"{"op":"drop","seq":"x"}"#, #"{"op":"drop"}"#] { #expect(PassRequest.decode(Data(bad.utf8)) == nil, "\(bad)") }
        let reqs: [PassRequest] = [.startFull(.halfHour), .change(FullChange(kind: .rule, key: "K", args: ["K", "add-header", "X-A", "a b {key:K}"], person: false)),
                                   .change(FullChange(kind: .put, key: "K", args: [], person: true)), .change(FullChange(kind: .forget, key: "K", args: [], person: false))]
        for r in reqs { #expect(PassRequest.decode(r.encoded()) == r) }
        let answers: [PassAnswer] = [.change(pass: "0123456789abcdef", seq: 4), .panel(widen: "uploads.example.net", reason: nil),
                                     .panel(widen: nil, reason: "always asks"), .recorded(seq: 2)]
        for a in answers { #expect(PassAnswer.decode(a.encoded()) == a) }
    }

    @Test func theWireRefusesBadFullPassRequests() {
        for line in [#"{"op":"start-full","span":"4h"}"#, #"{"op":"change","kind":"rule","key":"_policy","args":"_policy\u001fask","person":"no"}"#,
                     #"{"op":"change","kind":"rule","key":"K","args":"OTHER\u001fask","person":"no"}"#,
                     #"{"op":"change","kind":"drop","key":"K","args":"","person":"no"}"#, #"{"op":"change","kind":"put","key":"K","person":"maybe"}"#] {
            #expect(PassRequest.decode(Data(line.utf8)) == nil, "\(line)")
        }
        // A use pass is never 30 minutes.
        #expect(PassRequest.decode(Data(#"{"op":"start","span":"30m"}"#.utf8)) == nil)
    }
}
