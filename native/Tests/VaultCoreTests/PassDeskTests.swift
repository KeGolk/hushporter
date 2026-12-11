import Foundation
import Testing
@testable import VaultCore

/// The holder's logic with a fake clock, unlock window, start panel and audit log.
@Suite struct PassDeskTests {
    final class Fake: @unchecked Sendable {
        let lock = NSLock()
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        var window: Date?
        var opened: [Date] = []
        var locks = 0
        var asked: [[String]] = []
        var answer: UsePass.Span? = .hour
        var timers: [(TimeInterval, @Sendable () -> Void)] = []
        var audit: [Audit.Entry] = []
        var duringAsk: (() -> Void)?
        var answerWrites: Bool?
        var exits: [(pid_t, @Sendable () -> Void)] = []
        var mark: PassMark?

        lazy var desk = PassDesk(hooks: .init(
            unlockedUntil: { [unowned self] in lock.withLock { window.flatMap { $0 > now ? $0 : nil } } },
            openUntil: { [unowned self] d in lock.withLock { window = d; opened.append(d) } },
            lock: { [unowned self] in lock.withLock { window = nil; locks += 1 } },
            ask: { [unowned self] _, w, asker in
                lock.withLock { asked.append(asker.chain) }
                duringAsk?()
                return lock.withLock { answer.map { ($0, answerWrites ?? w) } }
            },
            after: { [unowned self] d, body in lock.withLock { timers.append((d, body)) } },
            onExit: { [unowned self] pid, body in lock.withLock { exits.append((pid, body)) } },
            saveMark: { [unowned self] m in lock.withLock { mark = m } },
            loadMark: { [unowned self] in lock.withLock { mark } },
            clearMark: { [unowned self] in lock.withLock { mark = nil } },
            now: { [unowned self] in lock.withLock { now } },
            audit: { [unowned self] e in lock.withLock { audit.append(e) } }))

        func started(_ span: UsePass.Span = .hour, writes: Bool = false, chain: [String] = ["Terminal", "zsh", "hushporter"]) -> String? {
            if case .started(let id, _) = desk.handle(.start(span, writes: writes), from: PassAsker(pid: 7, chain: chain)) { return id }
            return nil
        }
    }

    @Test func aStartOpensTheWindowForTheSpanAndIsAudited() throws {
        let f = Fake()
        let id = try #require(f.started())
        #expect(f.opened == [f.now.addingTimeInterval(3600)])
        #expect(f.asked == [["Terminal", "zsh", "hushporter"]])
        let line = try #require(f.audit.last)
        #expect(line.kind == "pass" && line.outcome == "allowed" && line.pass == id && line.program == "Terminal > zsh > hushporter")
        #expect(f.timers.contains { $0.0 == 3600.5 })
    }

    @Test func aRunningPassAnswersReadsAndKeysButNotWritesOrSSH() throws {
        let f = Fake()
        let id = try #require(f.started())
        for use in [UsePass.Use.card(method: "GET"), .card(method: "HEAD"), .key, .unlock] {
            #expect(f.desk.handle(.covered(use), from: PassAsker(pid: 7, chain: [])) == .covered(pass: id), "\(use)")
        }
        for use in [UsePass.Use.card(method: "POST"), .card(method: "OPTIONS"), .card(method: "DELETE"), .ssh] {
            #expect(f.desk.handle(.covered(use), from: PassAsker(pid: 7, chain: [])) == .notCovered, "\(use)")
        }
    }

    @Test func noPassNothingCovered() {
        let f = Fake()
        f.window = f.now.addingTimeInterval(9000)   // unlocked, but no pass
        #expect(f.desk.handle(.covered(.card(method: "GET")), from: PassAsker(pid: 7, chain: [])) == .notCovered)
        #expect(f.desk.handle(.status, from: PassAsker(pid: 7, chain: [])) == PassAnswer.none)
    }

    @Test func aLockOrSleepThatTookTheWindowEndsThePassAndLeavesItLocked() throws {
        let f = Fake()
        let id = try #require(f.started())
        f.window = nil   // Session.current() deleted it after a lock or a sleep
        #expect(f.desk.handle(.covered(.card(method: "GET")), from: PassAsker(pid: 7, chain: [])) == .notCovered)
        #expect(f.desk.current == nil)
        #expect(f.locks == 0 && f.opened.count == 1)
        #expect(f.audit.last?.pass == id && f.audit.last?.reason?.contains("the vault was locked") == true)
        f.window = f.now.addingTimeInterval(600)   // unlocked again by hand: the pass does not come back
        #expect(f.desk.handle(.covered(.card(method: "GET")), from: PassAsker(pid: 7, chain: [])) == .notCovered)
    }

    @Test func aLockThenAFreshUnlockDoesNotReviveThePass() throws {
        let f = Fake()
        let id = try #require(f.started())
        // A lock path that never told the pass (another process's Session.lock), then a new Touch ID unlock.
        f.desk.hooks.lock()
        f.now = f.now.addingTimeInterval(5)
        try f.desk.hooks.openUntil(f.now.addingTimeInterval(8 * 3600))
        #expect(f.desk.handle(.covered(.card(method: "GET")), from: PassAsker(pid: 7, chain: [])) == .notCovered)
        #expect(f.desk.current == nil)
        #expect(f.audit.last?.pass == id && f.audit.last?.reason?.contains("the vault was locked") == true)
        #expect(f.window == f.now.addingTimeInterval(8 * 3600))   // the new window stays: .vaultLocked leaves it
    }

    @Test func theWindowItOpenedStillCounts() throws {
        let f = Fake()
        let id = try #require(f.started())
        f.now = f.now.addingTimeInterval(600)
        #expect(f.desk.handle(.covered(.key), from: PassAsker(pid: 7, chain: [])) == .covered(pass: id))
    }

    @Test func timeEndsItAndLocksWhenItFoundTheVaultLocked() throws {
        let f = Fake()
        f.answer = .quarter
        _ = try #require(f.started(.quarter))
        f.now = f.now.addingTimeInterval(901)
        #expect(f.desk.handle(.covered(.card(method: "GET")), from: PassAsker(pid: 7, chain: [])) == .notCovered)
        #expect(f.locks == 1)
        #expect(f.audit.last?.reason?.contains("its time ran out") == true)
    }

    @Test func itsOwnTimerEndsItToo() throws {
        let f = Fake()
        f.answer = .quarter
        let id = try #require(f.started(.quarter))
        f.now = f.now.addingTimeInterval(901)
        f.timers.first { $0.0 == 900.5 }?.1()
        #expect(f.desk.current == nil && f.locks == 1 && f.audit.last?.pass == id)
    }

    @Test func endingGivesBackTheWindowItFound() throws {
        let f = Fake()
        let prior = f.now.addingTimeInterval(5 * 3600)
        f.window = prior
        _ = try #require(f.started(.hour))
        #expect(f.opened.last == prior)   // never shorter than the window already open
        f.now = f.now.addingTimeInterval(60)
        #expect(f.desk.handle(.end, from: PassAsker(pid: 7, chain: [])) == .ended)
        #expect(f.window == prior && f.locks == 0)

        let g = Fake()
        g.window = g.now.addingTimeInterval(600)   // 10 min left when a 1 h pass starts
        _ = try #require(g.started(.hour))
        g.now = g.now.addingTimeInterval(1200)       // the old window is over by the End
        _ = g.desk.handle(.end, from: PassAsker(pid: 7, chain: []))
        #expect(g.locks == 1)                        // a 1 h pass leaves no 1 h unlock behind
    }

    @Test func aDenyHoldsThatChainForAMinuteAndAuditsIt() {
        let f = Fake()
        f.answer = nil
        let chain = ["Terminal", "claude"]
        #expect(f.desk.handle(.start(.hour, writes: false), from: PassAsker(pid: 7, chain: chain)) == .refused(reason: "declined"))
        f.answer = .hour
        f.now = f.now.addingTimeInterval(30)
        if case .refused(let why) = f.desk.handle(.start(.hour, writes: false), from: PassAsker(pid: 7, chain: chain)) { #expect(why.contains("within a minute")) }
        else { Issue.record("not refused") }
        #expect(f.asked.count == 1)
        #expect(f.audit.contains { $0.outcome == "refused" && $0.reason?.contains("start refused") == true })
        // Another chain may ask; the same one again after the minute.
        #expect(f.desk.handle(.start(.hour, writes: false), from: PassAsker(pid: 7, chain: ["Terminal", "zsh"])) != PassAnswer.refused(reason: "declined"))
        _ = f.desk.handle(.end, from: PassAsker(pid: 7, chain: []))
        f.now = f.now.addingTimeInterval(31)
        if case .started = f.desk.handle(.start(.hour, writes: false), from: PassAsker(pid: 7, chain: chain)) {} else { Issue.record("not started after the minute") }
    }

    @Test func oneStartPanelAtATimeAndNoSecondPass() throws {
        let f = Fake()
        var during: PassAnswer?
        f.duringAsk = { during = f.desk.handle(.start(.hour, writes: false), from: PassAsker(pid: 7, chain: ["Terminal", "other"])) }
        _ = try #require(f.started())
        #expect(during == .refused(reason: "a start panel is already open"))
        f.duringAsk = nil
        #expect(f.desk.handle(.start(.fourHours, writes: false), from: PassAsker(pid: 7, chain: ["x"])) == .refused(reason: "a pass is already running; end it first"))
        #expect(f.asked.count == 1)
    }

    @Test func thePanelsSpanWinsAndStatusShowsIt() throws {
        let f = Fake()
        f.answer = .quarter   // asked for 4 h, the person chose 15 min
        let id = try #require(f.started(.fourHours))
        #expect(f.opened == [f.now.addingTimeInterval(900)])
        #expect(f.desk.handle(.status, from: PassAsker(pid: 7, chain: [])) == .running(pass: id, span: .quarter, until: Int(f.now.addingTimeInterval(900).timeIntervalSince1970), writes: false, used: 0, writesUsed: 0))
    }

    @Test func aWindowThatCannotOpenStartsNoPass() {
        let f = Fake()
        let desk = PassDesk(hooks: .init(unlockedUntil: { nil }, openUntil: { _ in throw CocoaError(.featureUnsupported) }, lock: {},
                                         ask: { s, w, _ in (s, w) }, after: { _, _ in }, audit: { _ in }))
        #expect(desk.handle(.start(.hour, writes: false), from: PassAsker(pid: 7, chain: ["x"])) == .refused(reason: "could not open the vault"))
        #expect(desk.current == nil)
        _ = f
    }

    @Test func passFieldIsWrittenOnlyWhenSet() throws {
        let enc = JSONEncoder()
        let with = String(decoding: try enc.encode(Audit.Entry(kind: "gate", outcome: "allowed", pass: "0123abcd")), as: UTF8.self)
        let without = String(decoding: try enc.encode(Audit.Entry(kind: "gate", outcome: "allowed")), as: UTF8.self)
        #expect(with.contains("\"pass\":\"0123abcd\""))
        #expect(!without.contains("\"pass\""))
    }
}
