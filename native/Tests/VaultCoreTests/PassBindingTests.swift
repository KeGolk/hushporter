import Foundation
import Testing
@testable import VaultCore

/// Step 2 of the pass (docs/specs/pass-design.md): one gate session and one consumer (SPEC 8.2), the gate's exit,
/// three refusals, the crash mark, and the writes tick through the start panel.
@Suite struct PassBindingTests {
    typealias Fake = PassDeskTests.Fake
    static func from(_ pid: pid_t) -> PassAsker { PassAsker(pid: pid, chain: []) }

    @Test func theFirstCoveredCardBindsTheGateAndConsumer() throws {
        let f = Fake()
        let id = try #require(f.started())
        let bound = UsePass.Use.card(method: "GET", consumer: "claude")
        #expect(f.desk.handle(.covered(bound), from: Self.from(41)) == .covered(pass: id))
        // Control: the bound pair stays covered.
        #expect(f.desk.handle(.covered(bound), from: Self.from(41)) == .covered(pass: id))
        // A second gate broker, or a second consumer on the same gate, gets the panel.
        #expect(f.desk.handle(.covered(bound), from: Self.from(42)) == .notCovered)
        #expect(f.desk.handle(.covered(.card(method: "GET", consumer: "other")), from: Self.from(41)) == .notCovered)
        // Keys and unlocks for programs already allowed are not gate cards: the card binding does not touch them.
        // RT-11 (5): they are bound to the program the pass started for instead (UsePassOwnerTests), so another
        // process gets its panel.
        #expect(f.desk.handle(.covered(.key), from: Self.from(7)) == .covered(pass: id))
        #expect(f.desk.handle(.covered(.key), from: Self.from(99)) == .notCovered)
        #expect(f.exits.map(\.0) == [41])
    }

    @Test func aNotCoveredCardDoesNotBind() throws {
        let f = Fake()
        let id = try #require(f.started())
        // A write in a reads pass is refused by the pass, so it must not bind the pass to that gate.
        #expect(f.desk.handle(.covered(.card(method: "POST", consumer: "a")), from: Self.from(41)) == .notCovered)
        #expect(f.desk.handle(.covered(.card(method: "GET", consumer: "b")), from: Self.from(42)) == .covered(pass: id))
        #expect(f.exits.map(\.0) == [42])
    }

    @Test func theBoundGateExitingEndsThePass() throws {
        let f = Fake()
        f.window = f.now.addingTimeInterval(600)   // unlocked before the pass: given back at the end
        let id = try #require(f.started())
        #expect(f.desk.handle(.covered(.card(method: "GET", consumer: "c")), from: Self.from(41)) == .covered(pass: id))
        let exit = try #require(f.exits.first)
        exit.1()
        #expect(f.desk.current == nil)
        #expect(f.audit.last?.pass == id && f.audit.last?.reason?.contains(PassBook.Ending.gateClosed.rawValue) == true)
        #expect(f.window == f.now.addingTimeInterval(600))
        #expect(f.mark == nil)
    }

    @Test func anExitAfterTheNextPassStartedEndsNothing() throws {
        let f = Fake()
        _ = try #require(f.started())
        _ = f.desk.handle(.covered(.card(method: "GET", consumer: "c")), from: Self.from(41))
        let exit = try #require(f.exits.first)
        f.desk.end(.endPass)
        let second = try #require(f.started())
        exit.1()
        #expect(f.desk.current?.id == second)
    }

    @Test func threeRefusalsEndThePassAndGiveTheWindowBack() throws {
        let f = Fake()
        f.window = f.now.addingTimeInterval(600)
        let id = try #require(f.started())
        _ = f.desk.handle(.covered(.card(method: "GET", consumer: "c")), from: Self.from(41))
        #expect(f.desk.handle(.refused(consumer: "c"), from: Self.from(41)) == .noted)
        #expect(f.desk.handle(.refused(consumer: nil), from: Self.from(55)) == .noted)   // a refused run
        #expect(f.desk.current?.id == id)
        _ = f.desk.handle(.refused(consumer: "c"), from: Self.from(41))
        #expect(f.desk.current == nil)
        #expect(f.audit.last?.reason?.contains(PassBook.Ending.threeRefusals.rawValue) == true)
        #expect(f.window == f.now.addingTimeInterval(600) && f.locks == 0)
        // The next request shows its card.
        #expect(f.desk.handle(.covered(.card(method: "GET", consumer: "c")), from: Self.from(41)) == .notCovered)
    }

    @Test func refusalsFromAnotherGateOrConsumerDoNotCount() throws {
        let f = Fake()
        let id = try #require(f.started())
        _ = f.desk.handle(.covered(.card(method: "GET", consumer: "c")), from: Self.from(41))
        for _ in 0..<5 {
            _ = f.desk.handle(.refused(consumer: "c"), from: Self.from(42))
            _ = f.desk.handle(.refused(consumer: "other"), from: Self.from(41))
        }
        #expect(f.desk.current?.id == id)
    }

    @Test func aNewPassStartsWithNoStrikes() throws {
        let f = Fake()
        _ = try #require(f.started())
        _ = f.desk.handle(.refused(consumer: nil), from: Self.from(55))
        _ = f.desk.handle(.refused(consumer: nil), from: Self.from(55))
        f.desk.end(.endPass)
        let second = try #require(f.started())
        _ = f.desk.handle(.refused(consumer: nil), from: Self.from(55))
        #expect(f.desk.current?.id == second)
    }

    @Test func theCrashMarkHoldsTheWindowItOpenedAndGoesAtTheEnd() throws {
        let f = Fake()
        let prior = f.now.addingTimeInterval(600)
        f.window = prior
        let id = try #require(f.started())
        let m = try #require(f.mark)
        #expect(m.id == id && m.prior == prior && m.opened == f.window)
        f.desk.end(.endPass)
        #expect(f.mark == nil)
    }

    @Test func recoveryGivesBackThePriorWindowWhenThePassWindowIsStillOpen() throws {
        let f = Fake()
        let prior = f.now.addingTimeInterval(600)
        f.window = prior
        _ = try #require(f.started())
        // The app was killed: a new desk (a new app) finds the mark and the pass's window.
        let g = Fake()
        g.now = f.now; g.window = f.window; g.mark = f.mark
        g.desk.recover()
        #expect(g.window == prior && g.locks == 0 && g.mark == nil)
        #expect(g.audit.last?.pass == f.mark?.id)
    }

    @Test func recoveryLocksWhenThereWasNoWindowBefore() throws {
        let f = Fake()
        _ = try #require(f.started())
        let g = Fake()
        g.now = f.now; g.window = f.window; g.mark = f.mark
        g.desk.recover()
        #expect(g.window == nil && g.locks == 1 && g.mark == nil)
    }

    @Test func recoveryLeavesAWindowThePassDidNotOpen() throws {
        let f = Fake()
        _ = try #require(f.started())
        // Locked and unlocked again by hand since the crash: that window is the person's, not the pass's.
        let g = Fake()
        g.now = f.now.addingTimeInterval(30); g.mark = f.mark
        g.window = g.now.addingTimeInterval(7200)
        g.desk.recover()
        #expect(g.window == g.now.addingTimeInterval(7200) && g.locks == 0 && g.opened.isEmpty && g.mark == nil)
    }

    @Test func noMarkNoRecovery() {
        let f = Fake()
        f.window = f.now.addingTimeInterval(600)
        f.desk.recover()
        #expect(f.window == f.now.addingTimeInterval(600) && f.locks == 0 && f.audit.isEmpty)
    }

    @Test func theWritesTickIsThePanelsNotTheAskers() throws {
        let f = Fake()
        f.answerWrites = false   // asked with --writes, unticked in the panel
        let id = try #require(f.started(writes: true))
        #expect(f.desk.handle(.covered(.card(method: "POST", consumer: "c")), from: Self.from(41)) == .notCovered)
        f.desk.end(.endPass)
        f.now = f.now.addingTimeInterval(120)
        f.answerWrites = true    // asked for reads, ticked in the panel
        let w = try #require(f.started(writes: false))
        #expect(w != id)
        #expect(f.desk.handle(.covered(.card(method: "POST", consumer: "c")), from: Self.from(41)) == .covered(pass: w))
        #expect(f.desk.handle(.covered(.ssh), from: Self.from(7)) == .covered(pass: w))
        #expect(f.audit.contains { $0.pass == w && $0.reason?.contains("reads and writes") == true })
    }

    @Test func statusCarriesTheCounts() throws {
        let f = Fake()
        f.answerWrites = true; f.answer = .fourHours
        let id = try #require(f.started(.fourHours))
        _ = f.desk.handle(.covered(.card(method: "GET", consumer: "c")), from: Self.from(41))
        _ = f.desk.handle(.covered(.card(method: "PUT", consumer: "c")), from: Self.from(41))
        _ = f.desk.handle(.covered(.unlock), from: Self.from(41))
        guard case .running(let pass, let span, _, let writes, let used, let writesUsed) = f.desk.handle(.status, from: Self.from(1)) else {
            Issue.record("no status"); return
        }
        #expect(pass == id && span == .fourHours && writes && used == 2 && writesUsed == 1)
    }
}
