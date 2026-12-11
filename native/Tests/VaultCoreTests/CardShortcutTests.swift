import Foundation
import Testing
@testable import VaultCore

/// Pass step 4: "Start a 1 hour pass for AGENT (reads)" on an approval card. Only ever a use pass for reads, never the
/// default, and the card is answered only by the pass the holder's own panel started.
@Suite struct CardShortcutTests {
    @Test func offeredOnReadCardsOnly() {
        #expect(CardShortcut.offers(method: "GET", alwaysAsk: false, passRunning: false))
        #expect(CardShortcut.offers(method: "HEAD", alwaysAsk: false, passRunning: false))
        // OPTIONS is a write to a pass (UsePass.Use.isWrite), so a reads pass would not answer it.
        for m in ["OPTIONS", "POST", "PUT", "PATCH", "DELETE", "get"] {
            #expect(!CardShortcut.offers(method: m, alwaysAsk: false, passRunning: false), "\(m)")
        }
    }

    @Test func neverOnAnAlwaysAskKeyOrWhileAPassRuns() {
        #expect(!CardShortcut.offers(method: "GET", alwaysAsk: true, passRunning: false))
        #expect(!CardShortcut.offers(method: "GET", alwaysAsk: false, passRunning: true))
    }

    @Test func theStartAskedForIsOneHourOfReads() {
        #expect(CardShortcut.request == .start(.hour, writes: false))
    }

    @Test func aStartedPassThatCoversTheCardAnswersIt() {
        #expect(CardShortcut.next(start: .started(pass: "0123456789abcdef", until: 1), covered: "0123456789abcdef", left: 40) == .passed("0123456789abcdef"))
    }

    @Test func anythingElseShowsTheCardAgainForTheTimeLeft() {
        let started = PassAnswer.started(pass: "0123456789abcdef", until: 1)
        #expect(CardShortcut.next(start: .refused(reason: "declined"), covered: nil, left: 40) == .showCard(seconds: 40))
        #expect(CardShortcut.next(start: nil, covered: nil, left: 40) == .showCard(seconds: 40))
        #expect(CardShortcut.next(start: started, covered: nil, left: 40) == .showCard(seconds: 40))
        // A covered answer without a start from this click (another pass) is not this shortcut's to use.
        #expect(CardShortcut.next(start: .refused(reason: "a pass is already running; end it first"), covered: "fedcba9876543210", left: 40)
                == .showCard(seconds: 40))
        // A covered answer from a different pass than the one just started is not used either.
        #expect(CardShortcut.next(start: started, covered: "fedcba9876543210", left: 40) == .showCard(seconds: 40))
    }

    @Test func noTimeLeftDeniesAsATimeout() {
        #expect(CardShortcut.next(start: .refused(reason: "declined"), covered: nil, left: 1.5) == .timedOut)
        #expect(CardShortcut.next(start: .refused(reason: "declined"), covered: nil, left: -3) == .timedOut)
    }

    @Test func theViewAnswerIsNotAnApproval() {
        // The card's "pass" answer approves nothing by itself.
        #expect(ApproverChoice(viewAnswer: "pass") == .deny)
        #expect(CardShortcut.isShortcut("pass") && !CardShortcut.isShortcut("once") && !CardShortcut.isShortcut(nil))
    }

    // The broker's side, as ApproverPanel runs it.

    @Test func offeredOnlyWhenTheHolderSaysNoPassRuns() {
        #expect(CardShortcut.offers(method: "GET", alwaysAsk: false, status: PassAnswer.none))
        // No holder (no answer) offers nothing: there is no one to start the pass.
        #expect(!CardShortcut.offers(method: "GET", alwaysAsk: false, status: nil))
        #expect(!CardShortcut.offers(method: "GET", alwaysAsk: false,
                                     status: .running(pass: "0123456789abcdef", span: .hour, until: 1, writes: false, used: 0, writesUsed: 0)))
        #expect(!CardShortcut.offers(method: "GET", alwaysAsk: true, status: PassAnswer.none))
        #expect(!CardShortcut.offers(method: "POST", alwaysAsk: false, status: PassAnswer.none))
    }

    final class Holder: @unchecked Sendable {
        var start: PassAnswer?; var covers: String?
        var asked: [PassRequest] = []; var timeouts: [TimeInterval] = []; var coversAsked = 0
        init(start: PassAnswer?, covers: String?) { self.start = start; self.covers = covers }
        func follow(left: TimeInterval) -> CardShortcut.Next {
            CardShortcut.follow(left: left, ask: { r, t in self.asked.append(r); self.timeouts.append(t); return self.start },
                                covers: { self.coversAsked += 1; return self.covers }, leftNow: { left })
        }
    }

    @Test func aClickAsksForAReadsHourThenWhetherThatPassCoversTheCard() {
        let h = Holder(start: .started(pass: "0123456789abcdef", until: 1), covers: "0123456789abcdef")
        #expect(h.follow(left: 50) == .passed("0123456789abcdef"))
        #expect(h.asked == [.start(.hour, writes: false)] && h.coversAsked == 1)
        #expect(h.timeouts == [50])
    }

    @Test func noStartMeansCoveredIsNeverAsked() {
        let h = Holder(start: .refused(reason: "declined"), covers: "0123456789abcdef")
        #expect(h.follow(left: 50) == .showCard(seconds: 50))
        #expect(h.coversAsked == 0)
        let gone = Holder(start: nil, covers: "0123456789abcdef")
        #expect(gone.follow(left: 50) == .showCard(seconds: 50) && gone.coversAsked == 0)
    }

    @Test func theStartWaitFitsTheCardsTimeAndThePanels() {
        let h = Holder(start: nil, covers: nil)
        _ = h.follow(left: 400); _ = h.follow(left: 0.5)
        #expect(h.timeouts == [95, 2])
    }
}
