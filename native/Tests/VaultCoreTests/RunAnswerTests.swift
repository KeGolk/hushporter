import Testing
@testable import VaultCore

/// The per-use approval panel's answer, read the way ApproveFlow reads it.
struct RunAnswerTests {
    @Test func aTouchOnAPanelWithNoTickBoxApprovesOnce() {
        // An ask-every-time key's panel has no "Always allow" box, so its touch (or password) finishes with "ok".
        #expect(RunAnswer(panel: "ok") == .once)
    }

    @Test func theTickBoxAnswersKeepTheirMeaning() {
        #expect(RunAnswer(panel: "once") == .once)
        #expect(RunAnswer(panel: "always") == .always)
    }

    @Test func cancelEscTimeoutAndAnythingElseDecline() {
        #expect(RunAnswer(panel: nil) == .cancelled)
        for odd in ["", "OK", "Once", "allow", "always please", "yes"] {
            #expect(RunAnswer(panel: odd) == .cancelled, "\(odd)")
        }
    }
}
