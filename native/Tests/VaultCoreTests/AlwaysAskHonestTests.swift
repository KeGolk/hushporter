import Testing
@testable import VaultCore

/// "Always asks" must be true: a key that never asks (automatic, and no gate approval) cannot carry the mark, and no
/// later change may leave a marked key never asking.
@Suite struct AlwaysAskHonestTests {
    func rule(_ mode: KeyRule.Mode, approve: Bool?, mark: Bool?) -> KeyRule {
        var r = KeyRule(mode: mode)
        if let approve { r.gate = GateRule(); r.gate!.approve = approve }
        r.alwaysAsk = mark
        return r
    }

    @Test func aKeyThatNeverAsksCannotBeMarked() {
        #expect(RuleChange.alwaysAskDishonest(rule(.automatic, approve: nil, mark: true)) != nil)
        #expect(RuleChange.alwaysAskDishonest(rule(.automatic, approve: false, mark: true)) != nil)
    }

    @Test func aKeyThatAsksMayBeMarked() {
        #expect(RuleChange.alwaysAskDishonest(rule(.ask, approve: nil, mark: true)) == nil)
        #expect(RuleChange.alwaysAskDishonest(rule(.automatic, approve: true, mark: true)) == nil)
    }

    @Test func anUnmarkedKeyIsNeverRefused() {
        #expect(RuleChange.alwaysAskDishonest(rule(.automatic, approve: nil, mark: nil)) == nil)
        #expect(RuleChange.alwaysAskDishonest(rule(.automatic, approve: nil, mark: false)) == nil)
    }
}
