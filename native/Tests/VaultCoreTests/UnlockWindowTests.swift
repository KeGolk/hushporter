import Testing
@testable import VaultCore

struct UnlockWindowTests {
    @Test func aLockedScreenEndsTheWindow() {
        #expect(UnlockWindow.ended(openedMono: 100, openedUp: 100, mono: 101, up: 101, screenLocked: true))
        #expect(UnlockWindow.ended(openedMono: nil, openedUp: nil, mono: 101, up: 101, screenLocked: true))
    }
    @Test func aSleepSinceTheUnlockEndsItAndAwakeTimeDoesNot() {
        // Awake for an hour: both clocks move together.
        #expect(!UnlockWindow.ended(openedMono: 100, openedUp: 50, mono: 3700, up: 3650, screenLocked: false))
        // Ten minutes asleep: the monotonic clock is 600 s ahead of uptime.
        #expect(UnlockWindow.ended(openedMono: 100, openedUp: 50, mono: 800, up: 150, screenLocked: false))
        // A few seconds of drift is not a sleep.
        #expect(!UnlockWindow.ended(openedMono: 100, openedUp: 50, mono: 210, up: 140, screenLocked: false))
    }
    @Test func aWindowFromAnOlderBuildIsJudgedByTheScreenOnly() {
        #expect(!UnlockWindow.ended(openedMono: nil, openedUp: nil, mono: 999_999, up: 1, screenLocked: false))
    }
}
