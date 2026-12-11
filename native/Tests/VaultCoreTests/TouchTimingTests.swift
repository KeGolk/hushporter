import Foundation
import Testing
@testable import VaultCore

struct TouchTimingTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    @Test func aCardArmsAfterAMomentAndAWriteAfterAnApprovalWaitsLonger() {
        let none: [String: Date] = [:], just = ["grant:bot:1": now.addingTimeInterval(-5)]
        #expect(TouchTiming.armDelay(method: "POST", consumer: "grant:bot:1", lastApproved: none, now: now) == TouchTiming.arm)
        #expect(TouchTiming.armDelay(method: "POST", consumer: "grant:bot:1", lastApproved: just, now: now) == TouchTiming.armAfterApproval)
        #expect(TouchTiming.armDelay(method: "delete", consumer: "grant:bot:1", lastApproved: just, now: now) == TouchTiming.armAfterApproval)
        // OPTIONS is a write, as the card and the gate have it.
        #expect(TouchTiming.armDelay(method: "OPTIONS", consumer: "grant:bot:1", lastApproved: just, now: now) == TouchTiming.armAfterApproval)
        #expect(TouchTiming.armDelay(method: "head", consumer: "grant:bot:1", lastApproved: just, now: now) == TouchTiming.arm)
        // A read, another agent, or an approval long ago: the usual moment.
        #expect(TouchTiming.armDelay(method: "GET", consumer: "grant:bot:1", lastApproved: just, now: now) == TouchTiming.arm)
        #expect(TouchTiming.armDelay(method: "POST", consumer: "local", lastApproved: just, now: now) == TouchTiming.arm)
        #expect(TouchTiming.armDelay(method: "POST", consumer: "grant:bot:1", lastApproved: ["grant:bot:1": now.addingTimeInterval(-60)], now: now) == TouchTiming.arm)
        #expect(TouchTiming.arm >= 1 && TouchTiming.armAfterApproval > TouchTiming.arm)
    }
    @Test func aMatchRightAfterArmingIsAFingerThatWasAlreadyThere() {
        #expect(TouchTiming.isTooFast(armedAt: now, matchedAt: now.addingTimeInterval(0.1)))
        #expect(!TouchTiming.isTooFast(armedAt: now, matchedAt: now.addingTimeInterval(0.6)))
    }
}
