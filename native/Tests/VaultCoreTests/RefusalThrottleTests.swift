import Foundation
import Testing
@testable import VaultCore

/// A program that is not our build can connect to the pass socket in a loop; the audit log gets one line per pid per
/// minute, and the next line counts the ones left out.
@Suite struct RefusalThrottleTests {
    @Test func onePerPidPerMinuteAndTheRestCounted() {
        let t = RefusalThrottle()
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(t.note(pid: 42, now: t0) == 0)
        for i in 1...500 { #expect(t.note(pid: 42, now: t0.addingTimeInterval(Double(i) / 10)) == nil) }
        #expect(t.note(pid: 43, now: t0.addingTimeInterval(1)) == 0)
        #expect(t.note(pid: 42, now: t0.addingTimeInterval(61)) == 500)
        #expect(t.note(pid: 42, now: t0.addingTimeInterval(62)) == nil)
        #expect(t.note(pid: nil, now: t0) == 0)
        #expect(t.note(pid: nil, now: t0.addingTimeInterval(1)) == nil)
    }

    @Test func itsMemoryStaysSmall() {
        let t = RefusalThrottle()
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        for p in 0..<10_000 { _ = t.note(pid: pid_t(p), now: t0.addingTimeInterval(Double(p) / 100)) }
        #expect(t.count <= 6_100)   // only pids seen in the last minute
    }
}
