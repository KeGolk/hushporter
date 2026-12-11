import Foundation

/// Item 2b (2026-11-24): when an open unlock window ends before its time. A locked screen ends it; so does a sleep
/// since the unlock, seen as the gap between a clock that counts sleep and one that does not (both immune to the wall
/// clock being set). A window opened by an older build has no clock readings: only the screen counts for it.
public enum UnlockWindow {
    /// More than this many seconds of sleep since the unlock ends it (the clocks drift a little apart awake).
    public static let sleepSlack: Double = 30

    public static func ended(openedMono: Double?, openedUp: Double?, mono: Double, up: Double, screenLocked: Bool) -> Bool {
        if screenLocked { return true }
        guard let m = openedMono, let u = openedUp else { return false }
        return (mono - m) - (up - u) > sleepSlack
    }
}
