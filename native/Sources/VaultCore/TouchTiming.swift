import Foundation

/// Item 5 (2026-11-24): a finger resting on the sensor approved a card the moment it opened (live check, 2026-11-11,
/// card 3). Touch ID now arms a moment after a card shows, a match too soon after arming asks for a fresh touch, and a
/// write that follows a card just approved for the same agent waits longer, so a second card is read, not swept.
public enum TouchTiming {
    /// A match this soon after the sensor armed is a finger that was already there.
    public static let tooFast: TimeInterval = 0.3
    /// How long a card waits before Touch ID arms.
    public static let arm: TimeInterval = 1
    /// For a write right after an approval for the same agent.
    public static let armAfterApproval: TimeInterval = 2.5
    /// What "right after" means.
    public static let recent: TimeInterval = 20

    public static func armDelay(method: String, consumer: String, lastApproved: [String: Date], now: Date) -> TimeInterval {
        let write = !ApprovalCard.readMethods.contains(method.uppercased())
        guard write, let last = lastApproved[consumer], now.timeIntervalSince(last) < recent else { return arm }
        return armAfterApproval
    }

    public static func isTooFast(armedAt: Date, matchedAt: Date) -> Bool { matchedAt.timeIntervalSince(armedAt) < tooFast }
}
