import Foundation

/// One audit line per pid per minute for connections the pass socket refuses (any local program can connect in a
/// loop). `note` returns nil to write nothing, or the number of refusals left out since this pid's last line.
public final class RefusalThrottle: @unchecked Sendable {
    public static let window: TimeInterval = 60
    private let lock = NSLock()
    private var seen: [pid_t: (last: Date, skipped: Int)] = [:]

    public init() {}

    public func note(pid: pid_t?, now: Date) -> Int? {
        let key = pid ?? -1
        return lock.withLock {
            seen = seen.filter { now.timeIntervalSince($0.value.last) < Self.window || $0.value.skipped > 0 && now.timeIntervalSince($0.value.last) < 2 * Self.window }
            if let s = seen[key], now.timeIntervalSince(s.last) < Self.window {
                seen[key] = (s.last, s.skipped + 1)
                return nil
            }
            let skipped = seen[key]?.skipped ?? 0
            seen[key] = (now, 0)
            return skipped
        }
    }

    var count: Int { lock.withLock { seen.count } }
}
