import Foundation

/// One gate per state folder: an exclusive, non-blocking flock on `gate.lock` taken before the gate writes anything and
/// held for its life. The kernel drops it when the process ends, so a crashed gate never blocks the next one, and a
/// port that another program now uses is irrelevant. VaultCore's GateProbe tests the same file for the broker.
public enum GateLock {
    public enum Failure: Error, CustomStringConvertible {
        case held
        case cannotOpen(Int32)
        public var description: String {
            switch self {
            case .held: return "a gate already runs on this state folder"
            case .cannotOpen(let e): return "cannot open the gate lock file: \(String(cString: strerror(e)))"
            }
        }
    }

    public static let name = "gate.lock"

    /// Takes the lock and returns its descriptor, which the caller keeps open (never closes) for its life.
    public static func acquire(in state: URL) throws -> Int32 {
        let fd = open(state.appendingPathComponent(name).path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw Failure.cannotOpen(errno) }
        // The broker's probe takes this lock for an instant to test it. A gate that starts in that instant must not read
        // the probe as a running gate, so a held lock is tried again for about 250 ms before it counts as held.
        for attempt in 0..<11 {
            if flock(fd, LOCK_EX | LOCK_NB) == 0 { return fd }
            let e = errno
            guard e == EWOULDBLOCK, attempt < 10 else {
                close(fd)
                throw e == EWOULDBLOCK ? Failure.held : Failure.cannotOpen(e)
            }
            usleep(25_000)
        }
        close(fd)
        throw Failure.held
    }
}
