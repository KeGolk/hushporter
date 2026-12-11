import Foundation

/// One gate per state folder: the manifest, the env file and the chained receipt log are shared, so a second gate must
/// not start. The gate holds an exclusive flock on `gate.lock` in its state folder for its whole life (the kernel drops
/// it when the gate ends, however it ends). The broker tests the same lock before any Touch ID, so the person is not
/// asked only to be refused after it. A manifest is NOT proof of a running gate and its content is not trusted: any
/// process of the user can write one. It is read only to describe a gate whose lock is held, and every name in it must
/// be a real vault key name before it is shown.
public enum GateProbe {
    public static var stateDir: URL { FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/state/hushporter/gate") }
    public static let lockName = "gate.lock"

    /// What may be said about a running gate: names are only ones the vault knows and that look like key names.
    public struct Running: Equatable {
        public let port: Int?
        public let names: [String]
    }

    /// What the gate lock in a state folder says. `unusable`: the file exists but cannot be opened as a plain file (a
    /// symlink, wrong permissions), so a gate could not take it either and would refuse after the person's Touch ID.
    public enum LockState: Equatable { case free, held, unusable }

    /// Tests the gate lock: takes it and lets it go at once. Opened read-write, as the gate opens it, so a file the gate
    /// could not open reads as unusable here too. A folder with no lock file has no gate.
    public static func lockState(state: URL = stateDir) -> LockState {
        let fd = open(state.appendingPathComponent(lockName).path, O_RDWR | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { return errno == ENOENT ? .free : .unusable }
        defer { close(fd) }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 { _ = flock(fd, LOCK_UN); return .free }
        return errno == EWOULDBLOCK ? .held : .unusable
    }

    /// True when another process holds the gate lock in `state`.
    public static func locked(state: URL = stateDir) -> Bool { lockState(state: state) == .held }

    /// The refusal for an unusable lock file. Names only our own path, never anything read from the folder.
    public static let unusableRefusal = "the gate lock file (~/.local/state/hushporter/gate/gate.lock) cannot be opened as a plain file, so a gate cannot start. If it is a link or not yours, remove it, then ask again."

    /// A key name as the vault holds them: ASCII letters, digits, underscore, dot and hyphen, 1 to 64 characters.
    public static func looksLikeKeyName(_ s: String) -> Bool {
        (1...64).contains(s.utf8.count) && s.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x5F || $0 == 0x2E || $0 == 0x2D }
    }

    /// The running gate of `state`, or nil when its lock is free. `known` is the set of key names the vault policy has;
    /// manifest names outside it, or outside the key-name charset, are dropped, never shown.
    public static func running(state: URL = stateDir, known: Set<String>) -> Running? {
        guard locked(state: state) else { return nil }
        let m = (try? Data(contentsOf: state.appendingPathComponent("manifest.json"))).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
        let port = (m?["port"] as? Int).flatMap { (1...65535).contains($0) ? $0 : nil }
        var seen = Set<String>()
        let names = (m?["keys"] as? [[String: Any]] ?? []).compactMap { $0["name"] as? String }
            .filter { looksLikeKeyName($0) && known.contains($0) && seen.insert($0).inserted }
        return Running(port: port, names: names)
    }

    /// A gate from a build before the lock (0.5.0-rc.2 and older) holds no lock, so the probe cannot see it, and the first
    /// start after an update could run beside it and overwrite the shared state. When the lock is free but the manifest
    /// names a port where something answers, return that port so `doctor` can say "possibly an old gate". A note only:
    /// any program can listen on a port, so this never refuses anything.
    public static func possiblyOldGate(state: URL = stateDir) -> Int? {
        guard lockState(state: state) == .free,
              let d = try? Data(contentsOf: state.appendingPathComponent("manifest.json")),
              let m = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              let port = m["port"] as? Int, (1...65535).contains(port) else { return nil }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = in_port_t(UInt16(port).bigEndian); a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let up = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } } == 0
        return up ? port : nil
    }

    /// The doctor's note for `possiblyOldGate`. Port number only; nothing else from the manifest.
    public static func oldGateNote(port: Int) -> String {
        "note: no gate holds the gate lock, but the gate manifest names port \(port) and something answers there. It may be a gate from an older Hushporter build, which a newer gate cannot see. If it is, stop it and start the gate again."
    }

    /// The refusal text. Says which gate runs and how to stop it; builds no command from file content.
    public static func refusal(_ r: Running) -> String {
        var s = "a gate already runs on this state folder"
        if let p = r.port { s += ", on port \(p)" }
        if !r.names.isEmpty { s += ", with " + r.names.map(Display.safe).joined(separator: ", ") }
        return s + ". Stop the hushporter gate that is running (end its process, or the session that started it), then ask again; one gate serves one state folder."
    }
}
