import Darwin
import Foundation

/// RT-12 (3): manifest.json sits in a folder the agent can write, so the port it names is checked against the process
/// that actually listens there. Only a root-owned binary in the installed folder counts as Hushporter's gate; a fake
/// listener (an agent's own server, to collect the requests and their reasons) is refused before any request is sent.
public enum GateListener {
    public static let installedFolder = "/usr/local/libexec/hushporter"

    /// Whether every process listening on TCP `port` runs a root-owned binary from the installed folder, and there is one.
    public static func isInstalledGate(port: Int) -> Bool {
        let pids = listeners(port: port)
        guard !pids.isEmpty else { return false }
        return pids.allSatisfy { pid in executablePath(pid).map(isInstalledBinary) ?? false }
    }

    /// The processes this user can see that hold a listening TCP socket on `port`.
    public static func listeners(port: Int) -> Set<pid_t> {
        var out = Set<pid_t>()
        let bytes = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard bytes > 0 else { return out }
        var pids = [pid_t](repeating: 0, count: Int(bytes) / MemoryLayout<pid_t>.size + 64)
        let got = pids.withUnsafeMutableBytes { proc_listpids(UInt32(PROC_ALL_PIDS), 0, $0.baseAddress, Int32($0.count)) }
        guard got > 0 else { return out }
        for pid in pids.prefix(Int(got) / MemoryLayout<pid_t>.size) where pid > 0 {
            let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard size > 0 else { continue }
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.stride + 8)
            let used = fds.withUnsafeMutableBytes { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count)) }
            guard used > 0 else { continue }
            for fd in fds.prefix(Int(used) / MemoryLayout<proc_fdinfo>.stride) where fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
                var si = socket_fdinfo()
                let n = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, Int32(MemoryLayout<socket_fdinfo>.size))
                guard n == Int32(MemoryLayout<socket_fdinfo>.size), si.psi.soi_kind == Int32(SOCKINFO_TCP) else { continue }
                let tcp = si.psi.soi_proto.pri_tcp
                guard tcp.tcpsi_state == Int32(TSI_S_LISTEN) else { continue }
                let lport = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: tcp.tcpsi_ini.insi_lport)))
                if lport == port { out.insert(pid) }
            }
        }
        return out
    }

    public static func executablePath(_ pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return nil }
        return String(cString: buf)
    }

    /// A regular file in the installed folder, owned by root and writable by nobody else, in a folder of the same kind.
    static func isInstalledBinary(_ path: String) -> Bool {
        guard (path as NSString).deletingLastPathComponent == installedFolder else { return false }
        var st = stat(), dir = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == 0, st.st_mode & 0o022 == 0,
              lstat(installedFolder, &dir) == 0, (dir.st_mode & S_IFMT) == S_IFDIR, dir.st_uid == 0, dir.st_mode & 0o022 == 0 else { return false }
        return true
    }
}

/// RT-12 (3): a child the server starts (the broker for run_with_keys and request_key) runs in its own process group,
/// awaited without blocking a cooperative thread. Cancelling the call (notifications/cancelled, or the end of input)
/// sends SIGTERM to the whole group, then SIGKILL after two seconds, so nothing it started keeps running.
public enum ChildProcess {
    public static func run(_ path: String, _ args: [String]) async throws -> (Int32, String) {
        let state = ChildState()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<(Int32, String), Error>) in
                var fds: [Int32] = [0, 0]
                guard pipe(&fds) == 0 else { return c.resume(throwing: POSIXError(.EMFILE)) }
                var fa: posix_spawn_file_actions_t?
                posix_spawn_file_actions_init(&fa)
                posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0)
                posix_spawn_file_actions_adddup2(&fa, fds[1], 1)
                posix_spawn_file_actions_adddup2(&fa, fds[1], 2)
                posix_spawn_file_actions_addclose(&fa, fds[0])
                posix_spawn_file_actions_addclose(&fa, fds[1])
                var attr: posix_spawnattr_t?
                posix_spawnattr_init(&attr)
                posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT))
                posix_spawnattr_setpgroup(&attr, 0)
                let argv: [UnsafeMutablePointer<CChar>?] = ([path] + args).map { strdup($0) } + [nil]
                defer { argv.forEach { free($0) }; posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&attr) }
                var pid: pid_t = 0
                let rc = posix_spawn(&pid, path, &fa, &attr, argv, [nil])
                close(fds[1])
                guard rc == 0 else { close(fds[0]); return c.resume(throwing: POSIXError(POSIXErrorCode(rawValue: rc) ?? .EIO)) }
                state.started(pid)
                let reader = fds[0]
                Thread.detachNewThread {
                    var out = Data()
                    var buf = [UInt8](repeating: 0, count: 65536)
                    while true {
                        let n = read(reader, &buf, buf.count)
                        if n <= 0 { break }
                        out.append(buf, count: n)
                    }
                    close(reader)
                    var st: Int32 = 0
                    while waitpid(pid, &st, 0) < 0 && errno == EINTR {}
                    let code: Int32 = (st & 0x7f) == 0 ? (st >> 8) & 0xff : 128 + (st & 0x7f)
                    c.resume(returning: (code, String(decoding: out, as: UTF8.self)))
                }
            }
        } onCancel: {
            state.cancel()
        }
    }
}

private final class ChildState: @unchecked Sendable {
    private let lock = NSLock()
    private var pid: pid_t = 0
    private var cancelled = false

    func started(_ p: pid_t) {
        lock.lock(); pid = p; let c = cancelled; lock.unlock()
        if c { cancel() }
    }
    func cancel() {
        lock.lock(); cancelled = true; let p = pid; lock.unlock()
        guard p > 0 else { return }
        kill(-p, SIGTERM)
        // The group can outlive its leader, so the group gets SIGKILL whatever the leader did with SIGTERM.
        DispatchQueue.global().asyncAfter(deadline: .now() + 2) { kill(-p, SIGKILL) }
    }
}
