import Darwin
import Foundation

/// What the kernel says about a process. `path` comes from proc_pidpath, which a process cannot fake
/// (argv[0] and `ps -o comm` can be). `args` is the process's own argv: shown, never trusted.
public struct ProcInfo: Equatable, Sendable {
    public let pid: pid_t
    public let ppid: pid_t
    public let path: String
    public let args: [String]
}

public enum Proc {
    public static func info(_ pid: pid_t) -> ProcInfo? {
        guard pid > 0, let path = realPath(pid) else { return nil }
        return ProcInfo(pid: pid, ppid: parent(pid) ?? 0, path: path, args: args(pid))
    }

    public static func realPath(_ pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        return n > 0 ? String(decoding: buf.prefix(Int(n)).map { UInt8(bitPattern: $0) }, as: UTF8.self) : nil
    }

    /// When the process started, in microseconds since 1970, from the kernel. With the pid, this names one process:
    /// a pid can be reused, a (pid, start) pair cannot.
    public static func startTime(_ pid: pid_t) -> UInt64? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0, size > 0, info.kp_proc.p_pid == pid else { return nil }
        let t = info.kp_proc.p_un.__p_starttime
        return UInt64(t.tv_sec) * 1_000_000 + UInt64(t.tv_usec)
    }

    /// M7: the process that started this one, read so a pid reused in between cannot stand in for it (F1). The parent
    /// must have started no later than this process, still be our parent after its path and argv are read, and have
    /// the same start time then: a process that took over the pid would have started after us.
    public static func asker() -> ProcInfo? {
        let ppid = getppid()
        guard ppid > 1, let before = startTime(ppid), let mine = startTime(getpid()) else { return nil }
        guard let p = info(ppid) else { return nil }
        let still = getppid() == ppid ? startTime(ppid) : nil
        return sameProcess(parentBefore: before, parentAfter: still, selfStart: mine) ? p : nil
    }

    /// The decision in `asker`, alone so it can be tested.
    public static func sameProcess(parentBefore: UInt64, parentAfter: UInt64?, selfStart: UInt64) -> Bool {
        parentBefore <= selfStart && parentAfter == parentBefore
    }

    public static func parent(_ pid: pid_t) -> pid_t? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0, size > 0 else { return nil }
        return info.kp_eproc.e_ppid
    }

    /// argv via KERN_PROCARGS2: argc, the exec path, padding, then argc strings.
    public static func args(_ pid: pid_t) -> [String] {
        let direct = kernelArgs(pid)
        return direct.isEmpty ? psArgs(pid) : direct
    }

    /// A root process (sudo) hides its argv from KERN_PROCARGS2 for normal users; /bin/ps (SIP-protected) can
    /// read it. Display only, so one joined string is enough.
    static func psArgs(_ pid: pid_t) -> [String] {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/ps")
        p.arguments = ["-ww", "-o", "args=", "-p", String(pid)]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return [] }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let s = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return s.isEmpty ? [] : s.split(separator: " ").map(String.init)
    }

    static func kernelArgs(_ pid: pid_t) -> [String] {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return [] }
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0 else { return [] }
        let argc = buf.withUnsafeBytes { $0.load(as: Int32.self) }
        var i = 4
        while i < size && buf[i] != 0 { i += 1 }  // exec path
        while i < size && buf[i] == 0 { i += 1 }  // padding
        var out: [String] = []
        while out.count < Int(argc) && i < size {
            let start = i
            while i < size && buf[i] != 0 { i += 1 }
            out.append(String(decoding: buf[start..<i], as: UTF8.self))
            i += 1
        }
        return out
    }

    /// The chain from `pid` upwards, nearest first, at most `limit` steps.
    public static func ancestors(of pid: pid_t, limit: Int = 24) -> [ProcInfo] {
        var out: [ProcInfo] = []
        var cur = pid
        while out.count < limit, cur > 1, let p = info(cur) {
            out.append(p)
            cur = p.ppid
        }
        return out
    }
}
