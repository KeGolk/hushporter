import Darwin
import Foundation
import VaultCore

/// S28: which process is on the other end of a loopback connection to the gate. The kernel's socket table, read
/// through libproc for this user's processes: the one whose TCP socket runs from the client port to the gate's port.
public enum Peer {
    public static func pid(clientPort: UInt16, gatePort: UInt16) -> pid_t? {
        let n = proc_listallpids(nil, 0)
        guard n > 0 else { return nil }
        var pids = [pid_t](repeating: 0, count: Int(n) + 64)
        let got = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
        return pids.prefix(Int(got)).first { $0 > 0 && holds($0, clientPort: clientPort, gatePort: gatePort) }
    }

    /// M2: the connection came from this process itself (the interception's own splice into its inner TLS listener).
    /// Only this process's descriptors are read, so it costs a few microseconds.
    public static func isSelf(clientPort: UInt16, gatePort: UInt16) -> Bool {
        holds(getpid(), clientPort: clientPort, gatePort: gatePort)
    }

    /// Whether `pid` has a TCP socket from `clientPort` to `gatePort`.
    static func holds(_ pid: pid_t, clientPort: UInt16, gatePort: UInt16) -> Bool {
        !states(pid, from: clientPort, to: gatePort, first: true).isEmpty
    }

    /// Stand-in 8: whether this process's own end of a connection is still open on the other side, as the kernel has
    /// it now: false once the client has closed, half-closed or reset it, nil when there is no such socket here.
    static func clientIsThere(clientPort: UInt16, gatePort: UInt16) -> Bool? {
        let all = states(getpid(), from: gatePort, to: clientPort, first: false)
        return all.isEmpty ? nil : all.contains(TSI_S_ESTABLISHED)
    }

    /// The TCP states of the sockets of `pid` that run between two ports.
    private static func states(_ pid: pid_t, from: UInt16, to: UInt16, first: Bool) -> [Int32] {
        // Room for descriptors opened between the size query and the read (a busy gate, or parallel tests): with an
        // exact-size buffer the newest ones, often the connection asked about, fell off the end. A full buffer is read
        // again, larger.
        var room = 64
        var fds: [proc_fdinfo] = []
        var used: Int32 = 0
        while true {
            let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard size > 0 else { return [] }
            fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.stride + room)
            used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * MemoryLayout<proc_fdinfo>.stride))
            if Int(used) / MemoryLayout<proc_fdinfo>.stride < fds.count || room > 1 << 16 { break }
            room *= 4
        }
        var found: [Int32] = []
        for fd in fds.prefix(Int(used) / MemoryLayout<proc_fdinfo>.stride) where fd.proc_fdtype == PROX_FDTYPE_SOCKET {
            var si = socket_fdinfo()
            guard proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, Int32(MemoryLayout<socket_fdinfo>.size)) > 0,
                  si.psi.soi_kind == SOCKINFO_TCP else { continue }
            let ini = si.psi.soi_proto.pri_tcp.tcpsi_ini
            let l = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport))
            let f = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport))
            guard l == from, f == to else { continue }
            found.append(si.psi.soi_proto.pri_tcp.tcpsi_state)
            if first { break }
        }
        return found
    }

    /// Whether the process or one of its ancestors is an allowed program (a name like `claude`, or a full path).
    /// S28: whether the connection may use the gate, and who (the first holder that fails, else the first). A socket
    /// can be held by several processes (a child inherits it), and any of them can read and write it; judging the
    /// first one found let an unlisted process share an allowed one's connection. Fails closed: every holder must pass.
    public static func check(clientPort: UInt16, gatePort: UInt16, programs: [String]) -> (Bool, String?) {
        decide(scan: { pids(clientPort: clientPort, gatePort: gatePort) }, judge: { p in
            let (ok, who) = allowed(p, programs: programs)
            return (ok || Proc.info(p) != nil ? ok : nil, who)
        })
    }

    /// The decision alone, so it can be tested with a scripted scan. Served only when one scan finds every holder
    /// passing. When one fails, the table is scanned again whole: a failing holder still there refuses; one that let go
    /// (a child that inherited the socket and exited, 2026-10-29) does not, but the new scan is judged in full, so a
    /// process it handed the socket to (SCM_RIGHTS) is judged too. Holders still changing after a few rounds refuse.
    /// Point in time, like any peer check: a process that receives the socket after the check is not seen.
    /// `judge` answers nil for a holder it cannot read (being spawned or exiting): that one gets another round, and
    /// refuses only if it is still unreadable when the rounds run out.
    static func decide(scan: () -> [pid_t], judge: (pid_t) -> (Bool?, String)) -> (Bool, String?) {
        var all = scan()
        for _ in 0..<64 {
            guard !all.isEmpty else { return (false, nil) }
            var first: String?, failing: [(pid_t, String)] = [], unread = false
            for p in all {
                let (ok, who) = judge(p)
                if ok == true { first = first ?? who } else { failing.append((p, who)); if ok == nil { unread = true } }
            }
            if failing.isEmpty { return (true, first) }
            let again = scan()
            if !unread, let f = failing.first(where: { again.contains($0.0) }) { return (false, f.1) }
            all = again
        }
        return (false, "the processes holding the connection kept changing")
    }

    /// Every process that holds a TCP socket from `clientPort` to `gatePort`.
    public static func pids(clientPort: UInt16, gatePort: UInt16) -> [pid_t] {
        let n = proc_listallpids(nil, 0)
        guard n > 0 else { return [] }
        var all = [pid_t](repeating: 0, count: Int(n) + 64)
        let got = proc_listallpids(&all, Int32(all.count * MemoryLayout<pid_t>.size))
        return all.prefix(Int(got)).filter { $0 > 0 && holds($0, clientPort: clientPort, gatePort: gatePort) }
    }

    public static func allowed(_ pid: pid_t, programs: [String]) -> (Bool, String) {
        let chain = Proc.ancestors(of: pid)
        let who = chain.first.map { ($0.path as NSString).lastPathComponent } ?? "pid \(pid)"
        // `signed:TEAM:ID` names a program by its signature, for one whose path changes at every update (Claude Code).
        let ok = chain.contains { p in
            programs.contains { $0 == p.path || $0 == (p.path as NSString).lastPathComponent || ($0.hasPrefix("signed:") && SignedID.running(p.pid, $0)) }
        }
        return (ok, who)
    }
}
