import Foundation
import Darwin

// The kernel's code-signing calls (sys/codesign.h, not in the public SDK headers). With an audit token the kernel
// answers only if that token still names the same process, so a pid reused between the check and the answer fails.
@_silgen_name("csops") private func plCSOps(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, _ usersize: Int) -> Int32
@_silgen_name("csops_audittoken") private func plCSOpsToken(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?,
                                                             _ usersize: Int, _ token: UnsafeMutablePointer<audit_token_t>) -> Int32

/// A vault change a `hushporter` command asks a full pass about (step 3), before it makes it. `args` are a `rule`
/// command's words after `rule` (the key's name first); `put` and `forget` have none. `person`: a panel already
/// approved it with Touch ID, so the holder only records it in the journal (sealing a replaced value first).
public struct FullChange: Equatable, Sendable {
    public enum Kind: String, Sendable { case rule, put, forget }
    public var kind: Kind
    public var key: String
    public var args: [String]
    public var person: Bool
    public init(kind: Kind, key: String, args: [String], person: Bool) { self.kind = kind; self.key = key; self.args = args; self.person = person }

    /// Words travel joined by the unit separator, which no command-line word in a rule carries.
    static let sep = "\u{1F}"
}

/// What travels over the pass socket: one request line, one answer line, then the connection closes.
public enum PassRequest: Equatable, Sendable {
    case covered(UsePass.Use)
    /// RT-11 (5): an SSH sign, asked by the SSH agent proxy for the program that connected to it (its pid from the
    /// kernel, LOCAL_PEERPID). The holder checks that program's lineage, not the proxy's.
    case coveredFor(UsePass.Use, pid: pid_t)
    case start(UsePass.Span, writes: Bool)
    /// A full pass (step 3): reads and writes, and vault changes from the asking agent's process tree.
    case startFull(UsePass.Span)
    case change(FullChange)
    /// A refusal seen while a pass may run (a gate's refuse receipt, a refused `run`): three end the pass. `consumer`
    /// is the gate card's label, nil for a `run`. Only ever ends a pass early, so a forged one is on the safe side.
    case refused(consumer: String?)
    case end
    case status
    /// A change the holder journaled as `seq` was not made after all (the write failed, or the person cancelled). The
    /// holder drops the entry and its sealed copy only when the vault shows the change did not happen.
    case drop(seq: Int)

    /// A card's consumer as the gate gives it: `local` or `grant:SUB:JTI`. Printable ASCII, no spaces, 1 to 200 bytes.
    public static func isConsumer(_ c: String) -> Bool { (1...200).contains(c.utf8.count) && c.utf8.allSatisfy { (33...126).contains($0) } }

    public func encoded() -> Data {
        var o: [String: String]
        switch self {
        case .covered(let use):
            switch use {
            case .unlock: o = ["op": "covered", "use": "unlock"]
            case .key: o = ["op": "covered", "use": "key"]
            case .ssh: o = ["op": "covered", "use": "ssh"]
            case .card(let m, let c): o = ["op": "covered", "use": "card", "method": m, "consumer": c]
            }
        case .coveredFor(let use, let pid):
            // Only an SSH sign is ever asked for another process; anything else encodes as a plain ask for it.
            o = use == .ssh ? ["op": "covered", "use": "ssh", "for": String(pid)] : ["op": "covered", "use": "unlock", "for": "0"]
        case .start(let s, let w): o = ["op": "start", "span": s.rawValue, "writes": w ? "yes" : "no"]
        case .startFull(let s): o = ["op": "start-full", "span": s.rawValue]
        case .change(let c):
            o = ["op": "change", "kind": c.kind.rawValue, "key": c.key, "person": c.person ? "yes" : "no"]
            if !c.args.isEmpty { o["args"] = c.args.joined(separator: FullChange.sep) }
        case .refused(let c): o = ["op": "refused"]; if let c { o["consumer"] = c }
        case .end: o = ["op": "end"]
        case .status: o = ["op": "status"]
        case .drop(let n): o = ["op": "drop", "seq": String(n)]
        }
        return (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])) ?? Data()
    }

    /// Anything not exactly one of the shapes above reads as nil, and nil is never answered.
    public static func decode(_ d: Data) -> PassRequest? {
        guard let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: String], let op = o["op"] else { return nil }
        switch op {
        case "covered":
            if let f = o["for"] {
                guard o.count == 3, o["use"] == "ssh", (1...9).contains(f.utf8.count), f.utf8.allSatisfy({ (48...57).contains($0) }),
                      let n = Int32(f), n > 1 else { return nil }
                return .coveredFor(.ssh, pid: n)
            }
            switch o["use"] {
            case "unlock": return .covered(.unlock)
            case "key": return .covered(.key)
            case "ssh": return .covered(.ssh)
            case "card":
                guard let m = o["method"], (1...16).contains(m.utf8.count), m.utf8.allSatisfy({ (65...90).contains($0) }),
                      let c = o["consumer"], isConsumer(c) else { return nil }
                return .covered(.card(method: m, consumer: c))
            default: return nil
            }
        case "start":
            guard let span = o["span"].flatMap(UsePass.Span.init(argument:)) else { return nil }
            switch o["writes"] {
            case "yes": return .start(span, writes: true)
            case "no", nil: return .start(span, writes: false)
            default: return nil
            }
        case "refused":
            if let c = o["consumer"] { return isConsumer(c) ? .refused(consumer: c) : nil }
            return .refused(consumer: nil)
        case "start-full":
            guard o.count == 2, let span = o["span"].flatMap(UsePass.Span.init(fullArgument:)) else { return nil }
            return .startFull(span)
        case "change":
            guard let kind = o["kind"].flatMap(FullChange.Kind.init(rawValue:)), let key = o["key"], KeyName.isValid(key) else { return nil }
            let person: Bool
            switch o["person"] { case "yes": person = true; case "no": person = false; default: return nil }
            let args = (o["args"] ?? "").isEmpty ? [] : o["args"]!.components(separatedBy: FullChange.sep)
            switch kind {
            case .rule: guard args.count >= 2, args[0] == key else { return nil }
            case .put, .forget: guard args.isEmpty else { return nil }
            }
            return .change(FullChange(kind: kind, key: key, args: args, person: person))
        case "end": return .end
        case "status": return .status
        case "drop":
            guard o.count == 2, let t = o["seq"], (1...9).contains(t.utf8.count), t.utf8.allSatisfy({ (48...57).contains($0) }),
                  let n = Int(t), n > 0 else { return nil }
            return .drop(seq: n)
        default: return nil
        }
    }
}

public enum PassAnswer: Equatable, Sendable {
    case covered(pass: String)
    case notCovered
    case started(pass: String, until: Int)
    case refused(reason: String)
    case ended
    case noted
    case none
    case running(pass: String, span: UsePass.Span, until: Int, writes: Bool, used: Int, writesUsed: Int)
    /// A full pass covered a vault change: it is journaled as `seq` (and any value it replaces sealed) before this.
    case change(pass: String, seq: Int)
    /// Not covered: show the panel. `widen` names what a change adds to an existing key (the widen panel); `reason`
    /// says why it asks as it would with no pass.
    case panel(widen: String?, reason: String?)
    /// A change a person approved was written to the journal as `seq`.
    case recorded(seq: Int)

    public func encoded() -> Data {
        let o: [String: Any]
        switch self {
        case .covered(let p): o = ["answer": "covered", "pass": p]
        case .notCovered: o = ["answer": "not covered"]
        case .started(let p, let u): o = ["answer": "started", "pass": p, "until": u]
        case .refused(let r): o = ["answer": "refused", "reason": r]
        case .ended: o = ["answer": "ended"]
        case .noted: o = ["answer": "noted"]
        case .none: o = ["answer": "none"]
        case .running(let p, let s, let u, let w, let n, let nw):
            o = ["answer": "running", "pass": p, "span": s.rawValue, "until": u, "writes": w, "used": n, "writes_used": nw]
        case .change(let p, let n): o = ["answer": "change", "pass": p, "seq": n]
        case .panel(let w, let r):
            var x: [String: Any] = ["answer": "panel"]
            if let w { x["widen"] = w }
            if let r { x["reason"] = r }
            o = x
        case .recorded(let n): o = ["answer": "recorded", "seq": n]
        }
        return (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])) ?? Data()
    }

    static func isID(_ s: String?) -> Bool { s.map { (1...32).contains($0.count) && $0.allSatisfy(\.isHexDigit) } ?? false }

    public static func decode(_ d: Data) -> PassAnswer? {
        guard let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any], let a = o["answer"] as? String else { return nil }
        let pass = o["pass"] as? String, until = o["until"] as? Int
        switch a {
        case "covered": return isID(pass) ? .covered(pass: pass!) : nil
        case "not covered": return .notCovered
        case "started": return isID(pass) && until != nil ? .started(pass: pass!, until: until!) : nil
        case "refused": return (o["reason"] as? String).map { .refused(reason: String($0.prefix(200))) }
        case "ended": return .ended
        case "noted": return .noted
        case "none": return PassAnswer.none
        case "running":
            guard isID(pass), let u = until, let s = (o["span"] as? String).flatMap(UsePass.Span.init(rawValue:)),
                  let w = o["writes"] as? Bool, let n = o["used"] as? Int, let nw = o["writes_used"] as? Int else { return nil }
            return .running(pass: pass!, span: s, until: u, writes: w, used: n, writesUsed: nw)
        case "change":
            guard isID(pass), let n = o["seq"] as? Int, n > 0 else { return nil }
            return .change(pass: pass!, seq: n)
        case "panel":
            return .panel(widen: (o["widen"] as? String).map { String($0.prefix(200)) }, reason: (o["reason"] as? String).map { String($0.prefix(200)) })
        case "recorded":
            guard let n = o["seq"] as? Int, n > 0 else { return nil }
            return .recorded(seq: n)
        default: return nil
        }
    }
}

/// The socket both ends share, and the check each end makes of the other: the peer's kernel code hash must equal our
/// own (the same installed build) and its signature must still be valid. Not "signed with our certificate": the state
/// folder is agent-writable, and anything that can use the local signing identity would pass that.
public enum PassLink {
    public static var path: String { Audit.dir.appendingPathComponent("pass.sock").path }
    static let maxLine = 4096

    public struct Peer: Sendable { public let pid: pid_t }

    private static let csValid: UInt32 = 0x1, opsStatus: UInt32 = 0, opsCDHash: UInt32 = 5

    /// Our own running code hash, from the kernel. Nil (unsigned, or no longer valid) means no peer is ever ours.
    static let ownCDHash: [UInt8]? = {
        var flags: UInt32 = 0, h = [UInt8](repeating: 0, count: 20)
        guard plCSOps(getpid(), opsStatus, &flags, 4) == 0, flags & csValid != 0,
              plCSOps(getpid(), opsCDHash, &h, h.count) == 0, h.contains(where: { $0 != 0 }) else { return nil }
        return h
    }()

    /// The other end of a connected socket, when it is the same build as us. Anything else, any failure: nil.
    public static func peer(_ fd: Int32) -> Peer? {
        guard let own = ownCDHash else { return nil }
        var token = audit_token_t()
        var len = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) == 0, Int(len) == MemoryLayout<audit_token_t>.size else { return nil }
        let pid = pid_t(bitPattern: token.val.5)
        var flags: UInt32 = 0, h = [UInt8](repeating: 0, count: 20)
        guard pid > 0,
              plCSOpsToken(pid, opsStatus, &flags, 4, &token) == 0, flags & csValid != 0,
              plCSOpsToken(pid, opsCDHash, &h, h.count, &token) == 0, h == own else { return nil }
        return Peer(pid: pid)
    }

    static func socketFD() -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        if fd >= 0 {
            var on: Int32 = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            // A child started without CLOEXEC_DEFAULT must not inherit a pass socket and keep it alive.
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        }
        return fd
    }

    static func address(_ path: String) -> sockaddr_un? {
        var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard !bytes.isEmpty, bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { p in for (i, b) in bytes.enumerated() { p[i] = b } }
        return addr
    }

    static func bind(_ fd: Int32, _ path: String) -> Bool {
        guard fd >= 0, var addr = address(path) else { return false }
        return withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } } == 0
    }

    static func connect(_ path: String, timeout: TimeInterval) -> Int32? {
        let fd = socketFD()
        guard fd >= 0, var addr = address(path) else { if fd >= 0 { close(fd) }; return nil }
        setTimeouts(fd, timeout)
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } } == 0
        if !ok { close(fd); return nil }
        return fd
    }

    static func setTimeouts(_ fd: Int32, _ seconds: TimeInterval) {
        var tv = timeval(tv_sec: Int(seconds), tv_usec: Int32((seconds - Double(Int(seconds))) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    static func writeLine(_ fd: Int32, _ d: Data) -> Bool {
        let all = d + Data([0x0a])
        return all.withUnsafeBytes { p in
            var off = 0
            while off < all.count {
                let n = write(fd, p.baseAddress! + off, all.count - off)
                if n <= 0 { return false }
                off += n
            }
            return true
        }
    }

    /// One line, at most `maxLine` bytes, before `deadline`. A longer line, a close before the newline, a timeout or
    /// a read error: nil.
    static func readLine(_ fd: Int32, deadline: Date) -> Data? {
        var buf = Data(), chunk = [UInt8](repeating: 0, count: 1024)
        while Date() < deadline {
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 { return nil }
            buf.append(contentsOf: chunk[0..<n])
            if let nl = buf.firstIndex(of: 0x0a) { return nl - buf.startIndex <= maxLine ? buf[buf.startIndex..<nl] : nil }
            if buf.count > maxLine { return nil }
        }
        return nil
    }
}

/// The asking side: `run`, a gate broker's card presenter, `hushporter pass` and `hushporter lock`.
public enum PassClient {
    /// The holder's answer, or nil: no holder, not our build, silence past `timeout`, or an answer that does not
    /// parse. Every nil means "not covered": the caller shows its panel as if no pass existed.
    public static func ask(_ req: PassRequest, path: String = PassLink.path, timeout: TimeInterval = 2) -> PassAnswer? {
        guard let fd = PassLink.connect(path, timeout: timeout) else { return nil }
        defer { close(fd) }
        guard PassLink.peer(fd) != nil, PassLink.writeLine(fd, req.encoded()),
              let line = PassLink.readLine(fd, deadline: Date().addingTimeInterval(timeout)) else { return nil }
        return PassAnswer.decode(line)
    }

    /// The pass id when the holder answers this use is covered, else nil.
    public static func covers(_ use: UsePass.Use, path: String = PassLink.path) -> String? {
        if case .covered(let id)? = ask(.covered(use), path: path) { return id }
        return nil
    }

    /// RT-11 (5): the SSH agent proxy asks for the program that connected to it, named by the kernel.
    public static func covers(_ use: UsePass.Use, for pid: pid_t, path: String = PassLink.path) -> String? {
        if case .covered(let id)? = ask(.coveredFor(use, pid: pid), path: path) { return id }
        return nil
    }

    /// Tests only: one line out and one line back, with no check of who answered.
    static func rawLine(_ s: String, path: String, timeout: TimeInterval = 2) -> String? {
        guard let fd = PassLink.connect(path, timeout: timeout) else { return nil }
        defer { close(fd) }
        guard PassLink.writeLine(fd, Data(s.utf8)), let line = PassLink.readLine(fd, deadline: Date().addingTimeInterval(timeout)) else { return nil }
        return String(decoding: line, as: UTF8.self)
    }
}

/// The holding side, in the menu bar app. One thread accepts; each connection gets its own, so a start panel waiting
/// for Touch ID does not hold up a "covered?" from a gate broker.
public final class PassHolder: @unchecked Sendable {
    public typealias Handler = @Sendable (PassRequest, PassLink.Peer) -> PassAnswer
    public enum Failure: Error { case folder, inUse, socket }

    let path: String
    let handler: Handler
    /// Called with the kernel's pid of a connection that is not our build (nil when not even that could be read).
    let onRefused: (@Sendable (pid_t?) -> Void)?
    private let lock = NSLock()
    private var fd: Int32 = -1
    private var stopped = false

    public init(path: String = PassLink.path, onRefused: (@Sendable (pid_t?) -> Void)? = nil, handler: @escaping Handler) {
        self.path = path; self.handler = handler; self.onRefused = onRefused
    }

    public func start() throws {
        let dir = (path as NSString).deletingLastPathComponent
        var st = stat()
        guard lstat(dir, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == getuid(), st.st_mode & 0o022 == 0 else { throw Failure.folder }
        // A live holder of our build already answers there: never take its socket away.
        if PassClient.ask(.status, path: path, timeout: 0.5) != nil { throw Failure.inUse }
        unlink(path)
        let s = PassLink.socketFD()
        // Owner-only before anyone can connect: bind, chmod, then listen.
        guard s >= 0, PassLink.bind(s, path), chmod(path, 0o600) == 0, listen(s, 16) == 0 else {
            if s >= 0 { close(s) }; throw Failure.socket
        }
        lock.withLock { fd = s; stopped = false }
        Thread.detachNewThread { [self] in
            while true {
                let c = accept(s, nil, nil)
                if c < 0 {
                    if lock.withLock({ stopped }) { return }
                    if errno == EINTR || errno == ECONNABORTED { continue }
                    usleep(50_000); continue
                }
                var on: Int32 = 1; setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
                Thread.detachNewThread { [self] in serve(c) }
            }
        }
    }

    func serve(_ c: Int32) {
        defer { close(c) }
        PassLink.setTimeouts(c, 2)
        guard let peer = PassLink.peer(c) else {
            var pid: pid_t = 0; var len = socklen_t(MemoryLayout<pid_t>.size)
            onRefused?(getsockopt(c, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0 ? pid : nil)
            return
        }
        guard let line = PassLink.readLine(c, deadline: Date().addingTimeInterval(2)), let req = PassRequest.decode(line) else { return }
        let answer = handler(req, peer)
        // A start waits for its panel; the answer may take longer than the read timeout.
        PassLink.setTimeouts(c, 5)
        _ = PassLink.writeLine(c, answer.encoded())
    }

    public func stop() {
        let s: Int32 = lock.withLock { let s = fd; fd = -1; stopped = true; return s }
        guard s >= 0 else { return }
        shutdown(s, SHUT_RDWR); close(s)
        unlink(path)
    }
}
