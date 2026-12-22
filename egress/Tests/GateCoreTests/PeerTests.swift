import Darwin
import Foundation
import Network
import Testing
@testable import GateCore

/// Tests that count which processes hold a socket, or start children that inherit one, run one at a time: a bare
/// posix_spawn in one would pick up the sockets another has open and change what it counts.
@Suite(.serialized) struct DescriptorTests {
    @Test func theProcessOnALoopbackConnectionIsFound() async throws {
        // A listener and a client in this test process: the lookup must name this process.
        let listener = try NWListener(using: .loopback())
        let ready = AsyncStream<UInt16> { cont in
            listener.stateUpdateHandler = { if case .ready = $0 { cont.yield(listener.port?.rawValue ?? 0) } }
        }
        listener.newConnectionHandler = { $0.start(queue: .global()) }
        listener.start(queue: .global())
        var port: UInt16 = 0
        for await p in ready { port = p; break }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        // Not inherited: a child another test spawns meanwhile would hold this socket too, and the scan could name it.
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        defer { close(fd); listener.cancel() }
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = port.bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        #expect(rc == 0)
        var local = sockaddr_in(); var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &local) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        let clientPort = UInt16(bigEndian: local.sin_port)
        #expect(Peer.pid(clientPort: clientPort, gatePort: port) == getpid())
        #expect(Peer.pid(clientPort: clientPort &+ 1, gatePort: port) == nil)
        // M2: the same connection is this process's own; a port pair it does not hold is not.
        #expect(Peer.isSelf(clientPort: clientPort, gatePort: port))
        #expect(!Peer.isSelf(clientPort: clientPort &+ 1, gatePort: port))
        let me = Peer.allowed(getpid(), programs: ["no-such-program"])
        #expect(!me.0)
        #expect(Peer.allowed(getpid(), programs: [me.1]).0)
    }

    /// A connection shared by two processes (a child inherited it) is judged by both: one that fails refuses it.
    @Test func aSharedConnectionIsAllowedOnlyIfEveryHolderIs() async throws {
        let listener = try NWListener(using: .loopback())
        let ready = AsyncStream<UInt16> { cont in
            listener.stateUpdateHandler = { if case .ready = $0 { cont.yield(listener.port?.rawValue ?? 0) } }
        }
        listener.newConnectionHandler = { $0.start(queue: .global()) }
        listener.start(queue: .global())
        var port: UInt16 = 0
        for await p in ready { port = p; break }
        let fd = socket(AF_INET, SOCK_STREAM, 0)   // no close-on-exec: the child below inherits it
        defer { close(fd); listener.cancel() }
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = port.bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        var local = sockaddr_in(); var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &local) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        let clientPort = UInt16(bigEndian: local.sin_port)
        let me = Peer.allowed(getpid(), programs: ["no-such-program"]).1
        #expect(Peer.check(clientPort: clientPort, gatePort: port, programs: [me]).0, "the only holder is allowed")
        // A child of an allowed program is allowed by design ("and what they start"). An orphan is not: sh starts sleep
        // with the inherited socket and exits, so sleep's parent is launchd, outside the allowed family.
        var pid: pid_t = 0
        let mark = "hp-peer-\(UUID().uuidString.prefix(8))"
        let argv: [UnsafeMutablePointer<CChar>?] = [strdup("/bin/sh"), strdup("-c"), strdup("exec -a \(mark) /bin/sleep 30 & exit 0"), nil]
        defer { argv.forEach { free($0) }; let k = Process(); k.executableURL = URL(fileURLWithPath: "/usr/bin/pkill"); k.arguments = ["-f", mark]; try? k.run(); k.waitUntilExit() }
        #expect(posix_spawn(&pid, "/bin/sh", nil, nil, argv, environ) == 0)
        var st: Int32 = 0; waitpid(pid, &st, 0)
        // The orphan is a copy of the shell until its exec: on a busy Mac that takes more than a moment.
        for _ in 0..<100 {
            if Peer.check(clientPort: clientPort, gatePort: port, programs: [me]).1 == "sleep" { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        // Both holders are found, whichever the scan lists first (it lists newer processes first, so the old first-match
        // happened to name the orphan here; an older unlisted holder next to a newer allowed one was let through).
        #expect(Peer.pids(clientPort: clientPort, gatePort: port).count == 2)
        let (ok, who) = Peer.check(clientPort: clientPort, gatePort: port, programs: [me])
        #expect(!ok, "a connection /bin/sleep also holds was allowed")
        #expect(who == "sleep")
    }

    /// The order-dependent case: an older process outside the allowed family holds the connection (passed to it with
    /// SCM_RIGHTS), next to the newer allowed process that opened it. The scan lists newer processes first, so the old
    /// first-match logic named the allowed one and served the connection; every holder must pass now.
    @Test func anOlderUnlistedHolderOfAPassedConnectionIsRefused() async throws {
        let listener = try NWListener(using: .loopback())
        let ready = AsyncStream<UInt16> { cont in
            listener.stateUpdateHandler = { if case .ready = $0 { cont.yield(listener.port?.rawValue ?? 0) } }
        }
        listener.newConnectionHandler = { $0.start(queue: .global()) }
        listener.start(queue: .global())
        var port: UInt16 = 0
        for await p in ready { port = p; break }
        defer { listener.cancel() }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-pass-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let sock = dir.appendingPathComponent("s").path, mark = "hp-holder-\(UUID().uuidString.prefix(8))"
        defer {
            let k = Process(); k.executableURL = URL(fileURLWithPath: "/usr/bin/pkill"); k.arguments = ["-f", mark]; try? k.run(); k.waitUntilExit()
            try? FileManager.default.removeItem(at: dir)
        }
        // The holder: started first and orphaned (its parent is launchd), it takes the passed socket and keeps it.
        let holder = "import socket,time,sys\ns=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);s.listen(1)\nc,_=s.accept()\nm,f,_,_=socket.recv_fds(c,16,1)\ntime.sleep(20)\n"
        let h = Process(); h.executableURL = URL(fileURLWithPath: "/bin/sh")
        h.arguments = ["-c", "/usr/bin/python3 -c \"$1\" \"$2\" \(mark) >/dev/null 2>&1 & exit 0", "sh", holder, sock]
        try h.run(); h.waitUntilExit()
        for _ in 0..<100 where !FileManager.default.fileExists(atPath: sock) { try await Task.sleep(for: .milliseconds(50)) }
        // The opener: newer, a child of this (allowed) test process; connects, passes the socket on, keeps its copy.
        let opener = "import socket,time,sys\nc=socket.create_connection(('127.0.0.1',int(sys.argv[1])))\nu=socket.socket(socket.AF_UNIX);u.connect(sys.argv[2])\nsocket.send_fds(u,[b'x'],[c.fileno()])\nprint(c.getsockname()[1],flush=True)\ntime.sleep(20)\n"
        let o = Process(); o.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        o.arguments = ["-c", opener, String(port), sock, mark]
        let out = Pipe(); o.standardOutput = out
        try o.run()
        defer { o.terminate() }
        let line = String(decoding: out.fileHandleForReading.availableData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let clientPort = try #require(UInt16(line))
        try await Task.sleep(for: .milliseconds(200))
        #expect(Peer.pids(clientPort: clientPort, gatePort: port).count == 2, "both processes hold the connection")
        let me = Peer.allowed(getpid(), programs: ["no-such-program"]).1
        let (ok, who) = Peer.check(clientPort: clientPort, gatePort: port, programs: [me])
        #expect(!ok, "a connection an unlisted process also holds was served")
        #expect(who == "Python" || who?.hasPrefix("python") == true, "named \(who ?? "nobody")")
    }

    /// S28 race (local CI 2026-10-29): a child the holder starts inherits the socket and exits. Found in the scan, gone
    /// by the time it was judged, it read as an unknown program and the connection was refused, so an allowed client
    /// that starts processes was refused at random (217 of 300 here). A holder that has let go is not counted.
    @Test func aChildThatExitsInTheScanIsNotCounted() async throws {
        let listener = try NWListener(using: .loopback())
        let ready = AsyncStream<UInt16> { c in listener.stateUpdateHandler = { if case .ready = $0 { c.yield(listener.port?.rawValue ?? 0) } } }
        listener.newConnectionHandler = { $0.start(queue: .global()) }
        listener.start(queue: .global())
        var port: UInt16 = 0
        for await p in ready { port = p; break }
        let fd = socket(AF_INET, SOCK_STREAM, 0)   // no close-on-exec: every child below inherits it
        defer { close(fd); listener.cancel() }
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = port.bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        var local = sockaddr_in(); var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &local) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        let clientPort = UInt16(bigEndian: local.sin_port)
        let me = Peer.allowed(getpid(), programs: ["no-such-program"]).1
        let stop = NSLock(); nonisolated(unsafe) var done = false
        nonisolated(unsafe) var spawned = 0
        let spawner = Thread {
            while !stop.withLock({ done }) {
                var pid: pid_t = 0
                let argv: [UnsafeMutablePointer<CChar>?] = [strdup("/usr/bin/true"), nil]
                if posix_spawn(&pid, "/usr/bin/true", nil, nil, argv, environ) == 0 { var st: Int32 = 0; waitpid(pid, &st, 0); spawned += 1 }
                argv.forEach { free($0) }
            }
        }
        spawner.start()
        var refused = 0, sawChild = 0
        for _ in 0..<300 {
            if Peer.pids(clientPort: clientPort, gatePort: port).count > 1 { sawChild += 1 }
            if !Peer.check(clientPort: clientPort, gatePort: port, programs: [me]).0 { refused += 1 }
        }
        stop.withLock { done = true }
        #expect(sawChild > 0, "the probe never saw a child holding the socket, so it proves nothing")
        #expect(refused == 0, "refused \(refused) of 300 while \(spawned) children ran")
    }
}

/// The rescan after a failing holder: a holder that passed the socket on (SCM_RIGHTS) to a process the first scan never
/// saw, then closed it, must not let the connection through. Scripted scans, so the order is exact.
@Test func aHolderThatHandsTheSocketOnBeforeTheRescanIsRefused() {
    let a: pid_t = 1001, b: pid_t = 1002, ok: pid_t = 1003
    var scans = [[a], [b], [b]]
    let judge: (pid_t) -> (Bool?, String) = { ($0 == ok, "pid \($0)") }
    let r = Peer.decide(scan: { scans.isEmpty ? [b] : scans.removeFirst() }, judge: judge)
    #expect(!r.0, "B, never judged, holds the socket")
    // A holder that exits with nobody new: the connection is served.
    var gone = [[ok, a], [ok]]
    #expect(Peer.decide(scan: { gone.isEmpty ? [ok] : gone.removeFirst() }, judge: judge).0)
    // Holders that keep changing: refused after a few rounds.
    var n: pid_t = 2000
    #expect(!Peer.decide(scan: { n += 1; return [n] }, judge: judge).0)
}

