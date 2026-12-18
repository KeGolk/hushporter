import AppKit
import Darwin
import Foundation
import SwiftUI
import VaultCore

/// `ssh-agent [--upstream SOCKET]` (N2): an agent socket in front of the real ssh-agent. Agents list keys and ask
/// for signatures; each signature needs Touch ID in our panel (or a remembered yes for that program and key, up to
/// ten minutes). Adding, removing, locking and extensions are refused. Point an agent at it with SSH_AUTH_SOCK.
@MainActor
enum SSHAgentCommand {
    static var socketPath: String { Audit.dir.appendingPathComponent("ssh-agent.sock").path }
    static let rememberFor: TimeInterval = 600

    nonisolated(unsafe) static var remembered: [String: Date] = [:]
    nonisolated(unsafe) static var comments: [String: String] = [:]
    static let lock = NSLock()
    nonisolated static let cardLock = NSLock()

    static func run(_ a: [String]) -> Never {
        let opt = { (flag: String) in a.firstIndex(of: flag).flatMap { $0 + 1 < a.count ? a[$0 + 1] : nil } }
        let path = socketPath
        guard let upstream = opt("--upstream") ?? ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"], upstream != path else {
            fail("no upstream agent: start ssh-agent or pass --upstream SOCKET", code: 64)
        }
        try? FileManager.default.createDirectory(at: Audit.dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        unlink(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0, bindUnix(fd, path), listen(fd, 16) == 0 else { fail("cannot listen on \(path)") }
        chmod(path, 0o600)
        print("hushporter ssh-agent: listening; use it with: export SSH_AUTH_SOCK=\(path)")
        print("hushporter ssh-agent: signatures need Touch ID; adding, removing and locking keys are refused")
        fflush(stdout)
        Thread.detachNewThread {
            while true {
                let c = accept(fd, nil, nil)
                if c < 0 { continue }
                Thread.detachNewThread { serve(c, upstream: upstream) }
            }
        }
        NSApplication.shared.setActivationPolicy(.accessory)
        RunLoop.main.run()   // AppKit panels need the main run loop, not a parked dispatchMain
        exit(0)
    }

    nonisolated static func bindUnix(_ fd: Int32, _ path: String) -> Bool {
        var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return false }
        withUnsafeMutableBytes(of: &addr.sun_path) { p in for (i, b) in bytes.enumerated() { p[i] = b } }
        return withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } } == 0
    }

    nonisolated static func connectUnix(_ path: String) -> Int32? {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard fd >= 0, bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { p in for (i, b) in bytes.enumerated() { p[i] = b } }
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } } == 0
        if !ok { close(fd); return nil }
        return fd
    }

    nonisolated static func readSome(_ fd: Int32) -> Data? {
        var b = [UInt8](repeating: 0, count: 16384)
        let n = read(fd, &b, b.count)
        return n > 0 ? Data(b[0..<n]) : nil
    }

    nonisolated static func writeAll(_ fd: Int32, _ d: Data) -> Bool {
        d.withUnsafeBytes { p in
            var off = 0
            while off < d.count {
                let n = write(fd, p.baseAddress! + off, d.count - off)
                if n <= 0 { return false }
                off += n
            }
            return true
        }
    }

    /// One request, one answer, in order: the agent protocol is strictly request and response.
    nonisolated static func roundTrip(_ up: Int32, _ body: Data) -> Data? {
        guard writeAll(up, SSHAgent.frame([UInt8](body))) else { return nil }
        var buf = Data()
        while true {
            guard let more = readSome(up) else { return nil }
            buf.append(more)
            guard let msgs = SSHAgent.messages(&buf) else { return nil }
            if let m = msgs.first { return m }
        }
    }

    nonisolated static func serve(_ c: Int32, upstream: String) {
        defer { close(c) }
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        getsockopt(c, SOL_LOCAL, LOCAL_PEERPID, &pid, &len)
        let program = Proc.realPath(pid) ?? "unknown"
        let chain = Proc.ancestors(of: pid, limit: 6).map { ($0.path as NSString).lastPathComponent }.joined(separator: " ← ")
        guard let up = connectUnix(upstream) else { _ = writeAll(c, SSHAgent.failure); return }
        defer { close(up) }
        var buf = Data()
        while let more = readSome(c) {
            buf.append(more)
            guard let msgs = SSHAgent.messages(&buf) else { return }
            for body in msgs {
                let known = lock.withLock { comments }
                switch SSHAgent.decide(body, comments: known) {
                case .refuse:
                    Audit.log(.init(kind: "run", program: program, outcome: "denied", reason: "ssh-agent: request type \(body.first ?? 0) refused"))
                    guard writeAll(c, SSHAgent.failure) else { return }
                case .pass:
                    guard let answer = roundTrip(up, body) else { return }
                    let ids = SSHAgent.identities(answer)
                    lock.withLock { comments.merge(ids) { _, n in n } }
                    guard writeAll(c, SSHAgent.frame([UInt8](answer))) else { return }
                case .ask(let key, let comment):
                    let scope = "\(program) \(key)"
                    let fresh = lock.withLock { (remembered[scope] ?? .distantPast) > Date() }
                    // Pass step 2: a use pass with writes ticked, in its first hour, signs without a card (a signature can
                    // be a push or a login, so it is a write). Asked each time, never cached.
                    let pass = fresh ? nil : PassClient.covers(.ssh, for: pid)   // RT-11 (5): the pass of the client that connected
                    let yes = fresh || pass != nil || approve(key: key, comment: comment, program: program, chain: chain, scope: scope)
                    Audit.log(.init(kind: "run", program: program, outcome: yes ? "allowed" : "denied",
                                    reason: "ssh-agent sign with \(comment ?? key)" + (fresh ? " (remembered)" : pass != nil ? " (use pass)" : ""), pass: pass))
                    guard yes else { guard writeAll(c, SSHAgent.failure) else { return }; continue }
                    guard let answer = roundTrip(up, body), writeAll(c, SSHAgent.frame([UInt8](answer))) else { return }
                }
            }
        }
    }

    nonisolated static func approve(key: String, comment: String?, program: String, chain: String, scope: String) -> Bool {
        #if DEBUG
        if let t = ProcessInfo.processInfo.environment["HUSHPORTER_SSH_TEST_APPROVE"] { return t == "yes" }
        #endif
        // One card at a time, on the main thread. main.sync would run the block on this thread when the main queue is
        // idle (found live: AppKit then aborts), so hand it over and wait. From the run loop, never a main-queue
        // block: inside one, the card's Touch ID never started (PanelHost.onMain, 2026-12-08).
        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var answer: String?
        cardLock.lock(); defer { cardLock.unlock() }
        PanelHost.onMain {
            answer = MainActor.assumeIsolated {
                PanelHost.run(width: 400, timeout: 60) { finish in
                    ApprovalShell(symbol: "key.horizontal.fill", tint: [Color(red: 0.36, green: 0.52, blue: 1.0), Color(red: 0.20, green: 0.33, blue: 0.86)],
                                  title: "Sign with \(comment ?? "an SSH key")?",
                                  subtitle: "A program wants your SSH key to prove who you are, for example to git or a server.",
                                  always: "Don't ask again for 10 minutes for \((program as NSString).lastPathComponent)",
                                  reason: "sign with your SSH key", finish: finish) {
                        DetailCard {
                            DetailRow(label: "Key") { Text(verbatim: Display.safe(comment ?? key)).font(.system(size: 12, design: .monospaced)) }
                            Divider().padding(.leading, 14)
                            DetailRow(label: "Program") { Text(verbatim: Display.safe(chain.isEmpty ? program : chain)).font(.system(size: 12, design: .monospaced)).lineLimit(3) }
                        }
                    }
                }
            }
            done.signal()
        }
        done.wait()
        if answer == "always" { lock.withLock { remembered[scope] = Date().addingTimeInterval(rememberFor) } }
        return answer == "once" || answer == "always"
    }
}
