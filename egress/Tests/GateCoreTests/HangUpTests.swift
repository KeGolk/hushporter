import Darwin
import Foundation
import Testing
import VaultCore
@testable import GateCore

/// Stand-in 8: an agent that goes away while its card is open has nothing sent on a later yes. It will ask again, and
/// the person would approve the same write twice. Real sockets, a real gate, and an approver that answers when told.
@Suite(.serialized) struct HangUpTests {
    let secret = "sk-test-" + String(repeating: "h", count: 24)

    /// Holds each card until the test answers it.
    final class Person: @unchecked Sendable {
        private let lock = NSLock()
        private var open: [CheckedContinuation<Data?, Never>] = [], shown: [[String: Any]] = []
        /// Answers every card at once.
        var hasty = false
        var cards: Int { lock.withLock { shown.count } }
        func post(_ d: Data) async -> (status: Int, body: Data)? {
            let answer = await withCheckedContinuation { k in
                lock.withLock { shown.append((try? JSONSerialization.jsonObject(with: d)) as? [String: Any] ?? [:]); open.append(k) }
                if hasty { says("allow") }
            }
            return answer.map { (200, $0) }
        }
        func says(_ decision: String, _ more: [String: Any] = [:]) {
            let (k, digest) = lock.withLock { (open.isEmpty ? nil : open.removeFirst(), shown.last?["digest"] as? String ?? "") }
            guard let k else { Issue.record("no card is open"); return }
            k.resume(returning: try? JSONSerialization.data(withJSONObject: more.merging(["decision": decision, "digest": digest]) { $1 }))
        }
    }

    struct Bench { let s: Server, port: Int, handle: String, person: Person, log: String, up: NoticeUpstream, ca: Authority? }

    func bench(quota: Int? = nil, intercept: Bool = false) async throws -> Bench {
        var g = Grant(name: "PAY_KEY", value: secret, hosts: ["pay.example.test"])
        g.approve = true; if let quota { g.quota = quota }
        let gate = try Gate(grants: [g]), up = try NoticeUpstream(), person = Person(), ca = intercept ? try Authority() : nil
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        s.testUpstream = "http://127.0.0.1:\(up.port)/{host}"
        s.approver = CardApprover(url: URL(string: "http://127.0.0.1:9/approve")!, devices: try ApprovalDevices(jwks: []), post: { await person.post($0) })
        s.authority = ca
        let log = FileManager.default.temporaryDirectory.appendingPathComponent("hp-hang-\(UUID().uuidString.prefix(8)).jsonl").path
        s.use(receipts: try Receipts(path: log, key: Data(repeating: 7, count: 32), head: nil, sync: false))
        return Bench(s: s, port: try await s.start(), handle: try #require(gate.placeholder(for: "PAY_KEY")), person: person, log: log, up: up, ca: ca)
    }

    func lines(_ b: Bench) throws -> [[String: Any]] {
        try String(contentsOfFile: b.log, encoding: .utf8).split(separator: "\n").map { try #require(try JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any]) }
    }

    func until(_ what: String, _ ok: () throws -> Bool) async throws {
        for _ in 0..<500 { if try ok() { return }; try await Task.sleep(for: .milliseconds(10)) }
        Issue.record("never happened: \(what)")
    }

    func dial(_ port: Int) throws -> Int32 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        // Not inherited: a child another test spawns meanwhile would keep the connection open after `close`.
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var tv = timeval(tv_sec: 10, tv_usec: 0), one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        try #require(rc == 0)
        return fd
    }

    func put(_ fd: Int32, _ s: String) { let d = Data(s.utf8); _ = d.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) } }

    /// Reads until this many answers are whole, or the end.
    func answers(_ fd: Int32, _ n: Int) -> [String] {
        var got = Data(), buf = [UInt8](repeating: 0, count: 65536)
        func heads() -> [String] { String(decoding: got, as: UTF8.self).components(separatedBy: "HTTP/1.1 ").dropFirst().map { String($0) } }
        while heads().count < n || !(heads().last?.contains("plain body") ?? false || heads().last?.contains("\"status\"") ?? false) {
            let r = recv(fd, &buf, buf.count, 0)
            if r <= 0 { break }
            got.append(contentsOf: buf[0..<r])
        }
        return heads()
    }

    func request(_ b: Bench, _ path: String, method: String = "POST", body: String = "{}") -> String {
        "\(method) /pay.example.test\(path) HTTP/1.1\r\nHost: 127.0.0.1:\(b.port)\r\nAuthorization: Bearer \(b.handle)\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
    }

    @Test(arguments: ["closes", "half-closes", "resets", "half-closed at once", "asks again and closes"])
    func nothingIsSentForAnAgentThatLeft(how: String) async throws {
        let b = try await bench(quota: 1)
        defer { b.s.stop(); withExtendedLifetime(b.up) {} }
        let fd = try dial(b.port)
        put(fd, request(b, "/first"))
        if how == "half-closed at once" { shutdown(fd, SHUT_WR) }
        try await until("the card") { b.person.cards == 1 }
        switch how {
        case "half-closes": shutdown(fd, SHUT_WR)
        case "resets":
            var l = linger(l_onoff: 1, l_linger: 0)
            setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, socklen_t(MemoryLayout<linger>.size))
            close(fd)
        case "closes": close(fd)
        case "asks again and closes":
            // What it sent before it left is not read as a sign of life.
            put(fd, request(b, "/unread"))
            try await Task.sleep(for: .milliseconds(100))
            close(fd)
        default: break
        }
        try await Task.sleep(for: .milliseconds(200))
        b.person.says("allow")
        try await until("the receipt") { try !lines(b).isEmpty }
        let l = try #require(try lines(b).first)
        #expect(l["decision"] as? String == "refuse" && l["code"] as? String == "approval-timeout", "\(l)")
        #expect((l["approved"] as? String)?.count == 64, "the yes stays on the line: \(l)")
        if how.hasPrefix("half") {
            #expect(answers(fd, 1).first?.contains("STI-Refusal: approval-timeout") == true)
            close(fd)
        }
        // Nothing was charged: the only use the quota allows is still there. This is the control, too: an agent that stays.
        let again = try dial(b.port)
        defer { close(again) }
        put(again, request(b, "/second"))
        try await until("the second card") { b.person.cards == 2 }
        try await Task.sleep(for: .milliseconds(200))
        b.person.says("allow")
        #expect(answers(again, 1).first?.hasPrefix("200") == true)
        #expect(try lines(b).map { $0["decision"] as? String } == ["refuse", "forward"])
    }

    /// An agent that had closed its side before the card opened is gone however fast the yes comes.
    @Test func aYesThatComesAtOnceIsTooLateForAnAgentThatHadLeft() async throws {
        let b = try await bench()
        defer { b.s.stop(); withExtendedLifetime(b.up) {} }
        b.person.hasty = true
        for i in 0..<30 {
            let fd = try dial(b.port)
            var on: Int32 = 1
            setsockopt(fd, IPPROTO_TCP, TCP_NOPUSH, &on, socklen_t(MemoryLayout<Int32>.size))   // the end travels with the request
            put(fd, request(b, "/\(i)"))
            shutdown(fd, SHUT_WR)
            let got = answers(fd, 1).first
            #expect(got?.contains("STI-Refusal: approval-timeout") == true, "\(i): \(got ?? "no answer")")
            close(fd)
        }
    }

    @Test func aNoIsANoAndAReadApprovedForATimeStaysApproved() async throws {
        let b = try await bench()
        defer { b.s.stop(); withExtendedLifetime(b.up) {} }
        for (decision, code) in [("deny", "approval-denied"), ("allow", "approval-timeout")] {
            let fd = try dial(b.port), cards = b.person.cards
            put(fd, request(b, "/read", method: "GET", body: ""))
            try await until("a card") { b.person.cards == cards + 1 }
            close(fd)
            try await Task.sleep(for: .milliseconds(200))
            b.person.says(decision, ["remember": 600, "uses": 5])
            try await until("a line") { try lines(b).last?["code"] as? String == code }
        }
        let fd = try dial(b.port)
        defer { close(fd) }
        put(fd, request(b, "/read", method: "GET", body: ""))
        #expect(answers(fd, 1).first?.hasPrefix("200") == true)
        #expect(b.person.cards == 2, "asked again")
    }

    /// What the kernel says of the gate's end, with nothing of the gate's own reading in between.
    @Test func theKernelKnowsWhoLeft() async throws {
        let b = try await bench()
        defer { b.s.stop(); withExtendedLifetime(b.up) {} }
        for how in ["stays", "closes", "half-closes", "resets"] {
            let fd = try dial(b.port), cards = b.person.cards
            var a = sockaddr_in(), n = socklen_t(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &n) } }
            let port = UInt16(bigEndian: a.sin_port), there = { Peer.clientIsThere(clientPort: port, gatePort: UInt16(b.port)) }
            put(fd, request(b, "/\(how)"))
            try await until("a card") { b.person.cards == cards + 1 }
            #expect(there() == true, "\(how)")
            switch how {
            case "closes": close(fd)
            case "half-closes": shutdown(fd, SHUT_WR)
            case "resets":
                var l = linger(l_onoff: 1, l_linger: 0)
                setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, socklen_t(MemoryLayout<linger>.size))
                close(fd)
            default: break
            }
            if how == "stays" { try await Task.sleep(for: .milliseconds(200)); #expect(there() == true) }
            else { try await until("the end, \(how)") { there() != true } }
            b.person.says("allow")
            try await until("a line") { try lines(b).last?["path"] as? String == "/\(how)" }
            #expect(try lines(b).last?["decision"] as? String == (how == "stays" ? "forward" : "refuse"), "\(how)")
            if how == "stays" || how == "half-closes" { close(fd) }
        }
        #expect(Peer.clientIsThere(clientPort: 1, gatePort: UInt16(b.port)) == nil)
    }

    /// This process's connections to a port, the listener left out.
    func sockets(_ port: Int) throws -> Int {
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        p.arguments = ["-nP", "-a", "-p", "\(getpid())", "-iTCP:\(port)"]
        p.standardOutput = out; p.standardError = FileHandle.nullDevice
        try p.run()
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        return text.split(separator: "\n").filter { $0.contains("->") }.count
    }

    /// Through the interception tunnel the end has to pass two more connections and TLS.
    @Test func anAgentThatLeavesItsTunnelCountsAsGone() async throws {
        let b = try await bench(intercept: true)
        defer { b.s.stop(); b.ca?.cleanup(); withExtendedLifetime(b.up) {} }
        for (leaves, decision) in [(true, "refuse"), (false, "forward")] {
            let curl = Process()
            curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            curl.arguments = ["-s", "-m", "20", "-H", "Authorization: Bearer \(b.handle)", "-d", "{}", "--noproxy", "", "--proxy", "http://127.0.0.1:\(b.port)",
                              "--cacert", try #require(b.ca).caPEM.path, "https://pay.example.test/inside"]
            curl.standardOutput = FileHandle.nullDevice
            let cards = b.person.cards, written = (try? lines(b).count) ?? 0
            try curl.run()
            try await until("a card") { b.person.cards == cards + 1 }
            if leaves { kill(curl.processIdentifier, SIGKILL) }
            try await Task.sleep(for: .milliseconds(300))
            b.person.says("allow")
            try await until("a line") { ((try? lines(b).count) ?? 0) > written }
            #expect(try lines(b).last?["decision"] as? String == decision, "leaves: \(leaves)")
            // Not waitUntilExit: after an await this may be another thread, and that call can then wait for ever.
            try await until("curl ended") { !curl.isRunning }
            // Neither end of the tunnel's inner connection stays open.
            let inner = try #require(b.s.lock.withLock { b.s.tlsPorts["pay.example.test"] })
            for _ in 0..<15 where try sockets(inner) != 0 { try await Task.sleep(for: .milliseconds(100)) }
            #expect(try sockets(inner) == 0, "the tunnel stays open, leaves: \(leaves)")
        }
    }
}
