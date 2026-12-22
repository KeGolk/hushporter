import Foundation
import Testing
@testable import VaultCore

/// The pass socket (docs/specs/pass-design.md, "How it is built safely"). Both ends must be the same build: the peer's
/// kernel code hash must equal our own. A fake holder or a fake asker is a different program (python here), so it is
/// refused, and anything that goes wrong answers "not covered".
@Suite(.serialized) struct PassLinkTests {
    static func tempSocket() -> String {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-\(UUID().uuidString.prefix(8))")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return dir.appendingPathComponent("p.sock").path
    }

    final class Seen: @unchecked Sendable {
        let lock = NSLock(); var requests: [PassRequest] = []; var pids: [pid_t] = []
        func add(_ r: PassRequest, _ p: pid_t) { lock.withLock { requests.append(r); pids.append(p) } }
        var count: Int { lock.withLock { requests.count } }
    }

    static func python(_ code: String, _ args: [String]) throws -> Process {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-I", "-c", code] + args
        p.standardOutput = Pipe(); p.standardError = FileHandle.nullDevice
        try p.run()
        return p
    }

    static func waitFor(_ path: String) {
        for _ in 0..<200 where !FileManager.default.fileExists(atPath: path) { usleep(20_000) }
    }

    @Test func aRealPairIsAnswered() throws {
        let path = Self.tempSocket(), seen = Seen()
        let holder = PassHolder(path: path) { req, peer in
            seen.add(req, peer.pid)
            return req == .covered(.card(method: "GET", consumer: "local")) ? .covered(pass: "abcd") : .notCovered
        }
        try holder.start(); defer { holder.stop() }
        #expect(PassClient.ask(.covered(.card(method: "GET", consumer: "local")), path: path) == .covered(pass: "abcd"))
        #expect(PassClient.ask(.covered(.unlock), path: path) == .notCovered)
        #expect(seen.count == 2)
        #expect(seen.pids.allSatisfy { $0 == getpid() })
    }

    @Test func theSocketIsOwnerOnly() throws {
        let path = Self.tempSocket()
        let holder = PassHolder(path: path) { _, _ in .notCovered }
        try holder.start(); defer { holder.stop() }
        let mode = (try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? NSNumber)?.intValue
        #expect(mode == 0o600)
    }

    @Test func aFakeHolderIsNotBelieved() throws {
        let path = Self.tempSocket()
        // Answers every asker "covered", whatever it asked.
        let fake = try Self.python("""
        import socket,sys
        s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(4)
        while True:
            c,_=s.accept(); c.recv(4096); c.sendall(b'{"answer":"covered","pass":"abcd"}\\n'); c.close()
        """, [path])
        defer { fake.terminate(); fake.waitUntilExit() }
        Self.waitFor(path)
        // Positive control: the fake really answers "covered" to a reader that does not check who it is.
        #expect(PassClient.rawLine("{\"op\":\"status\"}", path: path)?.contains("covered") == true)
        #expect(PassClient.ask(.covered(.card(method: "GET", consumer: "local")), path: path) == nil)
    }

    @Test func aFakeAskerGetsNothing() throws {
        let path = Self.tempSocket(), seen = Seen()
        let holder = PassHolder(path: path) { req, peer in seen.add(req, peer.pid); return .covered(pass: "abcd") }
        try holder.start(); defer { holder.stop() }
        let fake = try Self.python("""
        import socket,sys
        s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(3)
        try:
            s.sendall(b'{"consumer":"local","method":"GET","op":"covered","use":"card"}\\n')
            d=s.recv(4096)
        except Exception: d=b''
        sys.stdout.write(d.decode(errors='replace'))
        """, [path])
        fake.waitUntilExit()
        let out = String(decoding: (fake.standardOutput as! Pipe).fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(fake.terminationStatus == 0)
        #expect(out.isEmpty)
        #expect(seen.count == 0)
        // Real-pair control on the same holder.
        #expect(PassClient.ask(.covered(.card(method: "GET", consumer: "local")), path: path) == .covered(pass: "abcd"))
    }

    @Test func noHolderSilenceAndGarbageAreNotCovered() throws {
        #expect(PassClient.ask(.covered(.unlock), path: Self.tempSocket()) == nil)

        for reply in ["", "garbage\n", "{\"answer\":\"covered\"}\n", String(repeating: "x", count: 9000)] {
            let path = Self.tempSocket()
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            #expect(PassLink.bind(fd, path) && listen(fd, 4) == 0)
            let t = Thread {
                let c = accept(fd, nil, nil)
                // The asker may have given up and closed before this reply is written; that must not end the test process.
                var one: Int32 = 1; setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
                var b = [UInt8](repeating: 0, count: 4096); _ = read(c, &b, b.count)
                if !reply.isEmpty { _ = reply.utf8CString.withUnsafeBufferPointer { write(c, $0.baseAddress, reply.utf8.count) } }
                else { usleep(1_500_000) }   // says nothing for longer than the asker waits
                close(c)
            }
            t.start()
            let started = Date()
            #expect(PassClient.ask(.covered(.unlock), path: path, timeout: 0.5) == nil, "reply: \(reply.prefix(20))")
            #expect(Date().timeIntervalSince(started) < 1.4)
            usleep(1_600_000); close(fd)
        }
    }

    @Test func anOversizedOrUnreadableRequestNeverReachesTheHandler() throws {
        let path = Self.tempSocket(), seen = Seen()
        let holder = PassHolder(path: path) { req, peer in seen.add(req, peer.pid); return .covered(pass: "abcd") }
        try holder.start(); defer { holder.stop() }
        #expect(PassClient.rawLine(String(repeating: "a", count: 10_000), path: path) == nil || seen.count == 0)
        #expect(PassClient.rawLine("{\"op\":\"nonsense\"}", path: path)?.contains("covered\"") != true)
        #expect(seen.count == 0)
    }

    @Test func requestsAndAnswersRoundTrip() {
        let reqs: [PassRequest] = [.covered(.unlock), .covered(.key), .covered(.card(method: "HEAD", consumer: "local")), .covered(.ssh),
                                   .start(.hour, writes: false), .start(.quarter, writes: true), .refused(consumer: "local"), .refused(consumer: nil), .end, .status]
        for r in reqs { #expect(PassRequest.decode(r.encoded()) == r) }
        let answers: [PassAnswer] = [.covered(pass: "0123456789abcdef"), .notCovered, .started(pass: "aa", until: 1_800_000_000),
                                     .refused(reason: "a pass is already running"), .ended, .none,
                                     .running(pass: "aa", span: .quarter, until: 1_800_000_000, writes: true, used: 3, writesUsed: 1), .noted]
        for a in answers { #expect(PassAnswer.decode(a.encoded()) == a) }
        #expect(PassRequest.decode(Data("{\"op\":\"start\",\"span\":\"9h\"}".utf8)) == nil)
        #expect(PassRequest.decode(Data("{\"op\":\"covered\",\"use\":\"card\"}".utf8)) == nil)
        #expect(PassRequest.decode(Data("{\"op\":\"covered\",\"use\":\"card\",\"method\":\"GET\",\"consumer\":\"a b\"}".utf8)) == nil)
    }
}
