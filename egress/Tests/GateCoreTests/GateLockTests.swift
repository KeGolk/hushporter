import Foundation
import Testing
@testable import GateCore
import VaultCore

/// One gate per state folder: an flock on gate.lock, taken before anything is written and held for the process's life.
struct GateLockTests {
    private func folder() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("hp-lock-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    @Test func theSecondTakerIsRefusedAndTheLockIsFreeOnceTheFirstEnds() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let first = try GateLock.acquire(in: dir)
        var st = stat(); stat(dir.appendingPathComponent(GateLock.name).path, &st)
        #expect(st.st_mode & 0o777 == 0o600)
        #expect(throws: GateLock.Failure.self) { try GateLock.acquire(in: dir) }
        close(first)   // what the kernel does when the gate ends, crash included
        let again = try GateLock.acquire(in: dir)
        close(again)
    }

    @Test func manyStartsAtOnceHaveExactlyOneWinnerAndTheManifestIsWrittenOnce() async throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let manifest = dir.appendingPathComponent("manifest.json")
        let counter = Counter()
        let fds = await withTaskGroup(of: Int32?.self) { group -> [Int32] in
            for i in 0..<12 {
                group.addTask {
                    guard let fd = try? GateLock.acquire(in: dir) else { return nil }
                    counter.bump()
                    // The winner writes the manifest; a loser never gets here.
                    try? Data("{\"port\":\(i)}".utf8).write(to: manifest)
                    return fd
                }
            }
            var won: [Int32] = []
            for await fd in group { if let fd { won.append(fd) } }
            return won
        }
        #expect(fds.count == 1 && counter.value == 1)
        fds.forEach { close($0) }
    }

    @Test func aStaleManifestNamingAForeignListenerDoesNotBlockAStart() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let l = socket(AF_INET, SOCK_STREAM, 0); defer { close(l) }
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = 0; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(l, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        listen(l, 4)
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(l, $0, &len) } }
        let port = Int(UInt16(bigEndian: a.sin_port))
        try Data("{\"port\":\(port),\"keys\":[{\"name\":\"DEAD_KEY\"}]}".utf8).write(to: dir.appendingPathComponent("manifest.json"))
        let fd = try GateLock.acquire(in: dir)
        close(fd)
    }

    @Test func aProbeTestingTheLockNeverMakesAStartingGateLose() throws {
        // The broker's probe (and the menu bar app's status) take the lock for an instant. A gate that starts in that
        // instant must still win: 200 acquires against a probe in a tight loop, every one wins.
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let stop = Counter(), probes = Counter()
        let t = Thread { while stop.value == 0 { _ = GateProbe.locked(state: dir); probes.bump() } }
        t.start()
        // Keep acquiring until the probe has really run alongside: at least 200 acquires AND 200 probes, so a loaded
        // machine that schedules the probe thread late cannot make the test pass without the race being exercised.
        var tried = 0, won = 0
        let deadline = Date().addingTimeInterval(60)
        while (tried < 200 || probes.value < 200) && Date() < deadline {
            tried += 1
            if let fd = try? GateLock.acquire(in: dir) { won += 1; close(fd) }
        }
        stop.bump()
        #expect(won == tried, "every acquire won")
        #expect(tried >= 200 && probes.value >= 200, "the probe really ran alongside")
    }

    @Test func aSymlinkedLockFileIsRefused() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createSymbolicLink(at: dir.appendingPathComponent(GateLock.name), withDestinationURL: dir.appendingPathComponent("elsewhere"))
        #expect(throws: GateLock.Failure.self) { try GateLock.acquire(in: dir) }
    }
}

private final class Counter: @unchecked Sendable {
    private let l = NSLock(); private var n = 0
    func bump() { l.withLock { n += 1 } }
    var value: Int { l.withLock { n } }
}
