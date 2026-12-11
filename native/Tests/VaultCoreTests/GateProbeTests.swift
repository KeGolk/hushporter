import Foundation
import Testing
@testable import VaultCore

/// One gate per state folder: the broker asks the gate lock (an flock the gate holds for its life), not a port, and a
/// manifest is only a description of a held lock, never trusted for what it names.
struct GateProbeTests {
    private func folder() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("hp-probe-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }
    /// Stands in for the gate: takes the lock the way hushporter-gate does and returns the descriptor.
    private func hold(_ dir: URL) -> Int32 {
        let fd = open(dir.appendingPathComponent(GateProbe.lockName).path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        #expect(flock(fd, LOCK_EX | LOCK_NB) == 0)
        return fd
    }
    private func manifest(_ dir: URL, port: Int, names: [String]) throws {
        let m = ["port": port, "keys": names.map { ["name": $0] }] as [String: Any]
        try JSONSerialization.data(withJSONObject: m).write(to: dir.appendingPathComponent("manifest.json"))
    }

    @Test func aHeldLockIsAGateAndAReleasedOneIsNot() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        #expect(GateProbe.running(state: dir, known: ["ONE_KEY"]) == nil, "no lock file, no gate")
        let fd = hold(dir)
        try manifest(dir, port: 8899, names: ["ONE_KEY", "TWO_KEY"])
        let found = try #require(GateProbe.running(state: dir, known: ["ONE_KEY", "TWO_KEY"]))
        #expect(found == GateProbe.Running(port: 8899, names: ["ONE_KEY", "TWO_KEY"]))
        #expect(GateProbe.locked(state: dir), "the probe took the lock and let it go: still held by the gate")
        close(fd)   // the gate ends; the kernel drops the lock
        #expect(GateProbe.running(state: dir, known: ["ONE_KEY"]) == nil)
        #expect(!GateProbe.locked(state: dir))
    }

    @Test func aStaleManifestWhoseLockIsFreeIsNoGateEvenWhenAnotherProgramListensOnItsPort() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let l = socket(AF_INET, SOCK_STREAM, 0); defer { close(l) }
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = 0; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(l, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        listen(l, 4)
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(l, $0, &len) } }
        try manifest(dir, port: Int(UInt16(bigEndian: a.sin_port)), names: ["DEAD_KEY"])
        close(open(dir.appendingPathComponent(GateProbe.lockName).path, O_RDWR | O_CREAT, 0o600))   // a lock file left by the crashed gate
        #expect(GateProbe.running(state: dir, known: ["DEAD_KEY"]) == nil)
    }

    @Test func aPlantedManifestPrintsNothingItWasNotAllowedToName() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let fd = hold(dir); defer { close(fd) }
        let esc = "\u{1B}[31mEVIL\u{1B}[0m"
        try manifest(dir, port: 8899, names: [esc, "NOT_IN_VAULT", "GOOD_KEY", "GOOD_KEY", "bad name", "ALSO\u{1B}[2J", String(repeating: "A", count: 65)])
        let r = try #require(GateProbe.running(state: dir, known: ["GOOD_KEY", esc, "bad name", "ALSO\u{1B}[2J", String(repeating: "A", count: 65)]))
        #expect(r.names == ["GOOD_KEY"], "unknown names and names outside the charset are dropped even when the vault knows them")
        let text = GateProbe.refusal(r)
        #expect(!text.contains("\u{1B}") && !text.contains("EVIL") && !text.contains("NOT_IN_VAULT"))
        #expect(text.contains("GOOD_KEY") && text.contains("8899"))
        #expect(!text.contains("hushporter gate GOOD_KEY"), "no command built from file content")
    }

    @Test func aHeldLockWithAnUnreadableManifestStillRefuses() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let fd = hold(dir); defer { close(fd) }
        try Data("not json".utf8).write(to: dir.appendingPathComponent("manifest.json"))
        let r = try #require(GateProbe.running(state: dir, known: ["K"]))
        #expect(r.port == nil && r.names.isEmpty)
        #expect(GateProbe.refusal(r).contains("already runs"))
    }

    @Test func aLockFileTheGateCouldNotOpenIsUnusableNotFree() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        #expect(GateProbe.lockState(state: dir) == .free, "no lock file: free")
        let lock = dir.appendingPathComponent(GateProbe.lockName)
        try FileManager.default.createSymbolicLink(at: lock, withDestinationURL: dir.appendingPathComponent("elsewhere"))
        #expect(GateProbe.lockState(state: dir) == .unusable, "a planted link")
        try FileManager.default.removeItem(at: lock)
        FileManager.default.createFile(atPath: lock.path, contents: nil, attributes: [.posixPermissions: 0o400])
        #expect(GateProbe.lockState(state: dir) == .unusable, "a file the gate cannot open read-write")
        try FileManager.default.removeItem(at: lock)
        let fd = hold(dir); defer { close(fd) }
        #expect(GateProbe.lockState(state: dir) == .held)
        #expect(!GateProbe.unusableRefusal.contains(dir.path))
    }

    @Test func aFreeLockWithAnAnsweringManifestPortIsPossiblyAnOldGate() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        #expect(GateProbe.possiblyOldGate(state: dir) == nil, "no manifest")
        // An old gate: listens on the manifest's port, holds no lock.
        let l = socket(AF_INET, SOCK_STREAM, 0); defer { close(l) }
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(l, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        #expect(listen(l, 4) == 0)
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(l, $0, &len) } }
        let port = Int(UInt16(bigEndian: a.sin_port))
        try manifest(dir, port: port, names: ["\u{1B}[2J"])
        #expect(GateProbe.possiblyOldGate(state: dir) == port)
        let note = GateProbe.oldGateNote(port: port)
        #expect(note.contains("\(port)") && !note.contains("\u{1B}"))
        // A gate that holds the lock is not an old gate.
        let fd = hold(dir); defer { close(fd) }
        #expect(GateProbe.possiblyOldGate(state: dir) == nil)
    }

    @Test func aManifestPortWithNothingListeningIsNotAnOldGate() throws {
        let dir = try folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let s = socket(AF_INET, SOCK_STREAM, 0)
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &len) } }
        let port = Int(UInt16(bigEndian: a.sin_port))
        close(s)
        try manifest(dir, port: port, names: [])
        #expect(GateProbe.possiblyOldGate(state: dir) == nil)
    }

    @Test func displaySafeIsAppliedToShownNames() {
        #expect(GateProbe.refusal(GateProbe.Running(port: 1, names: ["A\u{200B}B"])).contains("AB"))
    }
}
