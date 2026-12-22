import Foundation
import Testing
@testable import GateCore

/// The gate's audit log file: every line lands at the path, the file is 0600, and a line that could not be written
/// returns false (the forward path refuses then). The log stays open between lines and follows the path when the file
/// is moved away, deleted or replaced.
@Suite struct AuditFileTests {
    static func folder() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("audit-file-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    /// Descriptors of this process open on `url`, by the kernel's own path for each (other tests' files never match).
    static func openOn(_ url: URL) -> Int {
        guard let want = realpath(url.path, nil) else { return 0 }
        defer { free(want) }
        var n = 0, buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        for fd in 0..<getdtablesize() where fcntl(fd, F_GETPATH, &buf) == 0 {
            if strcmp(buf, want) == 0 { n += 1 }
        }
        return n
    }

    static func linesOf(_ d: Data) -> [String] { String(decoding: d, as: UTF8.self).split(separator: "\n").map(String.init) }

    static func lines(_ url: URL) -> [String] {
        ((try? String(contentsOf: url, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
    }

    @Test func linesLandInOrderInA0600File() throws {
        let url = try Self.folder().appendingPathComponent("audit.log")
        let a = Audit(url: url)
        for i in 0..<50 { #expect(a.write("GET", "api.example.test", "/n/\(i)", "K", 200, "forwarded")) }
        let got = Self.lines(url)
        #expect(got.count == 50)
        #expect(got.enumerated().allSatisfy { $0.element.contains("api.example.test/n/\($0.offset) ") })
        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
        #expect(mode == 0o600)
    }

    @Test func keepsOneDescriptorOpenBetweenLines() throws {
        let url = try Self.folder().appendingPathComponent("audit.log")
        let a = Audit(url: url)
        #expect(a.write("GET", "h", "/1", nil, 200, "x"))
        #expect(Self.openOn(url) == 1)
        for i in 0..<100 { #expect(a.write("GET", "h", "/\(i)", nil, 200, "x")) }
        #expect(Self.openOn(url) == 1)
    }

    @Test func aMovedAwayLogIsFollowedToANewFileAtThePath() throws {
        let dir = try Self.folder(), url = dir.appendingPathComponent("audit.log"), old = dir.appendingPathComponent("audit.log.1")
        let a = Audit(url: url)
        #expect(a.write("GET", "h", "/before", nil, 200, "x"))
        try FileManager.default.moveItem(at: url, to: old)
        #expect(a.write("GET", "h", "/after", nil, 200, "x"))
        #expect(Self.lines(old).count == 1 && Self.lines(old)[0].contains("h/before "))
        #expect(Self.lines(url).count == 1 && Self.lines(url)[0].contains("h/after "))
        #expect(Self.openOn(old) == 0)
        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
        #expect(mode == 0o600)
    }

    @Test func aDeletedLogIsMadeAgain() throws {
        let url = try Self.folder().appendingPathComponent("audit.log")
        let a = Audit(url: url)
        #expect(a.write("GET", "h", "/before", nil, 200, "x"))
        try FileManager.default.removeItem(at: url)
        #expect(a.write("GET", "h", "/after", nil, 200, "x"))
        #expect(Self.lines(url).count == 1 && Self.lines(url)[0].contains("h/after "))
    }

    @Test func aLineThatCannotBeWrittenReturnsFalse() throws {
        let dir = try Self.folder()
        #expect(!Audit(url: dir.appendingPathComponent("no-such-folder/audit.log")).write("GET", "h", "/", nil, 200, "x"))
        // A log that was writable and is replaced by a folder: false, and true again once a file can be made there.
        let url = dir.appendingPathComponent("audit.log"), a = Audit(url: url)
        #expect(a.write("GET", "h", "/1", nil, 200, "x"))
        try FileManager.default.removeItem(at: url)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        #expect(!a.write("GET", "h", "/2", nil, 200, "x"))
        try FileManager.default.removeItem(at: url)
        #expect(a.write("GET", "h", "/3", nil, 200, "x"))
        #expect(Self.lines(url).count == 1 && Self.lines(url)[0].contains("h/3 "))
    }

    @Test func linesFromManyThreadsStayWhole() throws {
        let url = try Self.folder().appendingPathComponent("audit.log")
        let a = Audit(url: url)
        DispatchQueue.concurrentPerform(iterations: 400) { i in _ = a.write("GET", "h", "/t/\(i)", nil, 200, "x") }
        let got = Self.lines(url)
        #expect(got.count == 400)
        #expect(Set(got.compactMap { $0.split(separator: " ").dropFirst(2).first.map(String.init) }).count == 400)
    }

    @Test func noURLWritesNothingAndSaysTrue() {
        #expect(Audit(url: nil).write("GET", "h", "/", nil, 200, "x"))
    }
}

/// The state folder is the agent's to write in: a symlink planted at the log path must not make the gate append to
/// the file it points at. The line is refused (false), so the request is refused, and the target stays as it was.
@Suite struct AuditSymlinkTests {
    @Test func aSymlinkAtTheLogPathIsNeverFollowed() throws {
        let dir = try AuditFileTests.folder(), target = dir.appendingPathComponent("ivans-file.txt")
        try Data("untouched\n".utf8).write(to: target)
        // Control: the same line to the real file is written, so a refusal below is the link's doing.
        let control = dir.appendingPathComponent("plain.log")
        #expect(Audit(url: control).write("GET", "h", "/control", nil, 200, "x"))
        #expect(AuditFileTests.lines(control).count == 1)
        // Planted before the first line.
        let link = dir.appendingPathComponent("audit.log")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        #expect(!Audit(url: link).write("GET", "h", "/planted", nil, 200, "x"))
        #expect(try String(contentsOf: target, encoding: .utf8) == "untouched\n")
    }

    @Test func aSymlinkSwappedInAfterALineIsNeverFollowed() throws {
        let dir = try AuditFileTests.folder(), target = dir.appendingPathComponent("ivans-file.txt")
        try Data("untouched\n".utf8).write(to: target)
        let url = dir.appendingPathComponent("audit.log"), a = Audit(url: url)
        #expect(a.write("GET", "h", "/1", nil, 200, "x"))
        try FileManager.default.removeItem(at: url)
        try FileManager.default.createSymbolicLink(at: url, withDestinationURL: target)
        #expect(!a.write("GET", "h", "/2", nil, 200, "x"))
        #expect(try String(contentsOf: target, encoding: .utf8) == "untouched\n")
        // The link removed, the log is made again.
        try FileManager.default.removeItem(at: url)
        #expect(a.write("GET", "h", "/3", nil, 200, "x"))
        #expect(AuditFileTests.lines(url).count == 1 && AuditFileTests.lines(url)[0].contains("h/3 "))
    }
}

/// A hard link is another name for the same file, which O_NOFOLLOW cannot see: `ln ~/.zshrc STATE/audit.log` (same
/// volume, same owner) would make the gate append to it. The log must be a plain file with one name, owned by this user,
/// when it is opened and before every line.
@Suite struct AuditHardLinkTests {
    static func target(_ dir: URL) throws -> URL {
        let t = dir.appendingPathComponent("ivans-file.txt"); try Data("untouched\n".utf8).write(to: t); return t
    }

    @Test func aHardLinkAtTheLogPathIsNeverWrittenTo() throws {
        let dir = try AuditFileTests.folder(), t = try Self.target(dir)
        // Control: a plain log is written.
        let plain = dir.appendingPathComponent("plain.log")
        #expect(Audit(url: plain).write("GET", "h", "/control", nil, 200, "x"))
        #expect(AuditFileTests.lines(plain).count == 1)
        let log = dir.appendingPathComponent("audit.log")
        #expect(link(t.path, log.path) == 0)
        #expect(!Audit(url: log).write("GET", "h", "/planted", nil, 200, "x"))
        #expect(try String(contentsOf: t, encoding: .utf8) == "untouched\n")
    }

    @Test func aHardLinkSwappedInAfterALineIsNeverWrittenTo() throws {
        let dir = try AuditFileTests.folder(), t = try Self.target(dir)
        let log = dir.appendingPathComponent("audit.log"), a = Audit(url: log)
        #expect(a.write("GET", "h", "/1", nil, 200, "x"))
        try FileManager.default.removeItem(at: log)
        #expect(link(t.path, log.path) == 0)
        #expect(!a.write("GET", "h", "/2", nil, 200, "x"))
        #expect(try String(contentsOf: t, encoding: .utf8) == "untouched\n")
    }

    @Test func aSecondNameGivenToTheHeldLogStopsItsLines() throws {
        let dir = try AuditFileTests.folder(), log = dir.appendingPathComponent("audit.log"), a = Audit(url: log)
        #expect(a.write("GET", "h", "/1", nil, 200, "x"))
        #expect(link(log.path, dir.appendingPathComponent("other-name").path) == 0)
        #expect(!a.write("GET", "h", "/2", nil, 200, "x"))
        #expect(AuditFileTests.lines(log).count == 1)
    }
}
