import Foundation
import Testing
@testable import VaultCore

/// The scheduled backup's log. launchd opened `StandardOutPath` itself, following any link planted there, and appended
/// the job's lines to whatever file the link named. The plist now sends both streams to /dev/null and the job writes
/// its own log through `OwnFile`; the app rewrites an older plist when it starts.
@Suite struct BackupLogTests {
    let dir: URL
    init() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("backup-log-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }
    func target() throws -> URL {
        let t = dir.appendingPathComponent("ivans-file.txt"); try Data("untouched\n".utf8).write(to: t); return t
    }
    var log: URL { dir.appendingPathComponent(BackupLaunchAgent.logName) }
    func read(_ u: URL) -> String { (try? String(contentsOf: u, encoding: .utf8)) ?? "" }

    @Test func thePlistSendsBothStreamsToDevNull() throws {
        let text = BackupLaunchAgent.plist(executable: "/usr/local/libexec/hushporter/hushporter")
        let d = try #require(PropertyListSerialization.propertyList(from: Data(text.utf8), format: nil) as? [String: Any])
        #expect(d["StandardOutPath"] as? String == "/dev/null")
        #expect(d["StandardErrorPath"] as? String == "/dev/null")
        #expect(!text.contains("backup.log"))
    }

    @Test func aHardLinkPlantedAtBackupLogStaysUntouched() throws {
        let t = try target()
        #expect(link(t.path, log.path) == 0)
        #expect(!BackupLaunchAgent.log(["backed up to Samsung T7: x.hpbak"], in: dir))
        #expect(read(t) == "untouched\n")
    }

    @Test func aSymlinkPlantedAtBackupLogStaysUntouched() throws {
        let t = try target()
        #expect(symlink(t.path, log.path) == 0)
        #expect(!BackupLaunchAgent.log(["backed up to Samsung T7: x.hpbak"], in: dir))
        #expect(read(t) == "untouched\n")
    }

    /// Control: a plain log, or none yet, takes the lines, private to the person.
    @Test func aPlainLogTakesTheLines() throws {
        let when = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(BackupLaunchAgent.log(["one", "two"], in: dir, now: when))
        #expect(BackupLaunchAgent.log(["three"], in: dir, now: when))
        let lines = read(log).split(separator: "\n")
        #expect(lines.count == 3)
        #expect(lines.first?.hasPrefix("2027-01-15T08:00:00Z ") == true && lines.last?.hasSuffix(" three") == true)
        let mode = (try FileManager.default.attributesOfItem(atPath: log.path)[.posixPermissions] as? Int) ?? 0
        #expect(mode == 0o600)
    }

    /// The log runs every 30 minutes for years: past the cap it starts again rather than grow.
    @Test func theLogStartsAgainPastItsCap() throws {
        try Data(repeating: 0x61, count: BackupLaunchAgent.logCap + 1).write(to: log)
        #expect(BackupLaunchAgent.log(["after"], in: dir))
        let after = read(log)
        #expect(after.hasSuffix(" after\n") && after.utf8.count < 64)
    }

    // MARK: refresh at app start

    var plist: URL { dir.appendingPathComponent("hushporter.backup.plist") }
    let exe = "/usr/local/libexec/hushporter/hushporter"

    @Test func refreshLeavesAMissingPlistMissing() {
        #expect(!BackupLaunchAgent.refresh(at: plist, executable: exe))
        #expect(!FileManager.default.fileExists(atPath: plist.path))
    }

    @Test func refreshLeavesACurrentPlistAlone() throws {
        try Data(BackupLaunchAgent.plist(executable: exe).utf8).write(to: plist)
        let before = try FileManager.default.attributesOfItem(atPath: plist.path)[.systemFileNumber] as? Int
        #expect(!BackupLaunchAgent.refresh(at: plist, executable: exe))
        #expect(try FileManager.default.attributesOfItem(atPath: plist.path)[.systemFileNumber] as? Int == before)
    }

    @Test func refreshRewritesAnOlderPlist() throws {
        let old = BackupLaunchAgent.plist(executable: exe).replacingOccurrences(of: "/dev/null", with: dir.appendingPathComponent("backup.log").path)
        try Data(old.utf8).write(to: plist)
        #expect(BackupLaunchAgent.refresh(at: plist, executable: exe))
        #expect(read(plist) == BackupLaunchAgent.plist(executable: exe))
    }

    /// A link at the plist's path is replaced, never written through.
    @Test func refreshReplacesALinkRatherThanWritingThroughIt() throws {
        let t = try target()
        #expect(link(t.path, plist.path) == 0)
        #expect(BackupLaunchAgent.refresh(at: plist, executable: exe))
        #expect(read(t) == "untouched\n")
        #expect(read(plist) == BackupLaunchAgent.plist(executable: exe))
        try FileManager.default.removeItem(at: plist)
        #expect(symlink(t.path, plist.path) == 0)
        #expect(BackupLaunchAgent.refresh(at: plist, executable: exe))
        #expect(read(t) == "untouched\n")
    }
}
