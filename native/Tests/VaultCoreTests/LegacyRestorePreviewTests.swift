#if DEBUG
import Foundation
import Testing
@testable import VaultCore

private final class LegacyPreviewLocator {}

struct LegacyRestorePreviewTests {
    private struct Result {
        let status: Int32
        let output: String
        let unreadInput: Data
    }

    /// The debug test vault prevents the native legacy apply path from running, even on the old implementation.
    private func restore(_ flags: [String], file: URL, home: URL, input: Data) throws -> Result {
        let child = Process()
        child.executableURL = Bundle(for: LegacyPreviewLocator.self).bundleURL
            .deletingLastPathComponent().appendingPathComponent("hushporter")
        child.currentDirectoryURL = home
        child.arguments = ["restore", file.path] + flags
        child.environment = ["PATH": "/usr/bin:/bin", "HOME": home.path, "TMPDIR": home.path,
                             "HUSHPORTER_TEST_HOME": home.path, "HUSHPORTER_TEST_STATE": home.appendingPathComponent("state").path,
                             "HUSHPORTER_TEST_VAULT": home.appendingPathComponent("vault").path,
                             "HUSHPORTER_TEST_POLICY_FILE": home.appendingPathComponent("policy.json").path,
                             "HUSHPORTER_TEST_SECRETS_FD": "0", "HUSHPORTER_CI_NO_PANELS": "1"]
        let stdin = Pipe(), output = Pipe()
        child.standardInput = stdin.fileHandleForReading
        child.standardOutput = output.fileHandleForWriting
        child.standardError = output.fileHandleForWriting
        try child.run()
        try output.fileHandleForWriting.close()
        try stdin.fileHandleForWriting.write(contentsOf: input)
        try stdin.fileHandleForWriting.close()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        child.waitUntilExit()
        return Result(status: child.terminationStatus, output: text, unreadInput: stdin.fileHandleForReading.readDataToEndOfFile())
    }

    @Test func encryptedLegacyPreviewIsReadOnlyAndRejectsUnsupportedOptionsBeforeReadingInput() throws {
        let root = try RecoveryRunTests.temp("legacy-preview")
        defer { try? FileManager.default.removeItem(at: root) }
        let home = root.appendingPathComponent("home")
        let vault = home.appendingPathComponent("vault")
        try FileManager.default.createDirectory(at: vault, withIntermediateDirectories: true)
        let preservedFile = vault.appendingPathComponent("existing")
        let preserved = Data([1, 3, 7])
        try preserved.write(to: preservedFile)
        let phrase = UUID().uuidString, value = UUID().uuidString
        var policy = Policy()
        for name in ["FIRST", "OLD ENTRY", "RULE_ONLY"] { policy.keys[name] = KeyRule(mode: .ask) }
        let contents = Sealing.Contents(keys: ["FIRST": value, "SECOND": value, "OLD ENTRY": value], policy: policy)
        let file = root.appendingPathComponent("legacy.hpbackup")
        let encrypted = try Sealing.seal(contents, passphrase: phrase)
        try encrypted.write(to: file)
        let unused = Data("unused second line\n".utf8)
        let preview = try restore(["--dry-run"], file: file, home: home, input: Data((phrase + "\n").utf8) + unused)
        #expect(preview.status == 0)
        let accurate = preview.output.contains("would restore 2 keys and 1 matching rule") && preview.output.contains("nothing was written")
        #expect(accurate)
        let privateOutput = !preview.output.contains(value) && !preview.output.contains(phrase)
        #expect(privateOutput)
        let onlyReadPassphrase = preview.unreadInput == unused
        #expect(onlyReadPassphrase)

        let singleFile = root.appendingPathComponent("one-key.hpbackup")
        let single = Sealing.Contents(keys: ["ONLY": value], policy: Policy())
        try Sealing.seal(single, passphrase: phrase).write(to: singleFile)
        let one = try restore(["--dry-run"], file: singleFile, home: home, input: Data((phrase + "\n").utf8))
        let oneKeyWithNoRule = one.status == 0 && one.output.contains("would restore 1 key and 0 matching rules")
        #expect(oneKeyWithNoRule)

        let wrong = try restore(["--dry-run"], file: file, home: home, input: Data("wrong test phrase\n".utf8))
        #expect(wrong.status == 65)
        let missing = try restore(["--dry-run"], file: file, home: home, input: Data())
        #expect(missing.status == 77)

        let options = [["--mode", "whole"], ["--dry-run", "--mode", "add-missing"], ["--mode", "replace"],
                       ["--keys", "FIRST"], ["--keys", ""], ["--logins", "one"], ["--logins", ""], ["--from-another-vault"]]
        for flags in options {
            let rejected = try restore(flags, file: file, home: home, input: unused)
            #expect(rejected.status == 64)
            let explained = rejected.output.contains("require format 2")
            let noPrompt = rejected.unreadInput == unused
            #expect(explained, "unsupported option: \(flags.first ?? "")")
            #expect(noPrompt)
        }
        let sameBackup = try Data(contentsOf: file) == encrypted
        #expect(sameBackup)
        let vaultFiles = try FileManager.default.contentsOfDirectory(atPath: vault.path)
        let preservedContents = try Data(contentsOf: preservedFile) == preserved
        #expect(vaultFiles == ["existing"])
        #expect(preservedContents)
        for name in ["state", "policy.json"] {
            #expect(!FileManager.default.fileExists(atPath: home.appendingPathComponent(name).path))
        }
    }
}
#endif
