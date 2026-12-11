import Foundation
import Testing
@testable import VaultCore

/// A peer or program named by its signature (`signed:TEAMID:IDENTIFIER`), for Claude Code, whose path changes at
/// every update. On a Mac without Claude Code the file test is skipped; the rest needs no file.
struct SignedIDTests {
    @Test func entriesParseStrictly() {
        #expect(SignedID.parse(SignedID.claudeCode)?.identifier == "com.anthropic.claude-code")
        for bad in ["signed:Q6L2SF6YDW", "signed:short:com.x", "signed:Q6L2SF6YDW:", "signed:Q6L2SF6YDW:a\"b", "claude", "signed:q6l2sf6ydw:com.x"] {
            #expect(SignedID.parse(bad) == nil, "\(bad)")
        }
    }

    @Test func claudeCodesFileMatchesAndOtherSignedFilesDoNot() throws {
        let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/share/claude/versions").path
        guard let v = try? FileManager.default.contentsOfDirectory(atPath: dir).sorted().last else { return }
        #expect(SignedID.file("\(dir)/\(v)", SignedID.claudeCode), "Claude Code \(v) did not match its own signature")
        #expect(!SignedID.file("/bin/sleep", SignedID.claudeCode), "an Apple binary passed as Claude Code")
        #expect(!SignedID.file("\(dir)/\(v)", "signed:EQHXZ8M8AV:com.anthropic.claude-code"), "another team passed")
        #expect(!SignedID.file("\(dir)/\(v)", "signed:Q6L2SF6YDW:com.anthropic.other"), "another identifier passed")
    }

    @Test func aRunningProcessIsJudgedByItsRunningCode() {
        #expect(!SignedID.running(getpid(), SignedID.claudeCode), "the test runner passed as Claude Code")
    }
}
