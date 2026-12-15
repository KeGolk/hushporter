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
        guard let v = try? FileManager.default.contentsOfDirectory(atPath: dir).filter({ $0.range(of: #"^[0-9][0-9.]*$"#, options: .regularExpression) != nil }).sorted(by: { $0.compare($1, options: .numeric) == .orderedAscending }).last else { return }
        // Since 2.1.348 a version entry is a link into bundles/VERSION@.../claude.app; the broker judges the binary it
        // leads to (Program.resolve and proc_pidpath both resolve links), so the test does too.
        let real = ("\(dir)/\(v)" as NSString).resolvingSymlinksInPath
        #expect(SignedID.file(real, SignedID.claudeCode), "Claude Code \(v) did not match its own signature")
        #expect(Program.isClaudeCode(real), "\(real) is not taken as Claude Code")
        #expect(!SignedID.file("/bin/sleep", SignedID.claudeCode), "an Apple binary passed as Claude Code")
        #expect(!SignedID.file(real, "signed:EQHXZ8M8AV:com.anthropic.claude-code"), "another team passed")
        #expect(!SignedID.file(real, "signed:Q6L2SF6YDW:com.anthropic.other"), "another identifier passed")
    }

    @Test func aRunningProcessIsJudgedByItsRunningCode() {
        #expect(!SignedID.running(getpid(), SignedID.claudeCode), "the test runner passed as Claude Code")
    }
}
