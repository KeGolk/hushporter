import Foundation
import Security

/// A program named by who signed it, not by its file: `signed:TEAMID:IDENTIFIER`, such as
/// `signed:Q6L2SF6YDW:com.anthropic.claude-code`. Claude Code lives at a path named by its version
/// (~/.local/share/claude/versions/2.1.309), so a path or a file name stops matching at every update; the Developer ID
/// team and signing identifier stay. A process matches only while its running code validly carries that signature.
public enum SignedID: Sendable {
    /// Anthropic's Developer ID team and Claude Code's signing identifier (checked with codesign, 2026-10-29).
    public static let claudeCode = "signed:Q6L2SF6YDW:com.anthropic.claude-code"

    public static func parse(_ s: String) -> (team: String, identifier: String)? {
        let p = s.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard p.count == 3, p[0] == "signed", p[1].range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil,
              p[2].range(of: "^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$", options: .regularExpression) != nil else { return nil }
        return (p[1], p[2])
    }

    static func requirement(_ team: String, _ identifier: String) -> String {
        #"anchor apple generic and identifier ""# + identifier + #"" and certificate leaf[subject.OU] = ""# + team + #"""#
    }

    /// The running process `pid` is validly signed so (the kernel's view of the running code).
    public static func running(_ pid: pid_t, _ entry: String) -> Bool {
        guard let (team, id) = parse(entry) else { return false }
        return BrowserTrust.signed(pid, requirement(team, id))
    }

    /// The file at `path` is validly signed so, every resource checked.
    public static func file(_ path: String, _ entry: String) -> Bool {
        guard let (team, id) = parse(entry) else { return false }
        var code: SecStaticCode?
        var req: SecRequirement?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(requirement(team, id) as CFString, [], &req) == errSecSuccess, let req else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), req) == errSecSuccess
    }
}
