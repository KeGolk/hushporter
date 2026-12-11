import Foundation

/// Who is asking for a password, judged from the kernel's real executable path only.
public enum Asker: Equatable, Sendable {
    case sudo
    case ssh(String)   // the tool: ssh, ssh-add, scp, sftp
    case git(String)   // git, git-remote-http, git-remote-https
    case refused(String)

    /// Root-owned, SIP or admin-only locations. Homebrew paths are user-writable, so a script could plant a
    /// binary there that passes a name check: those are refused on purpose.
    static let gitDirs = [
        "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core/",
        "/Applications/Xcode.app/Contents/Developer/usr/bin/",
        "/Library/Developer/CommandLineTools/usr/libexec/git-core/",
        "/Library/Developer/CommandLineTools/usr/bin/",
    ]

    public static func judge(path: String) -> Asker {
        switch path {
        case "/usr/bin/sudo": return .sudo
        case "/usr/bin/ssh", "/usr/bin/ssh-add", "/usr/bin/scp", "/usr/bin/sftp":
            return .ssh((path as NSString).lastPathComponent)
        default: break
        }
        let name = (path as NSString).lastPathComponent
        if ["git", "git-remote-http", "git-remote-https"].contains(name),
           gitDirs.contains(where: { path == $0 + name }) {
            return .git(name)
        }
        return .refused(path)
    }

    public var title: String {
        switch self {
        case .sudo: return "Allow Claude to run this as administrator?"
        case .ssh: return "Allow Claude to connect with ssh?"
        case .git: return "Allow Claude to sign in to git?"
        case .refused: return "Refused"
        }
    }

    public var label: String {
        switch self {
        case .sudo: return "sudo, verified by macOS"
        case .ssh(let t): return "\(t), verified by macOS"
        case .git(let t): return "\(t), verified by macOS"
        case .refused(let p): return p
        }
    }
}

/// What a prompt wants: a hidden secret, or a visible answer (git's username, ssh's yes/no host question).
public enum PromptKind: Equatable, Sendable {
    case secret, visible

    public static func of(_ prompt: String) -> PromptKind {
        let p = prompt.lowercased()
        if p.hasPrefix("username for") || p.contains("(yes/no") || p.contains("[fingerprint]") { return .visible }
        return .secret
    }
}

public enum ClaudeCommand {
    /// The command Claude ran, from the Bash tool shell's own argv (`zsh -c "... eval '<command>' < /dev/null ..."`).
    /// The shell is the ancestor whose parent is the claude binary. Display only.
    public static func find(in chain: [ProcInfo]) -> String? {
        for (i, p) in chain.enumerated() {
            guard i + 1 < chain.count, isClaude(chain[i + 1].path) else { continue }
            return extract(p.args.joined(separator: " "))
        }
        return nil
    }

    public static func isClaude(_ path: String) -> Bool {
        let name = (path as NSString).lastPathComponent
        return name == "claude" || path.hasSuffix("/MacOS/claude")
    }

    public static func extract(_ shellArgs: String) -> String? {
        guard let start = shellArgs.range(of: " eval '") else { return nil }
        var rest = String(shellArgs[start.upperBound...])
        if let end = rest.range(of: "' < /dev/null", options: .backwards) ?? rest.range(of: "' &&", options: .backwards) {
            rest = String(rest[..<end.lowerBound])
        } else if rest.hasSuffix("'") {
            rest.removeLast()
        }
        return rest.replacingOccurrences(of: "'\\''", with: "'").trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
