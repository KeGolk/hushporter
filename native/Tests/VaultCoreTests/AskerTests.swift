import Darwin
import Testing
@testable import VaultCore

@Test func realSudoSshGitAreTrusted() {
    #expect(Asker.judge(path: "/usr/bin/sudo") == .sudo)
    #expect(Asker.judge(path: "/usr/bin/ssh") == .ssh("ssh"))
    #expect(Asker.judge(path: "/Library/Developer/CommandLineTools/usr/libexec/git-core/git-remote-https") == .git("git-remote-https"))
    #expect(Asker.judge(path: "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core/git") == .git("git"))
}

@Test func lookalikesAreRefused() {
    for p in ["/tmp/sudo", "/opt/homebrew/bin/ssh", "/usr/local/bin/sudo", "/opt/homebrew/libexec/git-core/git-remote-https",
              "/usr/bin/python3", "/bin/sh", "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core/git-credential-osxkeychain"] {
        #expect(Asker.judge(path: p) == .refused(p))
    }
}

@Test func promptKinds() {
    #expect(PromptKind.of("Password:") == .secret)
    #expect(PromptKind.of("Enter passphrase for key '/Users/x/.ssh/id_ed25519': ") == .secret)
    #expect(PromptKind.of("Username for 'https://github.com': ") == .visible)
    #expect(PromptKind.of("Are you sure you want to continue connecting (yes/no/[fingerprint])? ") == .visible)
}

@Test func claudeCommandFromShellArgs() {
    let shell = "/bin/zsh -c source /Users/x/.claude/shell-snapshots/s.sh 2>/dev/null || true && eval 'sudo -k; sudo true && echo '\\''ok'\\''' < /dev/null && pwd -P >| /var/t/cwd"
    #expect(ClaudeCommand.extract(shell) == "sudo -k; sudo true && echo 'ok'")
    #expect(ClaudeCommand.extract("/bin/zsh -c ls") == nil)
}

@Test func claudeCommandNeedsClaudeParent() {
    let shell = ProcInfo(pid: 10, ppid: 9, path: "/bin/zsh", args: ["/bin/zsh", "-c", "x && eval 'make' < /dev/null"])
    let claude = ProcInfo(pid: 9, ppid: 1, path: "/Users/x/Library/Application Support/Claude/claude-code/2.1/claude.app/Contents/MacOS/claude", args: [])
    let sudo = ProcInfo(pid: 11, ppid: 10, path: "/usr/bin/sudo", args: ["sudo", "make"])
    #expect(ClaudeCommand.find(in: [sudo, shell, claude]) == "make")
    #expect(ClaudeCommand.find(in: [sudo, shell]) == nil)
}

@Test func rootProcessArgsReadable() {
    // launchd runs as root: the kernel hides its argv from us, the /bin/ps fallback must not.
    #expect(Proc.kernelArgs(1).isEmpty)
    #expect(Proc.args(1).first?.hasSuffix("launchd") == true)
    #expect(Proc.realPath(1) == "/sbin/launchd")
}

@Test func askerIsTheRealParent() {
    // The test runner's own parent: read, and started before us.
    let p = Proc.asker()
    #expect(p?.pid == getppid())
    #expect(p?.path.isEmpty == false)
    #expect(Proc.startTime(getppid())! <= Proc.startTime(getpid())!)
}

@Test func aReusedParentPidIsRefused() {
    // Same parent throughout: accepted.
    #expect(Proc.sameProcess(parentBefore: 100, parentAfter: 100, selfStart: 200))
    // The pid now names a process that started after us: it cannot be our parent.
    #expect(!Proc.sameProcess(parentBefore: 300, parentAfter: 300, selfStart: 200))
    // The parent changed or went away while its path and argv were read.
    #expect(!Proc.sameProcess(parentBefore: 100, parentAfter: 150, selfStart: 200))
    #expect(!Proc.sameProcess(parentBefore: 100, parentAfter: nil, selfStart: 200))
}
