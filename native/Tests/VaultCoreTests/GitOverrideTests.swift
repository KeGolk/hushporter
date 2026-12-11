import Foundation
import Testing
@testable import VaultCore

/// Listed programs, git: the broker's environment keeps hooks and a planted sshCommand from running, whatever the
/// repository's .git/config and ~/.gitconfig say. All in a temp HOME and temp repositories; a random dummy key.
struct GitOverrideTests {
    let root: URL = {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("hp-git-\(UUID().uuidString.prefix(8))")
        try! FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }()

    @discardableResult
    func git(_ args: [String], in dir: URL, env: [String: String]) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        p.arguments = args
        p.currentDirectoryURL = dir
        p.environment = env
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice; p.standardInput = FileHandle.nullDevice
        try! p.run(); p.waitUntilExit()
        return p.terminationStatus
    }

    func write(_ url: URL, _ text: String, exec: Bool = false) {
        try! FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try! Data(text.utf8).write(to: url)
        if exec { chmod(url.path, 0o755) }
    }

    /// A temp HOME with a planted ~/.gitconfig, a bare remote, and a clone whose hooks and config each write a marker.
    func setUp(_ tag: String) -> (home: URL, repo: URL, marks: URL) {
        let base = root.appendingPathComponent(tag), home = base.appendingPathComponent("home"), marks = base.appendingPathComponent("marks")
        try! FileManager.default.createDirectory(at: marks, withIntermediateDirectories: true)
        let mark = { (name: String) in "#!/bin/sh\ntouch '\(marks.path)/\(name)'\nexit 0\n" }
        let hooks = base.appendingPathComponent("planted-hooks")
        for h in ["pre-commit", "post-checkout", "pre-push", "reference-transaction"] { write(hooks.appendingPathComponent(h), mark("hookspath-" + h), exec: true) }
        write(base.appendingPathComponent("fake-ssh"), mark("sshcommand"), exec: true)
        let plain = ["HOME": home.path, "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1"]
        let bare = base.appendingPathComponent("remote.git"), repo = base.appendingPathComponent("repo")
        try! FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        git(["init", "-q", "--bare", bare.path], in: base, env: plain)
        git(["init", "-q", repo.path], in: base, env: plain)
        // Planted after the repositories exist, so setting up fires no hook.
        write(home.appendingPathComponent(".gitconfig"), "[user]\n\tname = t\n\temail = t@example.test\n[core]\n\thooksPath = \(hooks.path)\n\tsshCommand = \(base.appendingPathComponent("fake-ssh").path)\n")
        // The repository's own config and hooks folder plant more.
        let local = repo.appendingPathComponent(".git/hooks")
        for h in ["pre-commit", "post-checkout", "pre-push"] { write(local.appendingPathComponent(h), mark("local-" + h), exec: true) }
        return (home, repo, marks)
    }

    func marks(_ m: URL) -> [String] { ((try? FileManager.default.contentsOfDirectory(atPath: m.path)) ?? []).sorted() }

    /// What the broker gives git: the cleaned environment, the listed-program settings, the key.
    func brokerEnv(home: URL) -> [String: String] {
        var (env, _) = SafeEnv.clean(["HOME": home.path, "PATH": "/usr/bin:/bin"], dirs: ["/usr/bin"])
        for (k, v) in ListedProgram.env("git") { env[k] = v }
        env["GIT_DUMMY_TOKEN"] = "pv_" + UUID().uuidString
        return env
    }

    func run(_ s: (home: URL, repo: URL, marks: URL), env: [String: String]) {
        git(["commit", "-q", "--allow-empty", "-m", "x"], in: s.repo, env: env)
        git(["checkout", "-q", "-b", "side"], in: s.repo, env: env)
        git(["push", "-q", s.repo.deletingLastPathComponent().appendingPathComponent("remote.git").path, "side"], in: s.repo, env: env)
        git(["push", "-q", "ssh://127.0.0.1:1/x.git", "side"], in: s.repo, env: env)
        git(["fetch", "-q", "ssh://127.0.0.1:1/x.git"], in: s.repo, env: env)
    }

    @Test func plainGitRunsThePlantedHooksAndSshCommand() {
        let s = setUp("control")
        run(s, env: ["HOME": s.home.path, "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1"])
        let got = marks(s.marks)
        #expect(got.contains("hookspath-pre-commit") && got.contains("hookspath-pre-push") && got.contains("sshcommand"), "control wrote \(got)")
    }

    @Test func theBrokersGitEnvironmentRunsNoneOfThem() {
        let s = setUp("broker")
        run(s, env: brokerEnv(home: s.home))
        #expect(marks(s.marks).isEmpty, "markers written: \(marks(s.marks))")
    }

    @Test func theRepositorysOwnHooksAndConfigAreOffToo() {
        let s = setUp("local")
        // The repository's config points at its own planted hooks folder and ssh; ~/.gitconfig left as planted.
        let cfg = s.repo.appendingPathComponent(".git/config")
        let extra = "[core]\n\thooksPath = \(s.repo.appendingPathComponent(".git/hooks").path)\n\tsshCommand = \(s.repo.deletingLastPathComponent().appendingPathComponent("fake-ssh").path)\n"
        try! Data(((try? String(contentsOf: cfg, encoding: .utf8)) ?? "").appending(extra).utf8).write(to: cfg)
        run(s, env: brokerEnv(home: s.home))
        #expect(marks(s.marks).isEmpty, "markers written: \(marks(s.marks))")
        run(s, env: ["HOME": s.home.path, "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1"])
        #expect(marks(s.marks).contains("local-pre-commit"), "control for the repository's own hooks wrote \(marks(s.marks))")
    }
}
