import Foundation
import Testing
@testable import VaultCore

/// Step 3 (2026-10-29): Claude Code, at ~/.local/share/claude/versions/2.1.309, passed the code-runner check because
/// its name is only a version and nothing is left once the version is stripped. It runs any command it is given, as
/// any agent CLI does, so none of them gets a key; Claude Code's own Anthropic key goes through `hushporter claude`.
struct AgentRunnerTests {
    @Test(arguments: ["/Users/x/.local/share/claude/versions/2.1.309", "/opt/x/1.2", "/opt/x/3"])
    func aNameThatIsOnlyAVersionIsRefused(path: String) {
        #expect(Program.refusal(path) != nil, "\(path) passed")
    }

    @Test(arguments: ["/opt/homebrew/bin/claude", "/usr/local/bin/codex", "/opt/homebrew/bin/gemini", "/usr/local/bin/aider",
                      "/usr/local/bin/cursor-agent", "/opt/homebrew/bin/opencode", "/usr/local/bin/goose"])
    func agentCLIsAreCodeRunners(path: String) {
        #expect(Program.refusal(path) != nil, "\(path) passed")
    }

    @Test func claudeCodeIsToldWhereItsKeyGoes() throws {
        let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/share/claude/versions").path
        let real = (try? FileManager.default.contentsOfDirectory(atPath: dir).filter({ $0.range(of: #"^[0-9][0-9.]*$"#, options: .regularExpression) != nil }).sorted(by: { $0.compare($1, options: .numeric) == .orderedAscending }).last).map { ("\(dir)/\($0)" as NSString).resolvingSymlinksInPath } ?? "/opt/homebrew/bin/claude"
        let why = try #require(Program.refusal(real))
        #expect(why.contains("hushporter claude"), "\(why)")
    }

    @Test func ordinaryToolsStillRun() {
        for p in ["/usr/bin/curl", "/opt/homebrew/bin/terraform", "/usr/local/bin/deploytool", "/opt/homebrew/bin/gh"] { #expect(Program.refusal(p) == nil, "\(p)") }
    }
}

/// X4 (SPEC 7.8): every bound program's environment is built, not filtered: the SPEC set from the caller, PATH set by
/// us, what the key's rule allows, and nothing else. A filter let GIT_EDITOR, EDITOR, PAGER and BROWSER reach it.
struct BuiltEnvTests {
    @Test func aProgramOutsideTheListedSixGetsOnlyTheSPECSet() {
        let caller = ["HOME": "/Users/x", "USER": "x", "LOGNAME": "x", "LANG": "en_US.UTF-8", "LC_CTYPE": "UTF-8", "TERM": "xterm", "TMPDIR": "/tmp/",
                      "TZ": "UTC", "GIT_EDITOR": "x", "EDITOR": "x", "PAGER": "x", "BROWSER": "x", "LD_PRELOAD": "x", "HTTPS_PROXY": "x",
                      "X_API_BASE_URL": "x", "SHELL": "/bin/zsh", "DEPLOY_REGION": "eu", "PATH": "/tmp/evil:/usr/bin"]
        let (env, _) = SafeEnv.built(caller, name: "deploytool", dirs: ["/usr/local/bin"], allow: ["DEPLOY_REGION"])
        #expect(Set(env.keys) == ["HOME", "USER", "LOGNAME", "LANG", "LC_CTYPE", "TERM", "TMPDIR", "TZ", "DEPLOY_REGION", "PATH"], "\(env.keys.sorted())")
        #expect(env["PATH"]?.hasPrefix("/usr/bin:/bin:/usr/sbin:/sbin") == true)
    }
}

/// One release (0.4.59): a key already bound to Claude Code keeps running, with a warning, so an unattended caller
/// (sitebot's bot-web) can move to `hushporter claude` before the refusal starts; a new binding is refused now.
struct ClaudeBindingGraceTests {
    var claude: String {
        let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/share/claude/versions").path
        return (try? FileManager.default.contentsOfDirectory(atPath: dir).filter({ $0.range(of: #"^[0-9][0-9.]*$"#, options: .regularExpression) != nil }).sorted(by: { $0.compare($1, options: .numeric) == .orderedAscending }).last).map { ("\(dir)/\($0)" as NSString).resolvingSymlinksInPath } ?? "/opt/homebrew/bin/claude"
    }

    @Test func anExistingBindingRunsAndANewOneIsRefused() {
        var p = Policy()
        p.keys["ANTHROPIC_API_KEY"] = KeyRule(mode: .automatic, programs: [claude])
        #expect(Program.isClaudeCode(claude))
        if case .refuse(let why) = p.decide(key: "ANTHROPIC_API_KEY", program: claude, args: ["-p", "x"]) { Issue.record("the existing binding was refused: \(why)") }
        p.keys["OTHER"] = KeyRule(mode: .automatic, programs: ["/usr/bin/curl"])
        guard case .refuse(let why) = p.decide(key: "OTHER", program: claude, args: ["-p", "x"]) else { Issue.record("a new Claude Code binding was not refused"); return }
        #expect(why.contains("hushporter claude"))
    }

    @Test func theGraceIsForClaudeCodeOnly() {
        var p = Policy()
        p.keys["K"] = KeyRule(mode: .automatic, programs: ["/usr/local/bin/codex", "/opt/x/1.2"])
        for prog in ["/usr/local/bin/codex", "/opt/x/1.2"] {
            if case .refuse = p.decide(key: "K", program: prog, args: []) {} else { Issue.record("\(prog) ran on its old binding") }
        }
    }
}
