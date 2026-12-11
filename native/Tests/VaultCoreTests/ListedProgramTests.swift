import Foundation
import Testing
@testable import VaultCore

/// Ivan's choice (2026-10-29): psql, mysql, sqlite3, git, gh and aws get a key only for the subcommands its rule lists,
/// and never in a form that runs a shell, overrides configuration or waits for typed input.
struct ListedProgramTests {
    func policy(_ program: String, _ list: [[String]]?) -> Policy {
        var p = Policy()
        var r = KeyRule(mode: .automatic, programs: [program])
        r.subcommands = list.map { [(program as NSString).lastPathComponent: $0] }
        p.keys["K"] = r
        return p
    }
    func refused(_ d: Policy.Decision) -> Bool { if case .refuse = d { return true }; return false }

    @Test(arguments: ["/usr/bin/git", "/opt/homebrew/bin/gh", "/opt/homebrew/bin/aws", "/opt/homebrew/bin/psql", "/usr/local/bin/mysql", "/usr/bin/sqlite3"])
    func aBindingWithoutAListIsRefusedAndSaysHow(program: String) {
        let name = (program as NSString).lastPathComponent
        guard case .refuse(let why) = policy(program, nil).decide(key: "K", program: program, args: ["anything"]) else {
            Issue.record("\(name) ran with no subcommand list"); return
        }
        #expect(why.contains("hushporter rule K subcommands \(name)"), "\(why)")
    }

    struct Case: Sendable, CustomStringConvertible {
        let program: String, list: [[String]], args: [String], allowed: Bool
        var description: String { "\((program as NSString).lastPathComponent) \(args.joined(separator: " "))" }
    }
    static let cases: [Case] = [
        // git: listed subcommands only; the config and program overrides that run a command are refused.
        Case(program: "/usr/bin/git", list: [["push"], ["fetch"]], args: ["push", "origin", "main"], allowed: true),
        Case(program: "/usr/bin/git", list: [["push"]], args: ["-c", "core.sshCommand=sh -c id", "push"], allowed: false),
        Case(program: "/usr/bin/git", list: [["push"]], args: ["push", "--receive-pack=sh -c id", "origin"], allowed: false),
        Case(program: "/usr/bin/git", list: [["push"]], args: ["push", "--exec", "sh", "origin"], allowed: false),
        Case(program: "/usr/bin/git", list: [["fetch"]], args: ["fetch", "--upload-pack=sh", "origin"], allowed: false),
        Case(program: "/usr/bin/git", list: [["push"]], args: ["push", "-c", "core.pager=sh"], allowed: false),
        Case(program: "/usr/bin/git", list: [["push"]], args: ["push", "--config-env=core.askpass=X"], allowed: false),
        Case(program: "/usr/bin/git", list: [["push"]], args: ["commit", "-m", "x"], allowed: false),
        // gh: no aliases or extensions, which run whatever they are set to.
        Case(program: "/opt/homebrew/bin/gh", list: [["api"]], args: ["api", "user"], allowed: true),
        Case(program: "/opt/homebrew/bin/gh", list: [["api"]], args: ["alias", "set", "x", "!sh"], allowed: false),
        Case(program: "/opt/homebrew/bin/gh", list: [["api"], ["alias"]], args: ["alias", "set", "x", "!sh"], allowed: false),
        Case(program: "/opt/homebrew/bin/gh", list: [["extension"]], args: ["extension", "exec", "x"], allowed: false),
        // aws: aliases can be shell commands (!cmd in ~/.aws/cli/alias); only real service commands.
        Case(program: "/opt/homebrew/bin/aws", list: [["s3", "ls"]], args: ["s3", "ls"], allowed: true),
        Case(program: "/opt/homebrew/bin/aws", list: [["s3", "ls"]], args: ["s3", "cp", "a", "b"], allowed: false),
        Case(program: "/opt/homebrew/bin/aws", list: [["configure"]], args: ["configure", "export-credentials"], allowed: false),
        // psql: only -c or -f, never interactive, and no \! or piping meta-command in what runs.
        Case(program: "/opt/homebrew/bin/psql", list: [["-c"]], args: ["-c", "select 1"], allowed: true),
        Case(program: "/opt/homebrew/bin/psql", list: [["-c"]], args: ["-c", "\\! id"], allowed: false),
        Case(program: "/opt/homebrew/bin/psql", list: [["-c"]], args: ["-c", "select 1 \\g |sh"], allowed: false),
        Case(program: "/opt/homebrew/bin/psql", list: [["-c"]], args: ["-c", "\\o |sh"], allowed: false),
        Case(program: "/opt/homebrew/bin/psql", list: [["-c"]], args: ["-c", "\\copy t to program 'sh'"], allowed: false),
        Case(program: "/opt/homebrew/bin/psql", list: [["-h"]], args: ["-h", "db.example.test"], allowed: false),
        Case(program: "/opt/homebrew/bin/psql", list: [["-c"]], args: ["-c", "select 1", "-f", "/tmp/x.sql"], allowed: false),
        // mysql: only -e, and no \! or system or pager.
        Case(program: "/usr/local/bin/mysql", list: [["-e"]], args: ["-e", "select 1"], allowed: true),
        Case(program: "/usr/local/bin/mysql", list: [["-e"]], args: ["-e", "system id"], allowed: false),
        Case(program: "/usr/local/bin/mysql", list: [["-e"]], args: ["-e", "\\! id"], allowed: false),
        Case(program: "/usr/local/bin/mysql", list: [["-e"]], args: ["-e", "select 1", "--pager=sh"], allowed: false),
        Case(program: "/usr/local/bin/mysql", list: [["-u"]], args: ["-u", "root"], allowed: false),
        // sqlite3: a database and SQL, no dot command that runs a program, never interactive.
        Case(program: "/usr/bin/sqlite3", list: [["app.db"]], args: ["app.db", "select 1"], allowed: true),
        Case(program: "/usr/bin/sqlite3", list: [["app.db"]], args: ["app.db", ".shell id"], allowed: false),
        Case(program: "/usr/bin/sqlite3", list: [["app.db"]], args: ["app.db", ".system id"], allowed: false),
        Case(program: "/usr/bin/sqlite3", list: [["app.db"]], args: ["app.db", "select 1; .once |sh"], allowed: false),
        Case(program: "/usr/bin/sqlite3", list: [["app.db"]], args: ["app.db"], allowed: false),
        Case(program: "/usr/bin/sqlite3", list: [["app.db"]], args: ["-cmd", ".shell id", "app.db", "select 1"], allowed: false),
    ]

    @Test(arguments: cases)
    func escapesAreRefusedAndListedUseRuns(c: Case) {
        let d = policy(c.program, c.list).decide(key: "K", program: c.program, args: c.args)
        #expect(refused(d) == !c.allowed, "\(c): \(d)")
    }

    @Test func configFilesTheAgentCanWriteAreNotRead() {
        #expect(ListedProgram.leadingArgs("mysql").first == "--no-defaults", "mysql would read ~/.my.cnf")
        #expect(ListedProgram.leadingArgs("sqlite3") == ["-safe", "-init", "/dev/null"])
        #expect(ListedProgram.env("psql")["PSQLRC"] == "/dev/null")
        #expect(ListedProgram.leadingArgs("curl").isEmpty && ListedProgram.leadingArgs("gh").isEmpty)
    }

    @Test func otherProgramsAreUnchanged() {
        let curl = "/usr/bin/curl"
        #expect(policy(curl, nil).decide(key: "K", program: curl, args: ["https://x.example.test"]) == .allow)
    }
}

/// Stand-in X2 (2026-11-21), as the Go reference's runner_test: an option before gh's command, a -- anywhere in gh, and
/// aws configure after a global option are refused; the ordinary forms still run.
@Test func ghAndAwsRefuseWhatHidesTheCommand() {
    for args in [["-h", "github.com", "auth", "token"], ["--repo", "o/r", "auth", "token"], ["repo", "clone", "o/r", "--", "-ux"],
                 ["gist", "clone", "x", "--", "-ux"], ["api", "/u", "--"]] {
        #expect(ListedProgram.refusal("gh", args) != nil, "gh \(args)")
    }
    for args in [["--region", "r", "configure", "list"], ["configure"], ["--output", "json", "configure", "get", "x"]] {
        #expect(ListedProgram.refusal("aws", args) != nil, "aws \(args)")
    }
    #expect(ListedProgram.refusal("gh", ["api", "/user"]) == nil)
    #expect(ListedProgram.refusal("gh", ["repo", "clone", "o/r"]) == nil)
    #expect(ListedProgram.refusal("aws", ["--region", "eu-west-1", "s3", "ls"]) == nil)
}
