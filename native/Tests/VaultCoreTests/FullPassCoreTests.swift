import Foundation
import Testing
@testable import VaultCore

/// Pass step 3 (docs/specs/pass-step3-note.md): the agent a full pass binds to, the rule changes it covers, and the
/// journal its summary and Undo read.
@Suite struct FullPassRootTests {
    func p(_ pid: pid_t, _ path: String) -> ProcInfo { ProcInfo(pid: pid, ppid: pid - 1, path: path, args: []) }

    @Test func theAgentAboveTheShellsIsTheRoot() {
        let chain = [p(50, "/bin/zsh"), p(40, "/Users/you/.local/share/claude/versions/2.4.1/claude"), p(30, "/bin/zsh"),
                     p(20, "/usr/bin/login"), p(10, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")]
        #expect(FullPass.root(above: chain) == .agent(chain[1]))
    }

    static let own = "/usr/local/libexec/hushporter/hushporter"

    @Test func ourOwnBinaryAndEnvAreSkipped() {
        let chain = [p(60, "/usr/bin/env"), p(50, Self.own), p(40, "/opt/homebrew/bin/codex")]
        #expect(FullPass.root(above: chain, own: Self.own) == .agent(chain[2]))
    }

    @Test func anotherProgramNamedHushporterIsNotSkipped() {
        // An agent's own script called hushporter is the agent's tree, not ours: it becomes the root, and the pass binds
        // to it rather than to something wider above it.
        let fake = p(50, "/Users/you/project/bin/hushporter")
        let chain = [p(60, "/bin/zsh"), fake, p(40, "/opt/homebrew/bin/codex")]
        #expect(FullPass.root(above: chain, own: Self.own) == .agent(fake))
        // Not knowing our own path skips nothing by name.
        #expect(FullPass.root(above: [p(50, Self.own), p(40, "/opt/homebrew/bin/codex")], own: nil) == .agent(p(50, Self.own)))
    }

    @Test func aPersonAtATerminalIsTooWide() {
        let chain = [p(30, "/bin/zsh"), p(20, "/usr/bin/login"), p(10, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")]
        guard case .tooWide = FullPass.root(above: chain) else { Issue.record("a terminal became the root"); return }
    }

    @Test(arguments: ["/opt/homebrew/bin/tmux", "/usr/bin/screen", "/usr/sbin/sshd", "/sbin/launchd",
                      "/Applications/iTerm.app/Contents/MacOS/iTerm2", "/Applications/Ghostty.app/Contents/MacOS/ghostty",
                      "/Applications/Warp.app/Contents/MacOS/stable"])
    func multiplexersTerminalsAndTheSystemAreTooWide(path: String) {
        guard case .tooWide = FullPass.root(above: [p(30, "/bin/bash"), p(20, path)]) else { Issue.record("\(path) became the root"); return }
    }

    @Test func pidOneIsTooWideAndAnEmptyChainHasNoRoot() {
        guard case .tooWide = FullPass.root(above: [p(1, "/somewhere/else")]) else { Issue.record("pid 1"); return }
        #expect(FullPass.root(above: [p(9, "/bin/zsh")]) == FullPass.Root.none)
        #expect(FullPass.root(above: []) == FullPass.Root.none)
    }

    @Test func theRootIsHeldOnlyWithItsStartTime() {
        let root = FullPass.RootID(pid: 40, start: 1_000, name: "claude")
        #expect(FullPass.holds(root, chain: [(50, 2_000), (40, 1_000), (30, 500)]))
        #expect(!FullPass.holds(root, chain: [(50, 2_000), (40, 1_500)]))    // the pid was reused
        #expect(!FullPass.holds(root, chain: [(50, 2_000), (40, nil)]))      // start time unreadable
        #expect(!FullPass.holds(root, chain: [(51, 2_000), (39, 1_000)]))    // a sibling tree
    }
}

@Suite struct FullPassClassifyTests {
    func before(hosts: [String] = ["api.github.com"]) -> KeyRule {
        var r = KeyRule(mode: .automatic, programs: ["/opt/homebrew/bin/gh"])
        r.hosts = hosts
        r.gate = GateRule(); r.gate!.methods = ["GET", "POST"]; r.gate!.pathPrefixes = ["/repos"]
        r.envAllow = ["GH_HOST"]
        r.subcommands = ["/opt/homebrew/bin/gh": [["api"], ["repo", "view"]]]
        r.gate!.expiresAt = Date(timeIntervalSince1970: 2_000_000_000)
        return r
    }
    func v(_ args: [String], existing: Bool = true, rule: KeyRule? = nil) -> FullPass.Verdict {
        FullPass.classify(["K"] + args, before: existing ? (rule ?? before()) : nil, existing: existing)
    }
    func widens(_ x: FullPass.Verdict) -> Bool { if case .widen = x { return true }; return false }
    func asks(_ x: FullPass.Verdict) -> Bool { if case .asks = x { return true }; return false }

    @Test func narrowingAndTheListedSettingsAreCovered() {
        for a in [["ask"], ["automatic"], ["approve", "on"], ["approve", "off"], ["unbind", "gh"], ["placeholder-prefix", "ghp_"],
                  ["scope", "rate", "5"], ["scope", "hours", "09-18"], ["scope", "quota", "100"], ["drop-header", "X-A"],
                  ["hosts", "api.github.com"], ["scope", "methods", "GET"], ["scope", "paths", "/repos/me"],
                  ["env-allow"], ["subcommands", "/opt/homebrew/bin/gh", "api graphql"], ["body-handles", "refuse"],
                  ["expires", "2030-01-01T00:00:00Z"], ["pg-temp-role", "reader"]] {
            #expect(v(a) == .covered, "\(a)")
        }
    }

    @Test func aNewHostWidensAnExistingKey() {
        #expect(v(["hosts", "api.github.com", "uploads.example.net"]) == .widen("uploads.example.net"))
        #expect(widens(v(["hosts"])))   // an empty list means any host
    }

    @Test func addingHostsToEmptyHostKeyWidensGateReach() {
        // HIGH-06: an empty host list prevents gate swap; adding hosts widens gate reach.
        #expect(v(["hosts", "api.github.com"], rule: before(hosts: [])) == .widen("api.github.com"))
    }

    @Test func widerScopesWiden() {
        for a in [["scope", "methods", "GET,DELETE"], ["scope", "paths", "/user"], ["env-allow", "GH_HOST", "GH_TOKEN_EXTRA"],
                  ["subcommands", "/opt/homebrew/bin/gh", "clear"], ["subcommands", "/opt/homebrew/bin/gh", "auth"],
                  ["expires", "never"], ["expires", "2040-01-01T00:00:00Z"]] {
            #expect(widens(v(a)), "\(a)")
        }
    }

    @Test func howAndWhereAKeyIsSentWidensAnExistingKey() {
        for a in [["header", "X-Api-Key"], ["query", "key"], ["format", "token {value}"], ["add-header", "X-A", "v"], ["env", "GH_TOKEN"],
                  ["base-env", "GH_BASE"], ["body-handles", "pass"], ["sign", "hmac-sha256"], ["sign", "sigv4", "AKIA0000"],
                  ["mint", "github_app", "https://api.github.com/x", "1"], ["postgres", "db.example.com", "app"]] {
            #expect(widens(v(a)), "\(a)")
            #expect(v(a, existing: false) == .covered, "new key: \(a)")
        }
    }

    @Test func pullingAStoredSecretAlwaysAsksEvenForANewKey() {
        for a in [["bitwarden", "item-1"], ["item", "i", "f"], ["login", "https://bank.example", "me"],
                  ["add-header", "X-A", "{key:OTHER}"], ["format", "Bearer {key:OTHER}{value}"], ["sign", "jwt-hs256", #"{"k":"{key:OTHER}"}"#]] {
            #expect(asks(v(a)), "\(a)")
            #expect(asks(v(a, existing: false)), "new key: \(a)")
        }
        // Its own name in a template is no other key.
        #expect(v(["add-header", "X-A", "{key:K}"], existing: false) == .covered)
    }

    @Test func theMarkTheGateHookAndUnknownRulesAsk() {
        #expect(asks(v(["always-ask", "on"])))
        #expect(asks(FullPass.classify(["gate", "notify", "/bin/x"], before: nil, existing: false)))
        #expect(asks(v(["some-new-rule", "x"])))
        #expect(asks(v([])))
    }

    @Test func everythingOnAnAlwaysAskKeyAsks() {
        var r = before(); r.mode = .ask; r.alwaysAsk = true
        #expect(asks(v(["ask"], rule: r)))
        #expect(asks(v(["scope", "rate", "1"], rule: r)))
    }
}

@Suite struct FullPassJournalTests {
    func rule(_ hosts: [String]) -> KeyRule { var r = KeyRule(mode: .automatic); r.hosts = hosts; r.added = Date(timeIntervalSince1970: 0); return r }
    func entry(_ seq: Int, _ kind: FullPassJournal.Entry.Kind, _ key: String, before: KeyRule?, hadValue: Bool, tomb: Bool,
               pass: String = "0123456789abcdef") -> FullPassJournal.Entry {
        .init(seq: seq, pass: pass, kind: kind, key: key, what: "\(kind)", ruleBefore: before, hadValue: hadValue,
              tombstone: tomb ? FullPassJournal.tombstone(pass: pass, seq: seq) : nil, byPerson: false)
    }

    @Test func theInstallCheckKnowsTheJournalAndTombstonesAndNeverBacksThemUp() {
        let t = FullPassJournal.tombstone(pass: "0123456789abcdef", seq: 3)
        #expect(VaultItems.unknown(in: [FullPassJournal.account, t, "_pass.x"]) == ["_pass.x"])
        #expect(VaultItems.isBackedUp(FullPassJournal.account) == false && VaultItems.isBackedUp(t) == false)
    }

    @Test func tombstonesAreReservedNames() {
        let t = FullPassJournal.tombstone(pass: "0123456789abcdef", seq: 3)
        #expect(t == "_pass.t.0123456789abcdef.3")
        #expect(!KeyName.isValid(t) && !KeyName.isValid(FullPassJournal.account))
    }

    @Test func undoPutsEachKeyBackAsItWasBeforeItsFirstChange() throws {
        var j = FullPassJournal(pass: "0123456789abcdef", agent: "claude", started: Date(timeIntervalSince1970: 0))
        j.entries = [
            entry(1, .rule, "OLD", before: rule(["a.example"]), hadValue: true, tomb: false),
            entry(2, .replaced, "OLD", before: rule(["a.example", "b.example"]), hadValue: true, tomb: true),
            entry(3, .rule, "OLD", before: rule(["b.example"]), hadValue: true, tomb: false),
            entry(4, .added, "NEW", before: nil, hadValue: false, tomb: false),
            entry(5, .rule, "NEW", before: rule([]), hadValue: true, tomb: false),
            entry(6, .forgot, "GONE", before: rule(["c.example"]), hadValue: true, tomb: true),
        ]
        let steps = try j.undoSteps()
        #expect(steps.count == 3)
        #expect(steps.contains(.init(key: "OLD", rule: rule(["a.example"]), value: .restore(from: "_pass.t.0123456789abcdef.2"))))
        #expect(steps.contains(.init(key: "NEW", rule: nil, value: .delete)))
        #expect(steps.contains(.init(key: "GONE", rule: rule(["c.example"]), value: .restore(from: "_pass.t.0123456789abcdef.6"))))
    }

    @Test func aRuleOnlyChangeLeavesTheValueAlone() throws {
        var j = FullPassJournal(pass: "0123456789abcdef", agent: "claude", started: Date())
        j.entries = [entry(1, .rule, "K", before: rule(["a.example"]), hadValue: true, tomb: false)]
        #expect(try j.undoSteps() == [.init(key: "K", rule: rule(["a.example"]), value: .keep)])
    }

    @Test func undoRefusesAnEntryOrTombstoneOfAnotherPass() {
        var j = FullPassJournal(pass: "0123456789abcdef", agent: "claude", started: Date())
        j.entries = [entry(1, .replaced, "K", before: rule([]), hadValue: true, tomb: true, pass: "fedcba9876543210")]
        #expect(throws: FullPassJournal.Mismatch.self) { try j.undoSteps() }
        var k = FullPassJournal(pass: "0123456789abcdef", agent: "claude", started: Date())
        var e = entry(1, .replaced, "K", before: rule([]), hadValue: true, tomb: true)
        e.tombstone = FullPassJournal.tombstone(pass: "fedcba9876543210", seq: 1)
        k.entries = [e]
        #expect(throws: FullPassJournal.Mismatch.self) { try k.undoSteps() }
    }

    @Test func theJournalRoundTrips() throws {
        var j = FullPassJournal(pass: "0123456789abcdef", agent: "claude", started: Date(timeIntervalSince1970: 100))
        j.entries = [entry(1, .forgot, "K", before: rule(["a.example"]), hadValue: true, tomb: true)]
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        #expect(try dec.decode(FullPassJournal.self, from: enc.encode(j)) == j)
    }
}
