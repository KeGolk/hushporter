import Foundation
import VaultCore

/// `agents connect [--dry-run] [--undo]` (M15): points every installed agent at hushporter-mcp. Each changed file
/// keeps a `.hushporter-backup` of what it was; --undo removes only the hushporter entry. Claude Code is set up with
/// its own `claude mcp add --scope user`, so its large state file is never edited here. No value is involved.
enum AgentsCommand {
    static let usage = "usage: hushporter agents connect [--dry-run] [--undo]"

    static func run(_ a: [String]) -> Never {
        guard a.first == "connect", a.dropFirst().allSatisfy({ ["--dry-run", "--undo"].contains($0) }) else { fail(usage, code: 64) }
        let dry = a.contains("--dry-run"), undo = a.contains("--undo")
        var home = FileManager.default.homeDirectoryForCurrentUser
        let server = (Handover.installed as NSString).deletingLastPathComponent + "/hushporter-mcp"
        var test = false
        #if DEBUG
        // Tests: a temp HOME; Claude Code's own CLI is never run.
        if let h = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_HOME"] { home = URL(fileURLWithPath: h); test = true }
        #endif
        if !undo, !test, !FileManager.default.isExecutableFile(atPath: server) {
            print("note: \(server) is not installed yet; run ./install.sh, or the agents will not find it")
        }
        var failed = false
        for s in AgentConnect.plan(home: home, server: server) {
            let where_ = (s.path.path as NSString).abbreviatingWithTildeInPath
            switch (s.state, undo) {
            case (.notInstalled, _): print("\(s.agent.name): not installed")
            case (.byHand(let snippet), false): print("\(s.agent.name): \(where_) needs a manual edit. Add this entry:\n\(snippet)")
            case (.byHand, true): print("\(s.agent.name): \(where_) needs a manual edit. Remove the hushporter entry by hand if you added one")
            case (.connected, false): print("\(s.agent.name): already connected (\(where_))")
            case (.willAdd, false):
                if dry { print("\(s.agent.name): would add hushporter to \(where_)"); continue }
                do {
                    switch try AgentConnect.add(s, server: server) {
                    case .added: print("\(s.agent.name): connected (\(where_))")
                    case .unchanged: print("\(s.agent.name): already connected (\(where_))")
                    case .byHand(let snippet): print("\(s.agent.name): \(where_) needs a manual edit. Add this entry:\n\(snippet)")
                    }
                }
                catch { print("\(s.agent.name): could not write \(where_): \(error.localizedDescription)"); failed = true }
            case (_, true):
                if dry { print("\(s.agent.name): would remove hushporter from \(where_)"); continue }
                do { print(try AgentConnect.remove(s) ? "\(s.agent.name): removed hushporter from \(where_)" : "\(s.agent.name): nothing to remove") }
                catch { print("\(s.agent.name): could not write \(where_): \(error.localizedDescription)"); failed = true }
            }
        }
        if !test { failed = !claudeCode(server: server, dry: dry, undo: undo) || failed }
        print(undo ? "done. Restart the agents that were running." : "done. Restart the agents that were running; then `hushporter doctor agents` checks them.")
        exit(failed ? 1 : 0)
    }

    /// Claude Code's user-scope MCP server, through its own CLI.
    static func claudeCode(server: String, dry: Bool, undo: Bool) -> Bool {
        let claude = ["/opt/homebrew/bin/claude", "/usr/local/bin/claude", NSHomeDirectory() + "/.local/bin/claude", NSHomeDirectory() + "/.claude/local/claude"]
            .first { FileManager.default.isExecutableFile(atPath: $0) }
        guard let claude else { print("Claude Code: not installed"); return true }
        let has = quiet(claude, ["mcp", "get", "hushporter"]) == 0
        switch (has, undo) {
        case (true, false): print("Claude Code: already connected"); return true
        case (false, true): print("Claude Code: nothing to remove"); return true
        case (false, false):
            if dry { print("Claude Code: would run claude mcp add --scope user hushporter -- \(server)"); return true }
            let ok = quiet(claude, ["mcp", "add", "--scope", "user", "hushporter", "--", server]) == 0
            print(ok ? "Claude Code: connected (undo: hushporter agents connect --undo)" : "Claude Code: claude mcp add failed"); return ok
        case (true, true):
            if dry { print("Claude Code: would run claude mcp remove --scope user hushporter"); return true }
            let ok = quiet(claude, ["mcp", "remove", "--scope", "user", "hushporter"]) == 0
            print(ok ? "Claude Code: removed" : "Claude Code: claude mcp remove failed"); return ok
        }
    }

    static func quiet(_ exe: String, _ args: [String]) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe); p.arguments = args
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice; p.standardInput = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return -1 }
        p.waitUntilExit()
        return p.terminationStatus
    }
}
