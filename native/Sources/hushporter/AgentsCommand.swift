import Foundation
import VaultCore

/// `agents connect [--dry-run] [--undo]` (M15): points every installed agent at hushporter-mcp. Each changed file
/// keeps a `.hushporter-backup` of what it was; --undo removes only the hushporter entry. Claude Code is set up with
/// its own `claude mcp add --scope user`, so its large state file is never edited here. No value is involved.
/// RT-13 (4d): it also adds Hushporter's pre-tool hooks to the agents that have them (Codex CLI, Cursor, Gemini CLI),
/// which run `agents hook AGENT pre|post`; `agents status` says which agents are guarded and which cannot be.
enum AgentsCommand {
    static let usage = "usage: hushporter agents connect [--dry-run] [--undo] | agents status | agents hook codex|cursor|gemini pre|post"

    static func run(_ a: [String]) -> Never {
        if a.first == "hook" { hook(Array(a.dropFirst())) }
        if a == ["status"] { status() }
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
        // The hooks run the installed helper: one that cannot answer them yet (an older install) would make Cursor block
        // every command, so they are added only once it answers.
        let helperAnswers = undo || dry || test || installedHelperAnswers()
        if !helperAnswers { print("Agent hooks: the installed helper does not answer them yet. Install this version (./install.sh), then run hushporter agents connect again") }
        for g in AgentGuard.Agent.allCases where helperAnswers { failed = !guardHooks(g, home: home, dry: dry, undo: undo) || failed }
        if !test { failed = !claudeCode(server: server, dry: dry, undo: undo) || failed }
        if !undo { for line in unguardedLines(home: home) { print(line) } }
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

    /// Hushporter's hooks in one agent's own hooks file.
    static func guardHooks(_ g: AgentGuard.Agent, home: URL, dry: Bool, undo: Bool) -> Bool {
        let file = (AgentHooks.location(g, home: home).file.path as NSString).abbreviatingWithTildeInPath
        let state = AgentHooks.state(g, home: home)
        if state == .notInstalled { return true }
        if dry {
            print(undo ? "\(g.name) hooks: would remove Hushporter's hooks from \(file)"
                       : state == .guarded ? "\(g.name) hooks: already guarded (\(file))" : "\(g.name) hooks: would add Hushporter's hooks to \(file)")
            return true
        }
        do {
            switch try (undo ? AgentHooks.remove(g, home: home) : AgentHooks.add(g, home: home)) {
            case .changed:
                print(undo ? "\(g.name) hooks: removed from \(file)" : "\(g.name) hooks: guarded (\(file))")
                if !undo, g == .codex { print("  Codex runs a new hook only after you trust it: open Codex and type /hooks") }
                if !undo, g == .gemini { print("  Gemini CLI asks before it runs a new hook the first time: allow hushporter") }
            case .unchanged: print(undo ? "\(g.name) hooks: nothing to remove" : "\(g.name) hooks: already guarded (\(file))")
            case .notInstalled: break
            case .byHand(let snippet):
                print(undo ? "\(g.name) hooks: \(file) is not plain JSON. Remove the entries whose command starts with \(AgentGuard.bin) agents hook by hand"
                           : "\(g.name) hooks: \(file) is not plain JSON (comments?), so it is left alone. Merge this into it:\n\(snippet)")
            }
            return true
        } catch {
            print("\(g.name) hooks: could not write \(file): \(error.localizedDescription)"); return false
        }
    }

    /// Installed agents Hushporter has no hook adapter for: only the MCP tools and `run` protect them.
    static func unguardedLines(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> [String] {
        let hooked: Set<String> = Set(AgentGuard.Agent.allCases.map(\.name) + ["Cursor", "Codex", "Gemini CLI"])
        return AgentConnect.plan(home: home, server: "").filter { $0.state != .notInstalled && !hooked.contains($0.agent.name) }.map {
            "\($0.agent.name): not guarded. Hushporter has no hook for it, so nothing stops it reading a secrets file or printing a key; give it keys only through the hushporter MCP tools."
        }
    }

    /// `agents status`: one line per agent, read-only. Exits 1 when an installed agent is not guarded.
    static func status() -> Never {
        let (lines, open) = statusLines()
        for l in lines { print(l) }
        exit(open ? 1 : 0)
    }

    /// The lines of `agents status`, and whether an installed agent is not guarded (doctor prints the same).
    static func statusLines(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> (lines: [String], open: Bool) {
        var out = ["Claude Code: guarded by the Hushporter mod while it is installed (claude plugin list)"], open = false
        for g in AgentGuard.Agent.allCases {
            switch AgentHooks.state(g, home: home) {
            case .notInstalled: out.append("\(g.name): not installed")
            case .guarded: out.append("\(g.name): guarded (hooks in \((AgentHooks.location(g, home: home).file.path as NSString).abbreviatingWithTildeInPath))")
            case .unguarded: out.append("\(g.name): not guarded yet. Run: hushporter agents connect"); open = true
            case .unreadable: out.append("\(g.name): its hooks file is not plain JSON; see hushporter agents connect --dry-run"); open = true
            }
        }
        let unguarded = unguardedLines(home: home)
        return (out + unguarded, open || !unguarded.isEmpty)
    }

    /// `agents hook AGENT pre|post`, run by the agent with its hook JSON on stdin. Answers on stdout in that agent's
    /// shape. Input it cannot read is refused (pre) or withheld (post): a hook that fails would let the call through.
    static func hook(_ a: [String]) -> Never {
        guard a.count == 2, let g = AgentGuard.Agent(rawValue: a[0]), ["pre", "post"].contains(a[1]) else { fail(usage, code: 64) }
        let raw = FileHandle.standardInput.readData(ofLength: 8 << 20)
        let payload = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any]
        if a[1] == "pre" {
            let v: AgentGuard.Verdict = payload.map { AgentGuard.before(g, payload: $0, head: head) }
                ?? .deny("hushporter: refused, the hook could not read this call, so it could not check it.")
            if let out = AgentGuard.beforeOutput(g, v) { FileHandle.standardOutput.write(out) }
            exit(0)
        }
        guard let payload else {
            if let out = AgentGuard.afterOutput(g, scrubbed: "(withheld: the hook could not read this tool's output, so it could not scrub it)") { FileHandle.standardOutput.write(out) }
            exit(0)
        }
        guard let text = AgentGuard.outputText(g, payload: payload) else { exit(0) }
        let decoys = HoneyCommand.load()
        if !decoys.isEmpty, let name = HoneyCommand.caught(text, in: decoys, where: nil) {
            if let out = AgentGuard.afterOutput(g, scrubbed: "(withheld: it held a decoy credential, \(name); the user has been notified)") { FileHandle.standardOutput.write(out) }
            exit(0)
        }
        let s = Scrubber(secrets: ScrubCommand.vaultSecrets(), shapes: true)
        let clean = String(decoding: s.feed(Data(text.utf8)) + s.finish(), as: UTF8.self)
        if clean != text, let out = AgentGuard.afterOutput(g, scrubbed: clean) { FileHandle.standardOutput.write(out) }
        exit(0)
    }

    /// Whether the installed helper answers a hook call: an allowed Cursor shell check comes back as allow.
    static func installedHelperAnswers() -> Bool {
        let p = Process(), inp = Pipe(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: AgentGuard.bin); p.arguments = ["agents", "hook", "cursor", "pre"]
        p.standardInput = inp; p.standardOutput = out; p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return false }
        inp.fileHandleForWriting.write(Data(#"{"command":"true","cwd":"/"}"#.utf8)); try? inp.fileHandleForWriting.close()
        let d = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return p.terminationStatus == 0 && ((try? JSONSerialization.jsonObject(with: d)) as? [String: Any])?["permission"] as? String == "allow"
    }

    /// The first 4 KB of a regular file, never following a final symlink; nil when it is not one.
    static func head(_ path: String) -> Data? {
        let p = (path as NSString).expandingTildeInPath
        let fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        var buf = [UInt8](repeating: 0, count: 4096)
        let n = read(fd, &buf, buf.count)
        return n > 0 ? Data(buf[0..<n]) : nil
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
