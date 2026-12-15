import Foundation
import Testing
@testable import VaultCore

/// RT-13 (4d): the checks for Codex CLI, Cursor and Gemini CLI, and the hook entries `agents connect` writes.
@Suite struct AgentGuardTests {
    func denied(_ v: AgentGuard.Verdict) -> Bool { if case .deny = v { return true }; return false }
    struct NotJSON: Error {}
    func json(_ d: Data?) throws -> [String: Any] {
        guard let d, let o = try JSONSerialization.jsonObject(with: d) as? [String: Any] else { throw NotJSON() }
        return o
    }

    @Test func shellCommandsThatWouldLeakAreRefused() {
        for c in ["cat ~/.secrets/openai.env", "cat ~/.sec\"\"rets/k", "pb\"\"paste", "pbpaste | head",
                  "security find-generic-password -s hushporter -w", "sec\"\"urity find-generic-password -a x -w",
                  "rclone config show", "cat ~/.config/rclone/rclone.conf", "cat ~/.ssh/id_ed25519",
                  "python3 -c \"open('/Users/a/.ssh/id_rsa').read()\"", "screencapture -x /tmp/s.png",
                  "git credential fill", "echo pw | sudo -S ls", "cat ~/Downloads/passwords.csv",
                  "head -c 200 bitwarden_export_2026.json", "osascript -e 'get the clipboard'",
                  "hushporter import ~/.secrets/a.env", "cp ~/.secrets/a.env /tmp/x"] {
            #expect(denied(AgentGuard.shell(c)), "not refused: \(c)")
        }
    }

    @Test func ordinaryCommandsRun() {
        for c in ["ls -la", "git status", "ssh build.example.com uptime", "rclone config redacted",
                  "chmod 600 ~/.config/rclone/rclone.conf", "\(AgentGuard.bin) import ~/Downloads/passwords.csv",
                  "source ~/.secrets/app.env && npm test", "cat ~/.ssh/id_ed25519.pub", "swift build",
                  "osascript -e 'set the clipboard to \"x\"'", "\(AgentGuard.bin) run OPENAI_API_KEY -- curl https://api.example.com"] {
            #expect(AgentGuard.shell(c) == .allow, "refused: \(c)")
        }
    }

    @Test func filesAreJudgedByPathAndByTheirFirstBytes() {
        #expect(denied(AgentGuard.path("/Users/a/.secrets/x.env")))
        #expect(denied(AgentGuard.path("/Users/a/.ssh/id_ed25519")))
        #expect(denied(AgentGuard.path("/Users/a/.config/rclone/rclone.conf")))
        #expect(denied(AgentGuard.path("/Users/a/Downloads/export.1pux")))
        #expect(AgentGuard.path("/Users/a/.ssh/known_hosts") == .allow)
        #expect(AgentGuard.path("/Users/a/project/README.md", head: Data("# hello\n".utf8)) == .allow)
        // An export under an innocent name is caught by its header.
        #expect(denied(AgentGuard.path("/Users/a/notes.txt", head: Data("name,url,username,password\nx,y,z,w\n".utf8))))
        #expect(denied(AgentGuard.path("/Users/a/db.bin", head: Data([0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0]))))
    }

    @Test func eachAgentsPayloadIsReadAndAnsweredInItsOwnShape() throws {
        let none: (String) -> Data? = { _ in nil }
        // Codex PreToolUse, shell.
        let codex: [String: Any] = ["hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": ["command": "cat ~/.secrets/k"]]
        let cv = AgentGuard.before(.codex, payload: codex, head: none)
        #expect(denied(cv))
        let cj = try json(AgentGuard.beforeOutput(.codex, cv))
        let hso = try #require(cj["hookSpecificOutput"] as? [String: Any])
        #expect(hso["hookEventName"] as? String == "PreToolUse" && hso["permissionDecision"] as? String == "deny")
        #expect(!(hso["permissionDecisionReason"] as? String ?? "").isEmpty)
        #expect(AgentGuard.beforeOutput(.codex, .allow) == nil, "Codex treats allow without updatedInput as a failed hook")
        // A shell read of an export under an innocent name, found by its first bytes relative to the agent's folder.
        let csv: (String) -> Data? = { $0 == "/work/notes.txt" ? Data("name,url,username,password\n".utf8) : nil }
        #expect(denied(AgentGuard.before(.codex, payload: ["cwd": "/work", "tool_name": "Bash", "tool_input": ["command": "cat notes.txt"]], head: csv)))
        #expect(denied(AgentGuard.before(.cursor, payload: ["cwd": "/work", "command": "head -5 notes.txt"], head: csv)))
        #expect(AgentGuard.before(.codex, payload: ["cwd": "/work", "tool_name": "Bash", "tool_input": ["command": "cat other.txt"]], head: csv) == .allow)
        // Codex MCP clipboard tool.
        #expect(denied(AgentGuard.before(.codex, payload: ["tool_name": "mcp__computer__read_clipboard", "tool_input": [:]], head: none)))

        // Cursor: shell, file read (content is in the payload), MCP.
        #expect(denied(AgentGuard.before(.cursor, payload: ["command": "pbpaste", "cwd": "/tmp"], head: none)))
        #expect(denied(AgentGuard.before(.cursor, payload: ["file_path": "/Users/a/x.csv", "content": "title,url,username,password,notes\n"], head: none)))
        #expect(AgentGuard.before(.cursor, payload: ["file_path": "/Users/a/x.swift", "content": "let x = 1"], head: none) == .allow)
        #expect(denied(AgentGuard.before(.cursor, payload: ["tool_name": "read_file", "tool_input": "{\"path\":\"/Users/a/.ssh/id_rsa\"}", "mcp_server_name": "fs"], head: none)))
        let cu = try json(AgentGuard.beforeOutput(.cursor, .deny("no")))
        #expect(cu["permission"] as? String == "deny" && cu["agent_message"] as? String == "no")
        let ca = try json(AgentGuard.beforeOutput(.cursor, .allow))
        #expect(ca["permission"] as? String == "allow")

        // Gemini: shell and read_file, read_many_files with a list.
        #expect(denied(AgentGuard.before(.gemini, payload: ["tool_name": "run_shell_command", "tool_input": ["command": "rclone config show"]], head: none)))
        #expect(denied(AgentGuard.before(.gemini, payload: ["tool_name": "read_file", "tool_input": ["file_path": "/Users/a/.secrets/a.env"]], head: none)))
        #expect(denied(AgentGuard.before(.gemini, payload: ["tool_name": "read_many_files", "tool_input": ["paths": ["README.md", "/Users/a/.ssh/id_ed25519"]]], head: none)))
        #expect(AgentGuard.before(.gemini, payload: ["tool_name": "read_file", "tool_input": ["file_path": "/Users/a/README.md"]], head: none) == .allow)
        let gj = try json(AgentGuard.beforeOutput(.gemini, .deny("no")))
        #expect(gj["decision"] as? String == "deny" && gj["reason"] as? String == "no")
        // The file's first bytes come from the caller for agents that do not send them.
        #expect(denied(AgentGuard.before(.gemini, payload: ["tool_name": "read_file", "tool_input": ["file_path": "/Users/a/n.txt"]],
                                         head: { _ in Data("name,url,username,password\n".utf8) })))
    }

    @Test func afterToolOutputIsReadAndReplacedWhereTheAgentAllowsIt() throws {
        #expect(AgentGuard.outputText(.gemini, payload: ["tool_response": ["llmContent": "token=abc", "returnDisplay": "x"]]) == "token=abc")
        #expect(AgentGuard.outputText(.codex, payload: ["tool_response": "token=abc"]) == "token=abc")
        let g = try json(AgentGuard.afterOutput(.gemini, scrubbed: "token=[secret K]"))
        #expect(g["decision"] as? String == "deny" && (g["reason"] as? String ?? "").hasSuffix("token=[secret K]"))
        let c = try json(AgentGuard.afterOutput(.codex, scrubbed: "[secret K]"))
        #expect(c["decision"] as? String == "block")
        #expect(AgentGuard.afterOutput(.cursor, scrubbed: "x") == nil)
    }

    @Test func connectAddsOnlyOurEntriesAndUndoTakesOnlyThemOut() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("agentguard-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: home) }
        let fm = FileManager.default
        // Codex with a hook of the user's own; Cursor with nothing; Gemini settings with comments; no other agents.
        try fm.createDirectory(at: home.appendingPathComponent(".codex"), withIntermediateDirectories: true)
        try fm.createDirectory(at: home.appendingPathComponent(".cursor"), withIntermediateDirectories: true)
        try fm.createDirectory(at: home.appendingPathComponent(".gemini"), withIntermediateDirectories: true)
        let mine = #"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/usr/local/bin/my-check"}]}]}}"#
        try Data(mine.utf8).write(to: home.appendingPathComponent(".codex/hooks.json"))
        try Data("{\n  // mine\n  \"theme\": \"dark\"\n}\n".utf8).write(to: home.appendingPathComponent(".gemini/settings.json"))

        #expect(AgentHooks.state(.codex, home: home) == .unguarded)
        #expect(try AgentHooks.add(.codex, home: home) == .changed)
        #expect(try AgentHooks.add(.codex, home: home) == .unchanged)
        #expect(AgentHooks.state(.codex, home: home) == .guarded)
        #expect(fm.fileExists(atPath: home.appendingPathComponent(".codex/hooks.json.hushporter-backup").path))
        let codexText = try String(contentsOf: home.appendingPathComponent(".codex/hooks.json"), encoding: .utf8)
        #expect(codexText.contains("/usr/local/bin/my-check") && codexText.contains(AgentHooks.command(.codex, "pre")) && codexText.contains(AgentHooks.command(.codex, "post")))

        #expect(try AgentHooks.add(.cursor, home: home) == .changed)
        let cur = try json(Data(contentsOf: home.appendingPathComponent(".cursor/hooks.json")))
        #expect(cur["version"] as? Int == 1)
        let shellHooks = try #require((cur["hooks"] as? [String: Any])?["beforeShellExecution"] as? [[String: Any]])
        #expect(shellHooks.first?["failClosed"] as? Bool == true)

        if case .byHand(let s) = try AgentHooks.add(.gemini, home: home) { #expect(s.contains("BeforeTool") && s.contains("AfterTool")) }
        else { Issue.record("a settings file with comments was rewritten") }
        #expect(try String(contentsOf: home.appendingPathComponent(".gemini/settings.json"), encoding: .utf8).contains("// mine"))

        #expect(try AgentHooks.remove(.codex, home: home) == .changed)
        let after = try String(contentsOf: home.appendingPathComponent(".codex/hooks.json"), encoding: .utf8)
        #expect(after.contains("/usr/local/bin/my-check") && !after.contains("agents hook"))
        #expect(try AgentHooks.remove(.codex, home: home) == .unchanged)
        #expect(try AgentHooks.remove(.cursor, home: home) == .changed)
        #expect(AgentHooks.state(.cursor, home: home) == .unguarded)
        #expect(!fm.fileExists(atPath: home.appendingPathComponent(".cursor/hooks.json").path), "the file Hushporter made is left behind empty")

        let empty = home.appendingPathComponent("nobody")
        #expect(AgentHooks.state(.gemini, home: empty) == .notInstalled)
        #expect(try AgentHooks.add(.gemini, home: empty) == .notInstalled)
    }
}
