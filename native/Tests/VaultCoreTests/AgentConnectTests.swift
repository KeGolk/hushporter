import Foundation
import Testing
@testable import VaultCore

/// M15, in a temp HOME only: connect each installed agent, keep what was there, undo exactly what was added.
struct AgentConnectTests {
    let home: URL = {
        let h = FileManager.default.temporaryDirectory.appendingPathComponent("hp-agents-\(UUID().uuidString)")
        try! FileManager.default.createDirectory(at: h, withIntermediateDirectories: true)
        return h
    }()
    let server = "/usr/local/libexec/hushporter/hushporter-mcp"

    func put(_ rel: String, _ text: String?) {
        let f = home.appendingPathComponent(rel)
        try! FileManager.default.createDirectory(at: f.deletingLastPathComponent(), withIntermediateDirectories: true)
        if let text { try! Data(text.utf8).write(to: f) }
    }
    func read(_ rel: String) -> String { (try? String(contentsOf: home.appendingPathComponent(rel), encoding: .utf8)) ?? "" }
    func state(_ name: String) -> AgentConnect.State? { AgentConnect.plan(home: home, server: server).first { $0.agent.name == name }?.state }

    @Test func connectsWhatIsInstalledAndKeepsWhatWasThere() throws {
        put(".cursor/mcp.json", #"{"mcpServers":{"other":{"command":"/bin/other"}}}"#)
        put(".codex/config.toml", "model = \"o4\"\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n")
        put("Library/Application Support/Code/User/settings.json", "{}")   // VS Code installed, no mcp.json yet
        put(".config/zed/settings.json", "// my settings\n{ \"theme\": \"One Dark\" }\n")   // JSONC: by hand
        #expect(state("Claude Desktop") == .notInstalled)
        #expect(state("Cursor") == .willAdd && state("Codex") == .willAdd && state("VS Code") == .willAdd)
        guard case .byHand(let s) = state("Zed") else { Issue.record("Zed with comments must be by hand"); return }
        #expect(s.contains("context_servers") && s.contains(server))
        let cursorBefore = read(".cursor/mcp.json"), codexBefore = read(".codex/config.toml")
        for step in AgentConnect.plan(home: home, server: server) { try AgentConnect.add(step, server: server) }
        #expect(read(".cursor/mcp.json").contains("/bin/other") && read(".cursor/mcp.json").contains(server))
        #expect(read(".codex/config.toml").hasPrefix(codexBefore) && read(".codex/config.toml").contains("[mcp_servers.hushporter]"))
        #expect(read("Library/Application Support/Code/User/mcp.json").contains("\"stdio\""))
        #expect(read(".config/zed/settings.json").hasPrefix("// my settings"), "a JSONC file was rewritten")
        #expect(read(".cursor/mcp.json.hushporter-backup") == cursorBefore)
        #expect(state("Cursor") == .connected && state("Codex") == .connected, "a second run adds nothing")
        // Undo removes only our entry.
        for step in AgentConnect.plan(home: home, server: server) { try AgentConnect.remove(step) }
        let cursor = try JSONSerialization.jsonObject(with: Data(read(".cursor/mcp.json").utf8)) as? [String: [String: Any]]
        #expect(cursor?["mcpServers"]?.keys.sorted() == ["other"])
        #expect(read(".codex/config.toml") == codexBefore, "codex config not back to what it was")
        #expect(!FileManager.default.fileExists(atPath: home.appendingPathComponent("Library/Application Support/Code/User/mcp.json").path),
                "a config file that undo emptied, which connect created, is left behind")
        #expect(state("Cursor") == .willAdd)
    }
}
