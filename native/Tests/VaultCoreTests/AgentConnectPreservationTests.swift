import Foundation
import Testing
@testable import VaultCore

struct AgentConnectPreservationTests {
    private let server = "/fixture/hushporter-mcp"

    private func fixture(_ client: String, text: String, _ test: (URL, AgentConnect.Step) throws -> Void) throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("hp-config-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: home) }
        let agent = try #require(AgentConnect.agents.first { $0.name == client })
        let file = home.appendingPathComponent(agent.file)
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: file)
        let step = try #require(AgentConnect.plan(home: home, server: server).first { $0.agent.name == client })
        try test(file, step)
    }

    @Test(arguments: ["[]", "null", "true", "5", "\"manual\""])
    func nonObjectServerGroupsAreAlwaysByHand(_ group: String) throws {
        for (agent, field) in [("Cursor", "mcpServers"), ("VS Code", "servers"), ("Zed", "context_servers")] {
            let contents = "{\"\(field)\":\(group),\"other\":true}"
            try fixture(agent, text: contents) { file, step in
                #expect(step.state == .byHand(AgentConnect.snippet(step.agent.format, server)))
                _ = try? AgentConnect.add(step, server: server)
                let bytes = try Data(contentsOf: file)
                #expect(bytes == Data(contents.utf8))
                #expect(!FileManager.default.fileExists(atPath: file.appendingPathExtension("hushporter-backup").path))
            }
        }
    }

    @Test(arguments: ["// manual JSONC\n{\"other\":1}", "{\"mcpServers\":[1]}", "[]", "{\"mcpServers\":{\"hushporter\":{\"command\":\"/fixture/manual\"}}}"])
    func savedPlanPreservesManualJSONEdits(_ edit: String) throws {
        try fixture("Cursor", text: "{}") { file, step in
            #expect(step.state == .willAdd)
            try Data(edit.utf8).write(to: file)
            _ = try? AgentConnect.add(step, server: server)
            let bytes = try Data(contentsOf: file)
            #expect(bytes == Data(edit.utf8))
            #expect(!FileManager.default.fileExists(atPath: file.appendingPathExtension("hushporter-backup").path))
        }
    }

    @Test func savedPlanMergesIndependentJSONEditAndBacksUpItsExactBytes() throws {
        try fixture("Cursor", text: "{}") { file, step in
            let contents = #"{ "other":true, "mcpServers":{"manual":{"command":"/fixture/manual"}} }"#
            try Data(contents.utf8).write(to: file)
            try AgentConnect.add(step, server: server)
            let obj = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
            let entries = try #require(obj["mcpServers"] as? [String: [String: String]])
            #expect(obj["other"] as? Bool == true && entries["manual"]?["command"] == "/fixture/manual")
            #expect(entries["hushporter"]?["command"] == server)
            let bytes = try Data(contentsOf: file.appendingPathExtension("hushporter-backup"))
            #expect(bytes == Data(contents.utf8))
        }
    }

    @Test func reapplyingTheSameCodexStepPreservesTheSingleTable() throws {
        try fixture("Codex", text: "model = \"fixture\"\n") { file, step in
            try AgentConnect.add(step, server: server)
            let once = try Data(contentsOf: file)
            try AgentConnect.add(step, server: server)
            let bytes = try Data(contentsOf: file)
            #expect(bytes == once)
        }
    }

    @Test(arguments: [
        "[mcp_servers]\nhushporter = { command = '/fixture/manual' }\n",
        "[mcp_servers.'hushporter']\ncommand = '/fixture/manual'\n",
        "notes = \"\"\"\n[mcp_servers.hushporter]\n\"\"\"\n",
    ])
    func ambiguousCodexTablesAreLeftForManualEditing(_ text: String) throws {
        try fixture("Codex", text: text) { file, step in
            #expect(step.state == .byHand(AgentConnect.snippet(.codex, server)))
            try AgentConnect.add(step, server: server)
            let removed = try AgentConnect.remove(step)
            #expect(!removed)
            let bytes = try Data(contentsOf: file)
            #expect(bytes == Data(text.utf8))
        }
    }

    @Test func aSymlinkedConfigAndItsTargetArePreserved() throws {
        try fixture("Cursor", text: "{}") { file, step in
            let target = file.deletingLastPathComponent().appendingPathComponent("manually-managed.json")
            try FileManager.default.moveItem(at: file, to: target)
            try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
            _ = try? AgentConnect.add(step, server: server)
            let destination = try FileManager.default.destinationOfSymbolicLink(atPath: file.path)
            #expect(destination == target.path)
            let bytes = try Data(contentsOf: target)
            #expect(bytes == Data("{}".utf8))
        }
    }

    @Test func undoStopsBeforeAnIndentedSiblingTable() throws {
        try fixture("Codex", text: "model = \"fixture\"\n") { file, step in
            try AgentConnect.add(step, server: server)
            let edited = try String(contentsOf: file, encoding: .utf8) + "\n  [mcp_servers.other] # manual\ncommand = \"/fixture/other\"\n"
            try Data(edited.utf8).write(to: file)
            let removed = try AgentConnect.remove(step)
            #expect(removed)
            let after = try String(contentsOf: file, encoding: .utf8)
            #expect(after.contains("  [mcp_servers.other] # manual\ncommand = \"/fixture/other\""))
            #expect(!after.contains("[mcp_servers.hushporter]"))
        }
    }
}
