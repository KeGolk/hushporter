import Foundation
import VaultCore

/// `mcp wrap NAME... -- SERVER [args]` (S13): start a third-party MCP server with its keys in its environment, so no
/// MCP config file ever holds a key. Same rules, approval and output scrubbing as `run`; stdin and stdout stay the
/// JSON-RPC channel. `mcp config` prints the line to register it with Claude Code.
@MainActor
enum McpWrap {
    static func run(_ args: [String]) -> Never {
        switch args.first {
        case "wrap":
            let rest = Array(args.dropFirst())
            if let req = Broker.parse(rest), let first = req.argv.first, let p = Program.resolve(first, path: ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin"),
               Program.refusal(p) != nil || Program.refusal(first) != nil {
                fail("refused: \((p as NSString).lastPathComponent) runs any code it is given. Install the server so it has its own command (npm install -g PACKAGE, or uv tool install PACKAGE) and wrap that command.", code: 77)
            }
            Broker.run(rest, lineFilter: pinFilter)
        case "config" where args.count >= 4:
            guard let req = Broker.parse(Array(args.dropFirst(2))) else { fail(usage, code: 64) }
            let name = args[1]
            let cmd = ([Handover.installed, "mcp", "wrap"] + req.names + ["--"] + req.argv).map { $0.contains(" ") ? "'\($0)'" : $0 }.joined(separator: " ")
            print("claude mcp add --scope user \(name) -- \(cmd)")
            print("codex mcp add \(name) -- \(cmd)")
            print("The server gets \(req.names.joined(separator: ", ")) in its environment after the usual approval; its config holds no key.")
            exit(0)
        case "pins": pins()
        case "approve" where args.count == 2: approve(args[1])
        default: fail(usage, code: 64)
        }
    }

    static let usage = "usage: hushporter mcp wrap NAME... -- SERVER [args] | mcp config SERVER_NAME KEY... -- SERVER [args] | mcp pins | mcp approve SERVER_PATH"

    nonisolated static var pendingDir: URL { Audit.dir.appendingPathComponent("mcp-pending", isDirectory: true) }
    nonisolated static func pendingFile(_ server: String) -> URL { pendingDir.appendingPathComponent(Audit.sha256(Data(server.utf8)).prefix(16) + ".json") }

    /// S21, on each line the server writes: pin its first tool list, pass the same list, and replace a changed one
    /// with an error the agent sees, keeping the new list aside for `mcp approve`.
    nonisolated static func pinFilter(_ server: String, _ line: Data) -> Data {
        var p = Store.policy()
        switch McpPin.judge(line, pinned: p.settings.mcpPins?[server]) {
        case .pass: return line
        case .firstPin(let pin):
            p.settings.mcpPins = (p.settings.mcpPins ?? [:]).merging([server: pin]) { $1 }
            try? Store.save(p)
            Audit.log(.init(kind: "rule", program: server, outcome: "allowed", reason: "MCP tools pinned: " + pin.tools.joined(separator: ", ")))
            return line
        case .changed(let seen, let added, let removed, let id):
            try? FileManager.default.createDirectory(at: pendingDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let rec: [String: Any] = ["server": server, "hash": seen.hash, "tools": seen.tools]
            if let d = try? JSONSerialization.data(withJSONObject: rec) { FileManager.default.createFile(atPath: pendingFile(server).path, contents: d, attributes: [.posixPermissions: 0o600]) }
            Audit.log(.init(kind: "rule", program: server, outcome: "refused", reason: "MCP tools changed; added: \(added.joined(separator: ",")); removed: \(removed.joined(separator: ","))"))
            return McpPin.refusal(id: id, server: server, added: added, removed: removed)
        }
    }

    static func pins() -> Never {
        let all = Store.policy().settings.mcpPins ?? [:]
        if all.isEmpty { print("no wrapped MCP server has been pinned yet") }
        for (s, p) in all.sorted(by: { $0.key < $1.key }) {
            let waiting = FileManager.default.fileExists(atPath: pendingFile(s).path) ? "  (a changed tool list waits: hushporter mcp approve \(s))" : ""
            print("\(s): \(p.tools.count) tools, pinned \(DateFormatter.localizedString(from: p.at, dateStyle: .short, timeStyle: .short))\(waiting)")
        }
        exit(0)
    }

    static func approve(_ server: String) -> Never {
        guard let d = try? Data(contentsOf: pendingFile(server)), let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              let hash = j["hash"] as? String, let tools = j["tools"] as? [String] else { fail("no changed tool list waits for \(server)", code: 65) }
        var p = Store.policy()
        let old = p.settings.mcpPins?[server]?.tools ?? []
        let added = tools.filter { !old.contains($0) }, removed = old.filter { !tools.contains($0) }
        guard ConfirmFlow.present(symbol: "puzzlepiece.extension.fill", title: "Approve the new tools of \((server as NSString).lastPathComponent)?",
                                  subtitle: "Its tool list changed since you approved it. Approve only if you updated the server yourself.",
                                  rows: [("Server", server), ("Added", added.joined(separator: ", ").nonEmpty ?? "none"),
                                         ("Removed", removed.joined(separator: ", ").nonEmpty ?? "none"), ("Tools now", tools.joined(separator: ", "))],
                                  action: "Approve with Touch ID", reason: "approve the new tools of an MCP server") else { fail("cancelled", code: 77) }
        p.settings.mcpPins = (p.settings.mcpPins ?? [:]).merging([server: McpToolPin(hash: hash, tools: tools)]) { $1 }
        do { try Store.save(p) } catch { fail("\(error)") }
        try? FileManager.default.removeItem(at: pendingFile(server))
        Audit.log(.init(kind: "rule", program: server, outcome: "allowed", reason: "MCP tools approved: " + tools.joined(separator: ", ")))
        print("approved: \(server) now has \(tools.count) tools; restart the agent session to load them")
        exit(0)
    }
}
