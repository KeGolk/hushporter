import Foundation

/// M15: `hushporter agents connect`. Adds one `hushporter` MCP server entry to each installed agent's config, keeps a
/// backup of every file it changes, and `--undo` removes exactly that entry (later edits stay). Everything takes a
/// home folder, so tests write only under a temp HOME. A file that holds comments (JSONC) is never rewritten: the
/// plan says what to add by hand instead.
public enum AgentConnect {
    public enum Format: Sendable { case mcpServers, vscode, codex, zed }

    public struct Agent: Sendable {
        public let name: String
        /// The config file, relative to home.
        public let file: String
        /// A folder that exists only when the agent is installed, relative to home.
        public let marker: String
        public let format: Format
    }

    public static let agents: [Agent] = [
        Agent(name: "Claude Desktop", file: "Library/Application Support/Claude/claude_desktop_config.json", marker: "Library/Application Support/Claude", format: .mcpServers),
        Agent(name: "Cursor", file: ".cursor/mcp.json", marker: ".cursor", format: .mcpServers),
        Agent(name: "Codex", file: ".codex/config.toml", marker: ".codex", format: .codex),
        Agent(name: "VS Code", file: "Library/Application Support/Code/User/mcp.json", marker: "Library/Application Support/Code/User", format: .vscode),
        Agent(name: "Gemini CLI", file: ".gemini/settings.json", marker: ".gemini", format: .mcpServers),
        Agent(name: "Windsurf", file: ".codeium/windsurf/mcp_config.json", marker: ".codeium/windsurf", format: .mcpServers),
        Agent(name: "Zed", file: ".config/zed/settings.json", marker: ".config/zed", format: .zed),
    ]

    public enum State: Equatable, Sendable { case notInstalled, connected, willAdd, byHand(String) }

    public struct Step: Sendable {
        public let agent: Agent
        public let path: URL
        public let state: State
    }

    public static func plan(home: URL, server: String) -> [Step] {
        agents.map { a in
            let path = home.appendingPathComponent(a.file)
            guard FileManager.default.fileExists(atPath: home.appendingPathComponent(a.marker).path) else {
                return Step(agent: a, path: path, state: .notInstalled)
            }
            do {
                let current = try contents(at: path)
                return Step(agent: a, path: path, state: state(of: current, format: a.format, server: server))
            } catch {
                return Step(agent: a, path: path, state: .byHand(snippet(a.format, server)))
            }
        }
    }

    private static func contents(at path: URL) throws -> Data? {
        do {
            let attributes = try FileManager.default.attributesOfItem(atPath: path.path)
            guard attributes[.type] as? FileAttributeType == .typeRegular else {
                throw CocoaError(.fileReadUnsupportedScheme)
            }
            return try Data(contentsOf: path)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
            return nil
        }
    }

    private static func codexHeader(_ line: String) -> Bool {
        line.range(of: #"^\s*\[\s*mcp_servers\s*\.\s*hushporter\s*\]\s*(?:#.*)?$"#,
                   options: .regularExpression) != nil
    }

    private static func jsonObject(_ data: Data?) -> [String: Any]? {
        guard let data, !String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return [:] }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private static func state(of data: Data?, format: Format, server: String) -> State {
        guard let data else { return .willAdd }
        guard let text = String(data: data, encoding: .utf8) else { return .byHand(snippet(format, server)) }
        if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return .willAdd }
        if format == .codex {
            // A line inside a multiline string can look exactly like a table. Preserve such files for manual editing.
            if text.contains(String(repeating: "\"", count: 3)) || text.contains(String(repeating: "'", count: 3)) {
                return .byHand(snippet(format, server))
            }
            var connected = false
            for raw in text.components(separatedBy: .newlines) {
                let line = raw.trimmingCharacters(in: .whitespaces)
                if line.isEmpty || line.hasPrefix("#") { continue }
                if codexHeader(line) { connected = true; continue }
                // A parent, inline or differently quoted declaration can already own the target table.
                let assignment = line.prefix { $0 != "=" }.trimmingCharacters(in: .whitespaces)
                let section = line.prefix { $0 != "#" }.trimmingCharacters(in: .whitespaces)
                if section.range(of: #"^\[\s*["']?mcp_servers["']?\s*\]"#, options: .regularExpression) != nil
                    || line.contains("=") && assignment.range(of: #"^["']?mcp_servers["']?(?:\s*\.|$)"#, options: .regularExpression) != nil
                    || section.hasPrefix("[") && section.contains("mcp_servers") && section.contains("hushporter") {
                    return .byHand(snippet(format, server))
                }
            }
            return connected ? .connected : .willAdd
        }
        guard let obj = jsonObject(data) else {
            return .byHand(snippet(format, server))
        }
        guard let group = obj[key(format)] else { return .willAdd }
        guard let servers = group as? [String: Any] else { return .byHand(snippet(format, server)) }
        return servers["hushporter"] == nil ? .willAdd : .connected
    }

    static func key(_ f: Format) -> String {
        switch f { case .mcpServers: "mcpServers"; case .vscode: "servers"; case .zed: "context_servers"; case .codex: "mcp_servers" }
    }

    static func entry(_ f: Format, _ server: String) -> [String: Any] {
        switch f {
        case .vscode: ["type": "stdio", "command": server]
        case .zed: ["command": server, "args": [String]()]
        default: ["command": server]
        }
    }

    /// What to add by hand, for a file this cannot rewrite safely.
    public static func snippet(_ f: Format, _ server: String) -> String {
        if f == .codex { return "[mcp_servers.hushporter]\ncommand = \"\(server)\"" }
        let d = try! JSONSerialization.data(withJSONObject: [key(f): ["hushporter": entry(f, server)]], options: [.sortedKeys, .withoutEscapingSlashes])
        return String(decoding: d, as: UTF8.self)
    }

    public enum AddResult: Equatable, Sendable { case added, unchanged, byHand(String) }

    /// Re-check the current document at apply time. Back up the bytes actually changed, keeping the first backup.
    @discardableResult
    public static func add(_ s: Step, server: String) throws -> AddResult {
        guard s.state == .willAdd else { return .unchanged }
        let fm = FileManager.default
        let old = try contents(at: s.path)
        switch state(of: old, format: s.agent.format, server: server) {
        case .byHand(let snippet): return .byHand(snippet)
        case .connected, .notInstalled: return .unchanged
        case .willAdd: break
        }

        var out: Data
        if s.agent.format == .codex {
            var text = old.map { String(decoding: $0, as: UTF8.self) } ?? ""
            if !text.isEmpty, !text.hasSuffix("\n") { text += "\n" }
            out = Data((text + (text.isEmpty ? "" : "\n") + snippet(.codex, server) + "\n").utf8)
        } else {
            guard var obj = jsonObject(old) else { return .byHand(snippet(s.agent.format, server)) }
            var servers = obj[key(s.agent.format)] as? [String: Any] ?? [:]
            servers["hushporter"] = entry(s.agent.format, server)
            obj[key(s.agent.format)] = servers
            out = try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
            out.append(0x0A)
        }
        guard try contents(at: s.path) == old else { return .byHand(snippet(s.agent.format, server)) }
        try fm.createDirectory(at: s.path.deletingLastPathComponent(), withIntermediateDirectories: true)
        let backup = s.path.appendingPathExtension("hushporter-backup")
        if let old, !fm.fileExists(atPath: backup.path) { try old.write(to: backup, options: .withoutOverwriting) }
        try out.write(to: s.path, options: old == nil ? .withoutOverwriting : .atomic)
        return .added
    }

    /// Removes the `hushporter` entry and nothing else; true when there was one.
    @discardableResult
    public static func remove(_ s: Step) throws -> Bool {
        guard let old = try contents(at: s.path) else { return false }
        if s.agent.format == .codex {
            guard state(of: old, format: .codex, server: "") == .connected else { return false }
            var lines = String(decoding: old, as: UTF8.self).components(separatedBy: "\n")
            guard let start = lines.firstIndex(where: codexHeader) else { return false }
            var end = lines[(start + 1)...].firstIndex { $0.trimmingCharacters(in: .whitespaces).hasPrefix("[") } ?? lines.count
            if end == lines.count, lines.last == "" { end -= 1 }   // keep the file's last newline
            var from = start
            if from > 0, lines[from - 1].isEmpty { from -= 1 }
            lines.removeSubrange(from..<end)
            try finish(s, Data(lines.joined(separator: "\n").utf8), empty: lines.allSatisfy { $0.trimmingCharacters(in: .whitespaces).isEmpty })
            return true
        }
        guard var obj = (try? JSONSerialization.jsonObject(with: old)) as? [String: Any],
              var servers = obj[key(s.agent.format)] as? [String: Any], servers["hushporter"] != nil else { return false }
        servers["hushporter"] = nil
        obj[key(s.agent.format)] = servers.isEmpty ? nil : servers
        var out = try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        out.append(0x0A)
        try finish(s, out, empty: obj.isEmpty)
        return true
    }

    /// Writes what is left; a file this created (no backup of it) that is now empty goes away again.
    static func finish(_ s: Step, _ data: Data, empty: Bool) throws {
        if empty, !FileManager.default.fileExists(atPath: s.path.appendingPathExtension("hushporter-backup").path) {
            try FileManager.default.removeItem(at: s.path)
        } else {
            try data.write(to: s.path, options: .atomic)
        }
    }
}
