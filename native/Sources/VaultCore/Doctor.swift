import Foundation

/// S24: agent settings that weaken secret protection, read from the agents' own config files. Read-only, and each
/// finding names a file, a setting and a variable name, never a value.
public enum AgentDoctor {
    public struct Finding: Equatable, Sendable {
        public let agent: String
        public let text: String
    }

    /// Variable names that usually hold a secret.
    /// Judged by whole name parts, so PATH and TRUSTED_CODE_PATHS are not a PAT. A part that only ENDS in a secret word
    /// counts too (ACCESSTOKEN, PGPASSWORD, CLIENTSECRET): that is how tools write the name in one piece.
    static func secretName(_ n: String) -> Bool {
        let parts = n.uppercased().split(whereSeparator: { $0 == "_" || $0 == "-" }).map(String.init)
        guard let last = parts.last, !["URL", "PATH", "PATHS", "FILE", "ID", "DIR", "HOST", "USER", "NAME"].contains(last) else { return false }
        let words: Set<String> = ["TOKEN", "KEY", "SECRET", "PASSWORD", "PASSWD", "PASS", "PAT", "CREDENTIAL", "CREDENTIALS", "AUTH", "AUTHORIZATION", "APIKEY"]
        return parts.contains { words.contains($0) || $0.hasSuffix("TOKEN") || $0.hasSuffix("APIKEY") || $0.hasSuffix("PASSWORD") || $0.hasSuffix("PASSWD") || $0.hasSuffix("SECRET") }
    }

    /// A literal value, not a reference to the environment or a Hushporter placeholder.
    static func literal(_ v: String) -> Bool {
        let t = v.trimmingCharacters(in: .whitespaces)
        return t.count >= 8 && !t.hasPrefix("$") && !t.hasPrefix("hp_") && !t.hasPrefix("sti1_") && !t.hasPrefix("[secret") && !t.contains("${")
    }

    static func plainEnv(_ env: Any?, where place: String, agent: String) -> [Finding] {
        guard let env = env as? [String: Any] else { return [] }
        return env.keys.sorted().compactMap { k in
            guard secretName(k), let v = env[k] as? String, literal(v) else { return nil }
            return Finding(agent: agent, text: "\(place) holds \(k) in plain text. Move it into the vault and start the server with `hushporter run \(k) -- ...`.")
        }
    }

    static func mcpServers(_ servers: Any?, file: String, agent: String) -> [Finding] {
        guard let s = servers as? [String: Any] else { return [] }
        return s.keys.sorted().flatMap { name -> [Finding] in
            let srv = s[name] as? [String: Any]
            return plainEnv(srv?["env"], where: "\(file): MCP server \(name)", agent: agent)
                + plainEnv(srv?["headers"], where: "\(file): MCP server \(name) headers", agent: agent)
        }
    }

    static func json(_ s: String?) -> [String: Any]? {
        s.flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any] }
    }

    /// `files` maps a path as shown (`~/.claude/settings.json`) to its contents; missing files are left out.
    public static func findings(_ files: [String: String]) -> [Finding] {
        var out: [Finding] = []
        // Claude Code
        let settings = ["~/.claude/settings.json", "~/.claude/settings.local.json"]
        if settings.contains(where: { files[$0] != nil }) {
            let enabled = settings.contains { (json(files[$0])?["enabledPlugins"] as? [String: Any])?["hushporter@hushporter"] as? Bool == true }
            if !enabled { out.append(.init(agent: "Claude Code", text: "The Hushporter mod is not enabled, so sessions get no askpass, no guards and no vault note. Run: claude plugin enable hushporter@hushporter")) }
            for f in settings { out += plainEnv(json(files[f])?["env"], where: "\(f) env", agent: "Claude Code") }
        }
        if let cj = json(files["~/.claude.json"]) {
            out += mcpServers(cj["mcpServers"], file: "~/.claude.json", agent: "Claude Code")
            for (p, v) in ((cj["projects"] as? [String: Any]) ?? [:]).sorted(by: { $0.key < $1.key }) {
                out += mcpServers((v as? [String: Any])?["mcpServers"], file: "~/.claude.json (project \((p as NSString).lastPathComponent))", agent: "Claude Code")
            }
        }
        // Codex
        if let toml = files["~/.codex/config.toml"] {
            let t = TOMLish.parse(toml)
            if t["shell_environment_policy"]?["ignore_default_excludes"] == "true" {
                out.append(.init(agent: "Codex", text: "~/.codex/config.toml sets shell_environment_policy.ignore_default_excludes = true, so commands Codex runs see every variable named KEY, SECRET or TOKEN. Remove that line."))
            }
            for (section, kv) in t.sorted(by: { $0.key < $1.key }) where section.hasPrefix("mcp_servers.") && section.hasSuffix(".env") {
                let name = section.dropFirst("mcp_servers.".count).dropLast(".env".count)
                out += plainEnv(kv, where: "~/.codex/config.toml: MCP server \(name)", agent: "Codex")
            }
        }
        // Gemini CLI: redaction of environment variables is off unless turned on.
        if let gj = json(files["~/.gemini/settings.json"]) {
            let red = ((gj["security"] as? [String: Any])?["environmentVariableRedaction"] as? [String: Any])?["enabled"] as? Bool
            if red != true { out.append(.init(agent: "Gemini CLI", text: "~/.gemini/settings.json leaves security.environmentVariableRedaction.enabled off (the default), so secrets in the environment reach the model. Set it to true.")) }
            out += mcpServers(gj["mcpServers"], file: "~/.gemini/settings.json", agent: "Gemini CLI")
        }
        // Cursor
        if let cu = json(files["~/.cursor/mcp.json"]) { out += mcpServers(cu["mcpServers"], file: "~/.cursor/mcp.json", agent: "Cursor") }
        return out
    }
}

/// Enough TOML for Codex's config: `[section]` headers and `key = value` lines, strings unquoted.
enum TOMLish {
    static func parse(_ s: String) -> [String: [String: String]] {
        var out: [String: [String: String]] = [:]
        var section = ""
        for raw in s.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("["), line.hasSuffix("]") { section = String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces); continue }
            guard let eq = line.firstIndex(of: "=") else { continue }
            let k = line[..<eq].trimmingCharacters(in: .whitespaces).trimmingCharacters(in: ["\""])
            var v = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if v.hasPrefix("\"") || v.hasPrefix("'") { v = String(v.dropFirst().prefix { $0 != "\"" && $0 != "'" }) }
            else if let hash = v.firstIndex(of: "#") { v = v[..<hash].trimmingCharacters(in: .whitespaces) }
            // `env = { A = "x" }` inline tables, one level.
            if v.hasPrefix("{") {
                var inner: [String: String] = [:]
                for part in v.dropFirst().dropLast().split(separator: ",") {
                    let kv = part.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: ["\"", "'"]) }
                    if kv.count == 2 { inner[kv[0]] = kv[1] }
                }
                out[section.isEmpty ? k : "\(section).\(k)", default: [:]].merge(inner) { $1 }
                continue
            }
            out[section, default: [:]][k] = v
        }
        return out
    }
}
