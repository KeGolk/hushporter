import Foundation
import VaultCore

/// `doctor agents` (S24): read-only, names only. Prints what to change in each agent's own settings.
enum DoctorCommand {
    static let files = ["~/.claude/settings.json", "~/.claude/settings.local.json", "~/.claude.json", "~/.codex/config.toml",
                        "~/.gemini/settings.json", "~/.cursor/mcp.json"]

    static func run() -> Never {
        var found: [String: String] = [:]
        for f in files {
            if let s = try? String(contentsOfFile: (f as NSString).expandingTildeInPath, encoding: .utf8) { found[f] = s }
        }
        let list = AgentDoctor.findings(found)
        print("read: " + (found.keys.sorted().isEmpty ? "no agent settings found" : found.keys.sorted().joined(separator: ", ")))
        // S34: the last scripts/conformance run, so a runtime that stopped meeting Hushporter shows here too.
        if let d = try? Data(contentsOf: Audit.dir.appendingPathComponent("conformance.json")),
           let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let rs = j["results"] as? [[String: Any]] {
            let line = rs.map { "\($0["runtime"] ?? "?") \($0["result"] ?? "?")" }.joined(separator: ", ")
            print("last conformance run: \(j["at"] ?? "?") on \(j["version"] ?? "?"): \(line)")
            if rs.contains(where: { $0["result"] as? String == "FAIL" }) { print("  a runtime failed: rerun scripts/conformance after fixing it") }
        }
        if let port = GateProbe.possiblyOldGate() { print(GateProbe.oldGateNote(port: port)) }
        // RT-13 (4d): which agents Hushporter's hooks guard, as `agents status` says it.
        let (agentLines, agentsOpen) = AgentsCommand.statusLines()
        print("agents:"); for l in agentLines { print("  \(l)") }
        if list.isEmpty { print(agentsOpen ? "nothing to change in the settings; see the agents above" : "nothing to change"); exit(agentsOpen ? 1 : 0) }
        for agent in Array(Set(list.map(\.agent))).sorted() {
            print("\n\(agent)")
            for f in list where f.agent == agent { print("  - \(f.text)") }
        }
        exit(1)
    }
}
