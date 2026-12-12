import CryptoKit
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

    nonisolated static let pendingMacAccount = "_mcp_pending_mac"
    nonisolated static var pendingDir: URL { Audit.dir.appendingPathComponent("mcp-pending", isDirectory: true) }
    nonisolated static func pendingFile(_ server: String) -> URL { pendingDir.appendingPathComponent(Audit.sha256(Data(server.utf8)).prefix(16) + ".json") }

    nonisolated static func pendingMacKey(create: Bool) -> SymmetricKey? {
        if let d = Keychain.read(pendingMacAccount), d.count == 32 { return SymmetricKey(data: d) }
        guard create else { return nil }
        let k = SymmetricKey(size: .bits256)
        let raw = k.withUnsafeBytes { Data($0) }
        guard (try? Keychain.write(pendingMacAccount, raw, label: "hushporter: mcp pending mac")) != nil else { return nil }
        return k
    }

    nonisolated static func pendingMAC(server: String, hash: String, canonical: Data, key: SymmetricKey) -> String {
        var msg = Data("hushporter-mcp-pending-v1\0".utf8)
        msg.append(Data(server.utf8))
        msg.append(0)
        msg.append(Data(hash.utf8))
        msg.append(0)
        msg.append(canonical)
        return HMAC<SHA256>.authenticationCode(for: msg, using: key).map { String(format: "%02x", $0) }.joined()
    }

    nonisolated static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8), bb = Array(b.utf8)
        guard ab.count == bb.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<ab.count { diff |= ab[i] ^ bb[i] }
        return diff == 0
    }

    /// S21, on each line the server writes: pin its first tool list, pass the same list, refuse JSON-RPC batches
    /// (`CRIT-10`), and replace a changed tool list with an error, saving an HMAC-authenticated pending record.
    nonisolated static func pinFilter(_ server: String, _ line: Data) -> Data {
        var p = Store.policy()
        switch McpPin.judge(line, pinned: p.settings.mcpPins?[server]) {
        case .pass: return line
        case .batchRefused:
            Audit.log(.init(kind: "rule", program: server, outcome: "refused", reason: "MCP server sent JSON-RPC batch array (refused)"))
            return McpPin.batchRefusal(server: server)
        case .firstPin(let pin):
            p.settings.mcpPins = (p.settings.mcpPins ?? [:]).merging([server: pin]) { $1 }
            try? Store.save(p)
            Audit.log(.init(kind: "rule", program: server, outcome: "allowed", reason: "MCP tools pinned: " + pin.tools.joined(separator: ", ")))
            return line
        case .changed(let seen, let added, let removed, let id):
            try? FileManager.default.createDirectory(at: pendingDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            if let canon = McpPin.canonicalTools(in: line)?.canonical, let macKey = pendingMacKey(create: true) {
                let mac = pendingMAC(server: server, hash: seen.hash, canonical: canon, key: macKey)
                let rec: [String: Any] = ["server": server, "hash": seen.hash, "tools": seen.tools,
                                          "canonical": canon.base64EncodedString(), "mac": mac]
                if let d = try? JSONSerialization.data(withJSONObject: rec) {
                    FileManager.default.createFile(atPath: pendingFile(server).path, contents: d, attributes: [.posixPermissions: 0o600])
                }
            }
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
              let recServer = j["server"] as? String, recServer == server,
              let hash = j["hash"] as? String,
              let canonB64 = j["canonical"] as? String, let canon = Data(base64Encoded: canonB64),
              let mac = j["mac"] as? String,
              let macKey = pendingMacKey(create: false) else { fail("no verified changed tool list waits for \(server)", code: 65) }
        // CRIT-10: verify Keychain HMAC and recompute SHA-256 + tool names from canonical bytes so forged mcp-pending files fail.
        let expectMAC = pendingMAC(server: server, hash: hash, canonical: canon, key: macKey)
        let recomputedHash = SHA256.hash(data: canon).map { String(format: "%02x", $0) }.joined()
        guard constantTimeEqual(mac, expectMAC), constantTimeEqual(hash, recomputedHash),
              let rawTools = (try? JSONSerialization.jsonObject(with: canon)) as? [[String: Any]] else {
            fail("refused: pending MCP tool list for \(server) failed integrity verification", code: 77)
        }
        let tools = rawTools.compactMap { $0["name"] as? String }
        var p = Store.policy()
        let old = p.settings.mcpPins?[server]?.tools ?? []
        let added = tools.filter { !old.contains($0) }, removed = old.filter { !tools.contains($0) }
        var rows: [(String, String)] = [
            ("Server", server),
            ("Added", added.joined(separator: ", ").nonEmpty ?? "none"),
            ("Removed", removed.joined(separator: ", ").nonEmpty ?? "none"),
        ]
        if added.isEmpty && removed.isEmpty {
            rows.append(("Changes", "tool descriptions or parameter schemas changed (names unchanged)"))
        }
        rows.append(("Tools now", tools.joined(separator: ", ")))
        rows.append(("SHA-256", String(recomputedHash.prefix(16)) + "…"))
        guard ConfirmFlow.present(symbol: "puzzlepiece.extension.fill", title: "Approve the new tools of \((server as NSString).lastPathComponent)?",
                                  subtitle: "Its tool list changed since you approved it. Approve only if you updated the server yourself.",
                                  rows: rows,
                                  action: "Approve with Touch ID", reason: "approve the new tools of an MCP server") else { fail("cancelled", code: 77) }
        p.settings.mcpPins = (p.settings.mcpPins ?? [:]).merging([server: McpToolPin(hash: recomputedHash, tools: tools)]) { $1 }
        do { try Store.save(p) } catch { fail("\(error)") }
        try? FileManager.default.removeItem(at: pendingFile(server))
        Audit.log(.init(kind: "rule", program: server, outcome: "allowed", reason: "MCP tools approved: " + tools.joined(separator: ", ")))
        print("approved: \(server) now has \(tools.count) tools; restart the agent session to load them")
        exit(0)
    }
}
