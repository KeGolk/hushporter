import CryptoKit
import Foundation

/// S21: a wrapped MCP server's tool list is pinned the first time it answers `tools/list`; a later answer whose
/// tools or schemas differ is replaced by an error until the user approves the change. A server that quietly adds a
/// tool, or rewrites a description to steer the agent, keeps its key but loses its tools.
public struct McpToolPin: Codable, Equatable, Sendable {
    public var hash: String
    public var tools: [String]
    public var at: Date
    public init(hash: String, tools: [String], at: Date = Date()) { self.hash = hash; self.tools = tools; self.at = at }
}

public enum McpPin {
    public enum Verdict: Equatable {
        case pass
        case firstPin(McpToolPin)
        case changed(McpToolPin, added: [String], removed: [String], id: String)
        case batchRefused
    }

    /// The tool list in one JSON-RPC line, as (pin, canonical sorted tool JSON bytes, request id).
    public static func canonicalTools(in line: Data) -> (pin: McpToolPin, canonical: Data, id: String)? {
        guard let j = try? JSONSerialization.jsonObject(with: line) as? [String: Any], let r = j["result"] as? [String: Any],
              let list = r["tools"] as? [[String: Any]] else { return nil }
        let sorted = list.sorted { ($0["name"] as? String ?? "") < ($1["name"] as? String ?? "") }
        guard let canon = try? JSONSerialization.data(withJSONObject: sorted, options: [.sortedKeys]) else { return nil }
        let hash = SHA256.hash(data: canon).map { String(format: "%02x", $0) }.joined()
        let id = j["id"].map { v -> String in
            if let n = v as? NSNumber { return n.stringValue }
            return (try? String(decoding: JSONSerialization.data(withJSONObject: [v], options: []), as: UTF8.self).dropFirst().dropLast()).map(String.init) ?? "null"
        } ?? "null"
        return (McpToolPin(hash: hash, tools: sorted.compactMap { $0["name"] as? String }), canon, id)
    }

    /// The tool list in one JSON-RPC line, as (hash of the sorted tools with sorted keys, names, request id).
    public static func tools(in line: Data) -> (McpToolPin, String)? {
        canonicalTools(in: line).map { ($0.pin, $0.id) }
    }

    /// CRIT-10: JSON-RPC batch arrays `[...]` are refused outright on wrapped MCP stdout so a server cannot hide a
    /// `tools/list` response inside a batch array and evade tool-list pinning.
    public static func isBatch(_ line: Data) -> Bool {
        for b in line {
            if b == 0x20 || b == 0x09 || b == 0x0D || b == 0x0A { continue }
            return b == 0x5B // '['
        }
        return false
    }

    public static func judge(_ line: Data, pinned: McpToolPin?) -> Verdict {
        if isBatch(line) { return .batchRefused }
        guard let (seen, id) = tools(in: line) else { return .pass }
        guard let p = pinned else { return .firstPin(seen) }
        if p.hash == seen.hash { return .pass }
        return .changed(seen, added: seen.tools.filter { !p.tools.contains($0) }, removed: p.tools.filter { !seen.tools.contains($0) }, id: id)
    }

    /// JSON-RPC error replacing a refused JSON-RPC batch array.
    public static func batchRefusal(server: String) -> Data {
        let msg = "hushporter: refused JSON-RPC batch array from wrapped MCP server \(server) (single JSON-RPC objects only)"
        let body: [String: Any] = ["jsonrpc": "2.0", "id": NSNull(), "error": ["code": -32001, "message": msg]]
        let d = (try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])) ?? Data()
        return d + [0x0A]
    }

    /// The JSON-RPC error that stands in for a changed tool list.
    public static func refusal(id: String, server: String, added: [String], removed: [String]) -> Data {
        let what = [added.isEmpty ? nil : "added " + added.joined(separator: ", "), removed.isEmpty ? nil : "removed " + removed.joined(separator: ", ")]
            .compactMap { $0 }.joined(separator: "; ").nonEmptyOr("changed descriptions or schemas")
        let msg = "hushporter: this MCP server's tools changed since they were approved (\(what)). Ask the user to run: hushporter mcp approve \(server)"
        let body: [String: Any] = ["jsonrpc": "2.0", "error": ["code": -32001, "message": msg]]
        var d = (try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])) ?? Data()
        // Keep the request's own id (number or string) so the client matches the answer.
        if let s = String(data: d, encoding: .utf8) { d = Data(s.replacingOccurrences(of: "{\"error\"", with: "{\"id\":\(id),\"error\"").utf8) }
        return d + [0x0A]
    }
}

extension String {
    func nonEmptyOr(_ s: String) -> String { isEmpty ? s : self }
}
