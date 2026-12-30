import Foundation

/// S12: an OpenAPI 3 description (JSON) turned into named tools for the MCP server and operation rules for the gate.
/// The tools file is only what the agent is offered; the rules in the policy are what the gate enforces.
public struct ApiTools: Codable, Equatable, Sendable {
    /// Conservative segment-wise overlap check between two OpenAPI path templates (a `{param}` matches any segment).
    /// Segments are percent-decoded before comparing so `/users/%6de` cannot evade an overlap check against `/users/me`,
    /// and what follows a `?` or `#` is left out, as the gate leaves it out.
    public static func pathsOverlap(_ a: String, _ b: String) -> Bool {
        let norm = { (p: String) -> [String] in
            p.prefix { $0 != "?" && $0 != "#" }.split(separator: "/").map { seg in
                let raw = String(seg)
                return (raw.removingPercentEncoding ?? raw).lowercased()
            }
        }
        let sa = norm(a), sb = norm(b)
        guard sa.count == sb.count else { return false }
        for (x, y) in zip(sa, sb) {
            let xVar = x.hasPrefix("{") && x.hasSuffix("}")
            let yVar = y.hasPrefix("{") && y.hasSuffix("}")
            if !xVar && !yVar && x != y { return false }
        }
        return true
    }

    public struct Param: Codable, Equatable, Sendable { public var name, location: String; public var required: Bool }
    public struct Tool: Codable, Equatable, Sendable {
        public var name, method, path, description: String
        public var params: [Param]
        public var body: Bool
    }
    public var api, key, base: String
    public var tools: [Tool]

    public enum Failure: Error, CustomStringConvertible {
        case notJSON, noServer, noPaths, hostNotBound(String, String)
        public var description: String {
            switch self {
            case .notJSON: "the description must be OpenAPI 3 JSON (convert YAML first: yq -o json spec.yaml > spec.json)"
            case .noServer: "the description has no https server URL; pass one with --base https://HOST/PATH"
            case .noPaths: "the description has no operations"
            case .hostNotBound(let k, let h): "\(k) is not bound to \(h); run: hushporter rule \(k) hosts \(h)"
            }
        }
    }

    static let methods = ["get", "put", "post", "delete", "patch", "head", "options"]
    public static let reads = ApprovalCard.readMethods

    /// Reads first, everything else asks: a destructive verb is never sent without a person's yes by default.
    public static func defaultPolicy(_ method: String) -> String { reads.contains(method.uppercased()) ? "allow" : "ask" }

    public static func parse(_ spec: Data, api: String, key: String, base override: String? = nil) throws -> ApiTools {
        guard let j = try? JSONSerialization.jsonObject(with: spec) as? [String: Any] else { throw Failure.notJSON }
        let server = override ?? ((j["servers"] as? [[String: Any]])?.first?["url"] as? String)
        guard let s = server, let u = URLComponents(string: s), u.scheme == "https", u.host != nil, u.user == nil else { throw Failure.noServer }
        let base = s.hasSuffix("/") ? String(s.dropLast()) : s
        guard let paths = j["paths"] as? [String: Any], !paths.isEmpty else { throw Failure.noPaths }
        var tools: [Tool] = [], used = Set<String>()
        for (path, v) in paths.sorted(by: { $0.key < $1.key }) {
            guard path.hasPrefix("/"), let item = v as? [String: Any] else { continue }
            let shared = item["parameters"] as? [[String: Any]] ?? []
            for m in methods { guard let op = item[m] as? [String: Any] else { continue }
                var name = toolName(api, op["operationId"] as? String ?? "\(m)_\(path)")
                while used.contains(name) { name += "_" }
                used.insert(name)
                let params = (shared + (op["parameters"] as? [[String: Any]] ?? [])).compactMap { p -> Param? in
                    guard let n = p["name"] as? String, let loc = p["in"] as? String, ["path", "query", "header"].contains(loc),
                          n.range(of: "^[A-Za-z0-9_.-]{1,64}$", options: .regularExpression) != nil else { return nil }
                    return Param(name: n, location: loc, required: loc == "path" || (p["required"] as? Bool ?? false))
                }
                let text = (op["summary"] as? String) ?? (op["description"] as? String) ?? ""
                // The description is the API author's text going into the model: one line, short.
                let line = Display.safe(text).replacingOccurrences(of: "\n", with: " ")
                tools.append(Tool(name: name, method: m.uppercased(), path: path,
                                  description: String(line.prefix(300)), params: params, body: op["requestBody"] != nil))
            }
        }
        guard !tools.isEmpty else { throw Failure.noPaths }
        return ApiTools(api: api, key: key, base: base, tools: tools)
    }

    static func toolName(_ api: String, _ raw: String) -> String {
        let s = (api + "_" + raw).map { $0.isLetter && $0.isASCII || $0.isNumber || $0 == "_" || $0 == "-" ? $0 : "_" }
        return String(String(s).prefix(64))
    }

    /// The path the gate sees: the server's base path plus the operation's template.
    public var basePath: String { URLComponents(string: base)?.path ?? "" }
    public var host: String { URLComponents(string: base)?.host?.lowercased() ?? "" }

    /// The rules for these operations, keeping any policy the user already set for the same method and path.
    public func operations(keeping old: [ApiOp]) -> [ApiOp] {
        var out = old
        for t in tools {
            let p = basePath + t.path
            if !out.contains(where: { $0.method == t.method && $0.path == p }) { out.append(ApiOp(method: t.method, path: p, policy: ApiTools.defaultPolicy(t.method))) }
        }
        return out
    }

    /// The rules left when this API is removed.
    public func without(_ ops: [ApiOp]) -> [ApiOp] {
        ops.filter { o in !tools.contains { $0.method == o.method && basePath + $0.path == o.path } }
    }
}
