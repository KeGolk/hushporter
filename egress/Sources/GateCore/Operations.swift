import Foundation

/// S12: one imported API operation and what the gate does with it. The gate enforces these, not the MCP server, so
/// an agent that skips the named tool and calls `http_request` with the same method and path meets the same rule.
public struct ApiOperation: Codable, Equatable, Sendable {
    public var method: String
    /// The OpenAPI path template, like `/repos/{owner}/{repo}/issues`; `{x}` matches one non-empty segment.
    public var path: String
    /// "allow", "ask" (held for approval) or "block".
    public var policy: String
    public init(method: String, path: String, policy: String) { self.method = method.uppercased(); self.path = path; self.policy = policy }

    private static func normalizeSegments(_ raw: String) -> [String] {
        var pathPart = String(raw.split(separator: "?", maxSplits: 1).first ?? "")
        while pathPart.count > 1 && pathPart.hasSuffix("/") { pathPart.removeLast() }
        return pathPart.split(separator: "/", omittingEmptySubsequences: false).map { seg in
            let s = String(seg)
            return (s.removingPercentEncoding ?? s).lowercased()
        }
    }

    public func matches(method m: String, path p: String) -> Bool {
        guard m.uppercased() == method else { return false }
        let want = Self.normalizeSegments(path)
        let got = Self.normalizeSegments(p)
        guard want.count == got.count else { return false }
        return zip(want, got).allSatisfy { w, g in
            w.hasPrefix("{") && w.hasSuffix("}") ? !g.isEmpty : w == g
        }
    }

    /// The most specific match wins: fewer `{x}` segments, so `/users/me` beats `/users/{id}`.
    public static func match(_ ops: [ApiOperation], method: String, path: String) -> ApiOperation? {
        ops.filter { $0.matches(method: method, path: path) }
            .min { $0.path.filter { $0 == "{" }.count < $1.path.filter { $0 == "{" }.count }
    }
}
