import Foundation

/// S16: a header value built from several vault values. `{value}` is the grant's own value, `{key:NAME}` another key
/// handed to the gate with it, `{base64:...}` the base64 of whatever is inside, so `Basic {base64:{key:API_USER}:{value}}`
/// is HTTP basic auth from two keys. Any other text is literal.
public enum Template {
    public struct Bad: Error, CustomStringConvertible { public let description: String }

    /// `{timestamp}` is the request's Unix time, the same one an HMAC signer signs (S8).
    public static func render(_ t: String, value: String, extra: [String: String], now: Date = Date()) throws -> String {
        var out = "", i = t.startIndex
        while i < t.endIndex {
            guard t[i] == "{" else { out.append(t[i]); i = t.index(after: i); continue }
            var depth = 0, j = i
            repeat {
                if t[j] == "{" { depth += 1 } else if t[j] == "}" { depth -= 1 }
                j = t.index(after: j)
            } while depth > 0 && j < t.endIndex
            guard depth == 0 else { throw Bad(description: "unclosed { in \(t)") }
            let inner = String(t[t.index(after: i)..<t.index(before: j)])
            if inner == "value" { out += value }
            else if inner == "timestamp" { out += String(Int(now.timeIntervalSince1970)) }
            else if inner.hasPrefix("key:") {
                let n = String(inner.dropFirst(4))
                guard let v = extra[n] else { throw Bad(description: "\(n) was not given to the gate") }
                out += v
            } else if inner.hasPrefix("base64:") {
                out += Data(try render(String(inner.dropFirst(7)), value: value, extra: extra, now: now).utf8).base64EncodedString()
            } else { throw Bad(description: "unknown {\(inner)} in a header template") }
            i = j
        }
        return out
    }

    /// Key names a template reads with `{key:NAME}`.
    public static func references(_ t: String) -> [String] {
        let re = try! NSRegularExpression(pattern: #"\{key:([A-Za-z0-9_]+)\}"#)
        return re.matches(in: t, range: NSRange(t.startIndex..., in: t)).compactMap { Range($0.range(at: 1), in: t).map { String(t[$0]) } }
    }

    /// A format with anything beyond one plain `{value}` is built by the gate; the agent sends the placeholder alone.
    public static func isBuilt(_ format: String) -> Bool { format != "{value}" && (format.contains("{key:") || format.contains("{base64:")) }
}
