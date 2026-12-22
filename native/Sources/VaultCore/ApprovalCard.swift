import CryptoKit
import Foundation

/// The card a swap point shows the approver for one held request (SPEC 8). It carries no value: the key appears by
/// name only, the body only as its SHA-256 and length.
public struct ApprovalCard: Equatable, Sendable {
    public let name: String
    /// `local`, or `grant:` + sub + `:` + jti for a remote request.
    public let consumer: String
    public let method: String
    /// `https://` and the host.
    public let origin: String
    /// The whole target, query included.
    public let path: String
    public let bodySHA256: String
    public let bodyBytes: Int
    /// The agent's reason after `AgentSays.clean`, nil when there was none.
    public let agentSays: String?
    /// How many characters `AgentSays.clean` took out of the reason; the card says so.
    public let agentSaysHidden: Int
    public let exposure: String

    public init(name: String, consumer: String, method: String, origin: String, path: String, bodySHA256: String,
                bodyBytes: Int, agentSays: String?, agentSaysHidden: Int = 0, exposure: String = "E0") {
        self.name = name; self.consumer = consumer; self.method = method.uppercased(); self.origin = origin
        self.path = path; self.bodySHA256 = bodySHA256; self.bodyBytes = bodyBytes; self.agentSays = agentSays
        self.agentSaysHidden = agentSaysHidden; self.exposure = exposure
    }

    /// SHA-256 hex of the JSON array `[name, consumer, method, origin, path, body_sha256]`, written the way
    /// JavaScript's JSON.stringify writes it (no spaces, `/` and non-ASCII left as they are).
    public var digest: String {
        let json = "[" + [name, consumer, method, origin, path, bodySHA256].map(Self.jsonString).joined(separator: ",") + "]"
        return SHA256.hash(data: Data(json.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// GET and HEAD: the only requests an approval may be remembered for. OPTIONS is a write here, as the gate's
    /// `Gate.isWrite` and the pass have it, so it is approved once (SPEC 8 allows remembering it; this gate does not).
    public static let readMethods: Set<String> = ["GET", "HEAD"]
    public var isRead: Bool { Self.readMethods.contains(method) }

    /// The catalog key of a local request's title: "Allow an OPTIONS with K?" before a vowel, "Allow a POST with K?".
    public var localTitleKey: String {
        "AEIOU".contains(method.first ?? "X") ? "Allow an %1$@ with %2$@?" : "Allow a %1$@ with %2$@?"
    }

    /// Whether the card offers to remember its answer: reads only, and never for a key marked "always ask", whose
    /// answers the gate does not remember (SPEC 8.2).
    public static func offersRemember(method: String, alwaysAsk: Bool) -> Bool {
        !alwaysAsk && readMethods.contains(method)
    }

    /// The agent's name for the card's title: the grant's `sub`, or nil for a local request.
    public var agentName: String? { grant?.sub }
    public var grant: (sub: String, jti: String)? {
        guard consumer.hasPrefix("grant:") else { return nil }
        let rest = consumer.dropFirst("grant:".count)
        // The jti is the part after the last colon, so a sub may hold colons.
        guard let i = rest.lastIndex(of: ":") else { return (String(rest), "") }
        return (String(rest[..<i]), String(rest[rest.index(after: i)...]))
    }

    static func jsonString(_ s: String) -> String {
        var out = "\""
        for u in s.unicodeScalars {
            switch u {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if u.value < 0x20 || (0xD800...0xDFFF).contains(u.value) { out += String(format: "\\u%04x", u.value) }
                else { out.unicodeScalars.append(u) }
            }
        }
        return out + "\""
    }
}

/// The `STI-Reason` header as the card shows it (SPEC 8).
public enum AgentSays {
    /// Percent-decoded UTF-8; nil when there is no header or it does not decode.
    public static func decode(_ header: String?) -> String? { decodeCounting(header)?.text }

    /// `decode`, plus how many hidden characters it took out.
    public static func decodeCounting(_ header: String?) -> (text: String, removed: Int)? {
        guard let header, let s = header.removingPercentEncoding else { return nil }
        return cleanCounting(s)
    }

    /// The whole header, cleaned and not cut, for a log that masks it first.
    public static func decodeWhole(_ header: String) -> String? { header.removingPercentEncoding.map { cleanCounting($0, limit: .max).text } }

    /// Control, zero-width and bidi characters go, each run replaced by one space; cut to 500 code points.
    public static func clean(_ s: String) -> String { cleanCounting(s).text }

    /// `clean`, plus how many of those characters it took out (text cut at 500 is not counted: it was not hidden).
    public static func cleanCounting(_ s: String, limit: Int = 500) -> (text: String, removed: Int) {
        var out = String.UnicodeScalarView()
        var inRun = false
        var removed = 0
        for u in s.unicodeScalars {
            let v = u.value
            let bad = v <= 0x1F || (0x7F...0x9F).contains(v) || (0x200B...0x200F).contains(v) || (0x2028...0x202E).contains(v)
                || (0x2060...0x2069).contains(v) || v == 0xFEFF
            if bad {
                removed += 1
                if !inRun { out.append(" ") }
                inRun = true
                continue
            }
            inRun = false
            out.append(u)
        }
        return (String(String.UnicodeScalarView(out.prefix(limit))), removed)
    }
}
