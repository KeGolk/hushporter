import CryptoKit
import Foundation

/// AWS Signature Version 4 (ROADMAP S8). The agent's SDK signs with a placeholder secret; the gate checks the
/// access key id, then re-signs with the real secret. The secret never leaves the gate.
/// ponytail: header signing only. Presigned URLs, aws-chunked streaming bodies and SigV4A are refused.
/// Canonical URI uses the path as sent, which matches S3 and every path made of unreserved characters.
public enum SigV4 {
    static func hex(_ d: some Sequence<UInt8>) -> String { d.map { String(format: "%02x", $0) }.joined() }
    static func sha256(_ d: Data) -> String { hex(SHA256.hash(data: d)) }
    static func hmac(_ key: Data, _ msg: String) -> Data { Data(HMAC<SHA256>.authenticationCode(for: Data(msg.utf8), using: SymmetricKey(data: key))) }

    public static func signingKey(secret: String, date: String, region: String, service: String) -> Data {
        let k = hmac(Data("AWS4\(secret)".utf8), date)
        return hmac(hmac(hmac(k, region), service), "aws4_request")
    }

    static func encode(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")) ?? s
    }

    static func canonicalQuery(_ q: String) -> String {
        var pairs: [(String, String)] = []
        for pair in q.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let k = String(kv[0]).removingPercentEncoding ?? String(kv[0])
            let v = kv.count > 1 ? (String(kv[1]).removingPercentEncoding ?? String(kv[1])) : ""
            pairs.append((encode(k), encode(v)))
        }
        pairs.sort { a, b in a.0 == b.0 ? a.1 < b.1 : a.0 < b.0 }
        return pairs.map { "\($0.0)=\($0.1)" }.joined(separator: "&")
    }

    /// Returns the Authorization header value for the request, signing exactly `signed` headers.
    public static func authorization(method: String, host: String, path: String, headers: [String: String], signed: [String],
                                     body: Data, accessKey: String, secret: String, region: String, service: String) -> String? {
        guard let amzDate = headers.first(where: { $0.key.lowercased() == "x-amz-date" })?.value, amzDate.count == 16 else { return nil }
        let date = String(amzDate.prefix(8))
        let parts = path.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let uri = parts.first.map(String.init).flatMap { $0.isEmpty ? nil : $0 } ?? "/"
        let query = parts.count > 1 ? canonicalQuery(String(parts[1])) : ""
        var lower: [String: String] = [:]
        for (k, v) in headers { lower[k.lowercased()] = v.split(whereSeparator: \.isWhitespace).joined(separator: " ") }
        lower["host"] = host
        let names = signed.map { $0.lowercased() }.sorted()
        guard names.contains("host"), names.allSatisfy({ lower[$0] != nil }) else { return nil }
        let payload = lower["x-amz-content-sha256"] ?? sha256(body)
        guard payload != "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", !payload.hasPrefix("STREAMING-") else { return nil }
        let canonical = [method.uppercased(), uri, query, names.map { "\($0):\(lower[$0]!)\n" }.joined(), names.joined(separator: ";"), payload].joined(separator: "\n")
        let scope = "\(date)/\(region)/\(service)/aws4_request"
        let toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(Data(canonical.utf8))].joined(separator: "\n")
        let sig = hex(hmac(signingKey(secret: secret, date: date, region: region, service: service), toSign))
        return "AWS4-HMAC-SHA256 Credential=\(accessKey)/\(scope), SignedHeaders=\(names.joined(separator: ";")), Signature=\(sig)"
    }

    /// Parses `AWS4-HMAC-SHA256 Credential=AKID/date/region/service/aws4_request, SignedHeaders=a;b, Signature=...`.
    public static func parse(_ v: String) -> (accessKey: String, region: String, service: String, signed: [String])? {
        guard v.hasPrefix("AWS4-HMAC-SHA256 ") else { return nil }
        var fields: [String: String] = [:]
        for f in v.dropFirst(17).split(separator: ",") {
            let kv = f.trimmingCharacters(in: .whitespaces).split(separator: "=", maxSplits: 1)
            if kv.count == 2 { fields[String(kv[0])] = String(kv[1]) }
        }
        guard let cred = fields["Credential"]?.split(separator: "/"), cred.count == 5, let sh = fields["SignedHeaders"] else { return nil }
        return (String(cred[0]), String(cred[2]), String(cred[3]), sh.split(separator: ";").map(String.init))
    }

    // MARK: Stand-in 5.2, the SigV4 site

    /// RFC 3986 unreserved characters stay, every other byte is %XX in upper case (`/` too unless `slash` is false).
    static func uriEncode(_ s: String, slash: Bool = true) -> String {
        var out = ""
        for b in s.utf8 {
            let c = Character(Unicode.Scalar(b))
            if (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) || (b >= 0x30 && b <= 0x39) || "-._~".contains(c) || (!slash && b == 0x2F) { out.append(c) }
            else { out += String(format: "%%%02X", b) }
        }
        return out
    }

    /// decodeURIComponent: nil on a bad escape or bytes that are not UTF-8.
    static func decode(_ s: String) -> String? {
        var bytes: [UInt8] = [], i = s.utf8.startIndex
        let u = s.utf8
        while i < u.endIndex {
            if u[i] == 0x25 {
                let a = u.index(after: i)
                guard a < u.endIndex, u.index(after: a) < u.endIndex, let v = UInt8(String(decoding: u[a...u.index(after: a)], as: UTF8.self), radix: 16) else { return nil }
                bytes.append(v); i = u.index(i, offsetBy: 3)
            } else { bytes.append(u[i]); i = u.index(after: i) }
        }
        return String(validating: bytes, as: UTF8.self)
    }

    /// Whether every path segment and query name and value is already encoded the way AWS canonicalises it, so what is
    /// signed is what AWS reads.
    public static func canonicalTarget(_ target: String) -> Bool {
        let parts = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        let seg = { (x: String) -> Bool in decode(x).map { uriEncode($0) == x } ?? false }
        guard parts[0].split(separator: "/", omittingEmptySubsequences: false).allSatisfy({ seg(String($0)) }) else { return false }
        guard parts.count == 2 else { return true }
        guard !parts[1].isEmpty else { return false }
        return parts[1].split(separator: "&", omittingEmptySubsequences: false).allSatisfy { p in
            let kv = p.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            return !kv[0].isEmpty && seg(kv[0]) && seg(kv.count > 1 ? kv[1] : "")
        }
    }

    /// Stand-in 1.0.3 (5.2): the services that sign the path as sent and always send the payload hash.
    public static let s3Family: Set<String> = ["s3", "s3-outposts", "s3-object-lambda", "s3express"]

    /// The canonical path: the S3 family signs it as sent; other services encode it once more.
    static func canonicalURI(_ path: String, service: String) -> String {
        s3Family.contains(service) ? path : uriEncode(path, slash: false)
    }

    /// The Authorization for one request, as the reference signs it (protocol/poc/sigv4.mjs): `headers` as sent, `sign`
    /// the lowercase names to sign (`host` always). S3 signs the path as it is; other services encode it once more.
    public static func standIn(method: String, host: String, target: String, headers: [(String, String)], body: Data, accessKeyId: String,
                               secret: String, region: String, service: String, amzDate: String, sign: [String]) -> String {
        let parts = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        let uri = canonicalURI(parts[0], service: service)
        let q = (parts.count > 1 ? parts[1] : "").split(separator: "&").map { p -> (String, String) in
            let kv = p.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            return (kv[0], kv.count > 1 ? kv[1] : "")
        }.sorted { a, b in a.0 == b.0 ? Array(a.1.utf8).lexicographicallyPrecedes(Array(b.1.utf8)) : Array(a.0.utf8).lexicographicallyPrecedes(Array(b.0.utf8)) }
            .map { "\($0.0)=\($0.1)" }.joined(separator: "&")
        var all: [String: [String]] = ["host": [host]]
        for (h, v) in headers {
            let l = h.lowercased()
            if l != "host", sign.contains(l) { all[l, default: []].append(v.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" }).joined(separator: " ")) }
        }
        let names = all.keys.sorted()
        let canonical = [method, uri, q, names.map { "\($0):\(all[$0]!.joined(separator: ","))\n" }.joined(), names.joined(separator: ";"), sha256(body)].joined(separator: "\n")
        let date = String(amzDate.prefix(8)), scope = "\(date)/\(region)/\(service)/aws4_request"
        let toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(Data(canonical.utf8))].joined(separator: "\n")
        let sig = hex(hmac(signingKey(secret: secret, date: date, region: region, service: service), toSign))
        return "AWS4-HMAC-SHA256 Credential=\(accessKeyId)/\(scope), SignedHeaders=\(names.joined(separator: ";")), Signature=\(sig)"
    }

    /// The agent's Authorization: its handle as the access key id, a date, region and service, a signature not checked.
    static let agentAuth = try! NSRegularExpression(pattern: "^AWS4-HMAC-SHA256 Credential=([^/\\s,]+)/(\\d{8})/([a-z0-9-]+)/([a-z0-9-]+)/aws4_request, ?SignedHeaders=[a-z0-9;-]+, ?Signature=[0-9a-f]{64}$")
    static func agent(_ v: String) -> (handle: String, region: String, service: String)? {
        guard let m = agentAuth.firstMatch(in: v, range: NSRange(v.startIndex..., in: v)) else { return nil }
        let g = { (i: Int) in Range(m.range(at: i), in: v).map { String(v[$0]) } ?? "" }
        return (g(1), g(3), g(4))
    }

    /// `yyyymmddThhmmssZ` in UTC.
    static func amzDate(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
        return f.string(from: d)
    }
}
