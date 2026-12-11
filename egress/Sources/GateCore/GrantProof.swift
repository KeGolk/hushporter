import CryptoKit
import Foundation

/// DPoP proofs for remote consumers (Stand-in section 7.2, RFC 9449): each request carries a one-time proof signed by
/// the grant leaf's key, for this exact method and URL, tied to the grant chain by `ath` and to the rest of the request
/// by `rqh`. A chain copied out of a transcript is useless alone. The Swift twin of protocol/poc/dpop.mjs.
public final class GrantProof: @unchecked Sendable {
    private let lock = NSLock()
    private var seen: [String: Date] = [:]
    private let window: TimeInterval = 60
    private let remember: TimeInterval = 300

    public init() {}

    /// nil when the proof is fresh, unused, for this request and signed by the leaf's key, else why not.
    /// - `publicURL`: where remote consumers reach the swap point; the proof names it, then `/host`, then the target's path.
    /// - `host`: the normalised host the request is for. `target`: its path and query as checked.
    /// - `grant`: the whole `STI-Grant` value. `body` and `contentType` are the request's own.
    public func check(_ proof: String, leafJWK: (x: String, y: String), method: String, publicURL: String, host: String, target: String,
                      grant: String, body: Data, contentType: String?, now: Date, fresh: Bool = true) -> String? {
        do {
            let (header, claims, _) = try GrantJOSE.peek(proof)
            guard header["typ"] as? String == "dpop+jwt", let hj = header["jwk"], !(hj is NSNull) else { return "not a DPoP proof" }
            let key = try GrantJOSE.jwk(hj)
            guard GrantJOSE.thumbprint(key) == GrantJOSE.thumbprint(leafJWK) else { return "DPoP key is not the grant holder" }
            _ = try GrantJOSE.verify(proof, key: key)
            let m = method.uppercased()
            guard claims["htm"] as? String == m else { return "DPoP proof is for another method" }
            guard let url = GrantProof.normalise(publicURL + "/" + host + target) else { return "DPoP proof is for another URL" }
            // Scheme and host compare without regard to case; the rest exactly, and the claim carries no query or fragment.
            guard let claimed = claims["htu"] as? String, !claimed.utf8.contains(0x3F), !claimed.utf8.contains(0x23),
                  let c = GrantProof.normalise(claimed, encode: false), c.htu == url.htu else { return "DPoP proof is for another URL" }
            guard claims["ath"] as? String == GrantJOSE.sha256u(grant) else { return "DPoP proof is for another grant" }
            let rqh = GrantProof.requestHash(method: m, pathAndQuery: url.pathAndQuery, body: body, contentType: contentType ?? "")
            guard claims["rqh"] as? String == rqh else { return "DPoP proof is for another query, body or content type" }
            // `fresh` false: the same request again after a person approved it, whose proof was fresh and unused when
            // it arrived (Gate.decide with Request.approved).
            guard !fresh || GrantJOSE.number(claims["iat"]).map({ abs(now.timeIntervalSince1970 - $0) <= window }) == true else { return "DPoP proof too old or from the future" }
            guard let jti = claims["jti"] as? String, !jti.isEmpty, jti.utf16.count <= 128 else { return "DPoP proof has no jti" }
            guard fresh else { return nil }
            return lock.withLock {
                seen = seen.filter { now.timeIntervalSince($0.value) <= remember }
                if seen[jti] != nil { return "DPoP proof was already used" }
                seen[jti] = now
                return nil
            }
        } catch let e as GrantError {
            return e.reason
        } catch {
            return "DPoP proof unreadable"
        }
    }

    /// Base64url SHA-256 of the JSON array [method, path with query, hex SHA-256 of the body, Content-Type trimmed and
    /// lowercased or ""], written the way JavaScript's JSON.stringify writes it, so both sides hash the same bytes.
    static func requestHash(method: String, pathAndQuery: String, body: Data, contentType: String) -> String {
        let digest = SHA256.hash(data: body).map { String(format: "%02x", $0) }.joined()
        let ct = Gate.fieldText(contentType)   // C44: spaces and tabs trimmed, A to Z folded, nothing else
        let json = "[" + [method, pathAndQuery, digest, ct].map(jsonString).joined(separator: ",") + "]"
        return GrantJOSE.sha256u(json)
    }

    /// JSON.stringify for a string: quotes, backslash and control characters escaped, the slash and every other
    /// character left as it is.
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
                if u.value < 0x20 { out += String(format: "\\u%04x", u.value) } else { out.unicodeScalars.append(u) }
            }
        }
        return out + "\""
    }

    /// The URL as `new URL(...)` would hand it to dpop.mjs: `htu` is scheme and host lowercased, a default port
    /// dropped, the path, no query or fragment; `pathAndQuery` is what rqh covers. Characters a URL parser would
    /// percent-encode are encoded the same way. Dot segments are not resolved: the caller refuses a path that has any
    /// before it gets here. nil for anything but http or https with a host.
    static func normalise(_ url: String, encode doEncode: Bool = true) -> (htu: String, pathAndQuery: String)? {
        // Bytes, not Characters: a combining mark after "/" or "?" must not glue itself to it.
        let b = Array(url.utf8)
        guard let sep = (0..<max(b.count - 2, 0)).first(where: { b[$0] == 0x3A && b[$0 + 1] == 0x2F && b[$0 + 2] == 0x2F }) else { return nil }
        let scheme = String(decoding: b[..<sep], as: UTF8.self).lowercased()
        guard scheme == "https" || scheme == "http" else { return nil }
        let rest = Array(b[(sep + 3)...])
        let authEnd = rest.firstIndex(where: { $0 == 0x2F || $0 == 0x3F || $0 == 0x23 }) ?? rest.count
        var authority = String(decoding: rest[..<authEnd], as: UTF8.self).lowercased()
        if authority.isEmpty || authority.utf8.contains(0x40) { return nil }
        if (scheme == "https" && authority.hasSuffix(":443")) || (scheme == "http" && authority.hasSuffix(":80")) {
            authority = String(authority.dropLast(scheme == "https" ? 4 : 3))
        }
        var tail = rest[authEnd...]
        if let hash = tail.firstIndex(of: 0x23) { tail = tail[..<hash] }
        let q = tail.firstIndex(of: 0x3F)
        let rawPath = String(decoding: q.map { tail[..<$0] } ?? tail, as: UTF8.self)
        let rawQuery = q.map { String(decoding: tail[tail.index(after: $0)...], as: UTF8.self) }
        let path = rawPath.isEmpty ? "/" : doEncode ? encode(rawPath, pathSet: true) : rawPath
        let query = rawQuery.flatMap { $0.isEmpty ? nil : "?" + encode($0, pathSet: false) } ?? ""
        return ("\(scheme)://\(authority)\(path)", path + query)
    }

    /// WHATWG percent-encode sets: C0 controls, space, `"`, `<`, `>` and bytes above `~` everywhere; also `` ` ``, `{` and
    /// `}` in a path, and `'` in a query (special schemes).
    private static func encode(_ s: String, pathSet: Bool) -> String {
        var out = ""
        for b in s.utf8 {
            let bad = b <= 0x20 || b > 0x7E || b == 0x22 || b == 0x3C || b == 0x3E
                || (pathSet ? (b == 0x60 || b == 0x7B || b == 0x7D) : b == 0x27)
            out += bad ? String(format: "%%%02X", b) : String(UnicodeScalar(b))
        }
        return out
    }
}
