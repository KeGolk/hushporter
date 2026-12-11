import CryptoKit
import Foundation

/// S20: a relay token copied out of a cloud transcript is useless without the consumer's private key. A consumer bound
/// to a key thumbprint (RFC 7638) must send a DPoP proof (RFC 9449) with every request: an ES256 JWT over the method,
/// the path and the time, signed by that key, used once.
public final class DPoP: @unchecked Sendable {
    let lock = NSLock()
    var seen: [String: Date] = [:]
    public init() {}

    static func b64url(_ s: Substring) -> Data? {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)
    }

    static func enc(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// RFC 7638 thumbprint of a P-256 JWK.
    public static func thumbprint(x: String, y: String) -> String {
        enc(Data(SHA256.hash(data: Data(#"{"crv":"P-256","kty":"EC","x":"\#(x)","y":"\#(y)"}"#.utf8))))
    }

    /// nil when the proof is good for this method and path, else why not. `accessToken`: the relay token the request
    /// carries; the proof must bind it in `ath` (L6, RFC 9449 section 4.2), so a proof cannot travel with another token.
    public func check(_ proof: String, jkt: String, method: String, path: String, accessToken: String? = nil, now: Date = Date()) -> String? {
        let p = proof.split(separator: ".", omittingEmptySubsequences: false)
        guard p.count == 3, let hd = DPoP.b64url(p[0]), let cd = DPoP.b64url(p[1]), let sd = DPoP.b64url(p[2]),
              let h = try? JSONSerialization.jsonObject(with: hd) as? [String: Any],
              let c = try? JSONSerialization.jsonObject(with: cd) as? [String: Any] else { return "DPoP proof unreadable" }
        guard h["typ"] as? String == "dpop+jwt", h["alg"] as? String == "ES256", let jwk = h["jwk"] as? [String: Any],
              jwk["kty"] as? String == "EC", jwk["crv"] as? String == "P-256", let x = jwk["x"] as? String, let y = jwk["y"] as? String,
              let xd = DPoP.b64url(Substring(x)), let yd = DPoP.b64url(Substring(y)), xd.count == 32, yd.count == 32 else { return "DPoP proof must be ES256 with a P-256 jwk" }
        guard DPoP.thumbprint(x: x, y: y) == jkt else { return "DPoP key is not the one bound to this relay" }
        guard let key = try? P256.Signing.PublicKey(x963Representation: Data([0x04]) + xd + yd),
              let sig = try? P256.Signing.ECDSASignature(rawRepresentation: sd),
              key.isValidSignature(sig, for: Data("\(p[0]).\(p[1])".utf8)) else { return "DPoP signature invalid" }
        guard (c["htm"] as? String)?.uppercased() == method.uppercased() else { return "DPoP proof is for another method" }
        let htuPath = (c["htu"] as? String).flatMap { URLComponents(string: $0)?.percentEncodedPath } ?? ""
        let reqPath = String(path.split(separator: "?", maxSplits: 1).first ?? "")
        // L1: the proof's path is the request's, or ends with it when the relay sits behind a path prefix. The other way
        // round (the request ending with the proof's path) let a proof for /user pass for /api.evil.test/user.
        guard !htuPath.isEmpty, !reqPath.isEmpty, htuPath == reqPath || htuPath.hasSuffix(reqPath) else { return "DPoP proof is for another URL" }
        if let accessToken {
            guard let ath = c["ath"] as? String, ath == DPoP.enc(Data(SHA256.hash(data: Data(accessToken.utf8)))) else {
                return "DPoP proof does not bind this relay token (ath)"
            }
        }
        guard let iat = c["iat"] as? Int, abs(now.timeIntervalSince1970 - Double(iat)) <= 60 else { return "DPoP proof is too old or from the future" }
        guard let jti = c["jti"] as? String, !jti.isEmpty, jti.count <= 128 else { return "DPoP proof has no jti" }
        return lock.withLock {
            seen = seen.filter { now.timeIntervalSince($0.value) < 300 }
            if seen[jti] != nil { return "DPoP proof was already used" }
            seen[jti] = now
            return nil
        }
    }
}
