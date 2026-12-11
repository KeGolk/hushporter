import CryptoKit
import Foundation

/// S8: signers beside SigV4. `hmac_sha256`: the header carries the hex HMAC-SHA256 of the request body under the
/// secret (webhook and partner APIs), with `mintBody` as an optional prefix template such as `{timestamp}.` (Stripe
/// style; send the same time with `rule NAME add-header X-Timestamp '{timestamp}'`). `jwt_hs256`: a short JWT signed with the secret,
/// claims from `mintBody` JSON plus iat and exp (5 minutes).
public enum Signing {
    public static func material(_ g: Grant, body: Data, now: Date) throws -> String {
        switch g.signer {
        case "hmac_sha256":
            let ts = String(Int(now.timeIntervalSince1970))
            let prefix = (g.mintBody ?? "").replacingOccurrences(of: "{timestamp}", with: ts)
            let mac = HMAC<SHA256>.authenticationCode(for: Data(prefix.utf8) + body, using: SymmetricKey(data: Data(g.value.utf8)))
            return Data(mac).map { String(format: "%02x", $0) }.joined()
        case "jwt_hs256":
            return try jwtHS256(secret: g.value, claims: g.mintBody ?? "{}", now: now)
        default:
            return g.value
        }
    }

    static func b64url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    public static func jwtHS256(secret: String, claims: String, now: Date, ttl: Int = 300) throws -> String {
        guard var c = try JSONSerialization.jsonObject(with: Data(claims.utf8)) as? [String: Any] else { throw GateError.badIntake("jwt_hs256: claims must be a JSON object") }
        let t = Int(now.timeIntervalSince1970)
        c["iat"] = t; c["exp"] = t + ttl
        let head = b64url(Data(#"{"alg":"HS256","typ":"JWT"}"#.utf8))
        let payload = b64url(try JSONSerialization.data(withJSONObject: c, options: [.sortedKeys]))
        let mac = HMAC<SHA256>.authenticationCode(for: Data("\(head).\(payload)".utf8), using: SymmetricKey(data: Data(secret.utf8)))
        return "\(head).\(payload).\(b64url(Data(mac)))"
    }
}
