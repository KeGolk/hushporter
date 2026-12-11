import VaultCore
import Foundation
import Security

/// Minted credentials (ROADMAP S6, S7). The grant's value is the long-lived secret (an OAuth refresh token, or a
/// GitHub App private key in PEM); the gate mints short-lived access tokens itself, keeps them in memory, attaches
/// them in place of the placeholder and scrubs them from responses. The agent never sees either.
public final class Minter: @unchecked Sendable {
    public typealias Post = (URLRequest) async throws -> (Int, Data)
    let grant: Grant
    let post: Post
    let lock = NSLock()
    var token: String?
    var expiry = Date.distantPast
    var refresh: String
    /// S11: a provider that rotates refresh tokens (GitHub, many OAuth servers) invalidates the old one, so the new
    /// one goes back to the broker, which stores it in the vault. Called with the grant name and the new value.
    public var onRotate: ((String, String) -> Void)?
    /// Stand-in 5.2: the minted tokens and rotated refresh tokens are secrets like the value; the last eight of each
    /// stay in the scrub after they are replaced.
    var recentTokens: [String] = [], recentRefresh: [String] = []
    public var minted: [String] { lock.withLock { recentTokens + recentRefresh } }
    /// The mint under way: requests that arrive meanwhile wait for it, so requests at once make one mint.
    var inflight: Task<String, Error>?

    public init(grant: Grant, post: @escaping Post) { self.grant = grant; self.post = post; refresh = grant.value }

    public struct AuditFailed: Error {}

    /// A token valid for at least another minute. `before` runs once, just before a token request goes out (the
    /// receipt's mint line); false stops the mint (`AuditFailed`).
    public func current(now: Date = Date(), before: (@Sendable () -> Bool)? = nil) async throws -> String {
        let task: Task<String, Error> = lock.withLock {
            if let t = token, expiry > now.addingTimeInterval(60) { return Task { t } }
            if let f = inflight { return f }
            let f = Task { try await self.mintAndKeep(now: now, before: before) }
            inflight = f
            return f
        }
        return try await task.value
    }

    private func mintAndKeep(now: Date, before: (@Sendable () -> Bool)?) async throws -> String {
        defer { lock.withLock { inflight = nil } }
        if let before, !before() { throw AuditFailed() }
        let (t, life, rotated) = try await mint(now: now)
        let changed: String? = lock.withLock {
            token = t; expiry = now.addingTimeInterval(life)
            recentTokens = Array((recentTokens + [t]).suffix(8))
            guard let r = rotated, r != refresh else { return nil }
            refresh = r
            recentRefresh = Array((recentRefresh + [r]).suffix(8))
            return r
        }
        if let r = changed { onRotate?(grant.name, r) }
        return t
    }

    /// Stand-in 5.2: a token is 1 to 4096 printable ASCII characters, no space.
    static func usable(_ t: String) -> Bool { (1...4096).contains(t.utf8.count) && t.utf8.allSatisfy { $0 >= 0x21 && $0 <= 0x7E } }

    func mint(now: Date) async throws -> (String, TimeInterval, String?) {
        guard let url = grant.tokenURL.flatMap(URL.init(string:)), url.scheme == "https" || Minter.allowHTTP else { throw GateError.badFormat(grant.name) }
        var r = URLRequest(url: url)
        r.httpMethod = "POST"
        // GitHub answers its OAuth endpoints in form encoding unless asked for JSON.
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        switch grant.processor {
        case "oauth_refresh":
            var form = "grant_type=refresh_token&refresh_token=\(SigV4.encode(lock.withLock { refresh }))"
            if let c = grant.clientId { form += "&client_id=\(SigV4.encode(c))" }
            r.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            r.httpBody = Data(form.utf8)
        case "github_app":
            r.setValue("Bearer \(try Minter.githubJWT(appId: grant.clientId ?? "", pem: grant.value, now: now))", forHTTPHeaderField: "Authorization")
            r.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
            if let scope = grant.mintBody { r.httpBody = Data(scope.utf8) }
        case "oauth_client_credentials":
            // S8: the value is the client secret; mintBody is an optional scope.
            var form = "grant_type=client_credentials&client_id=\(SigV4.encode(grant.clientId ?? ""))&client_secret=\(SigV4.encode(grant.value))"
            if let s = grant.mintBody { form += "&scope=\(SigV4.encode(s))" }
            r.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            r.httpBody = Data(form.utf8)
        case "cloudflare_child":
            // N10: the value is a Cloudflare token that may only create tokens ("Account API Tokens: Edit"); each mint
            // makes a child with just the policies in mintBody that expires in an hour. The parent never leaves the gate.
            let iso = ISO8601DateFormatter()
            iso.formatOptions = [.withInternetDateTime]
            guard let raw = grant.mintBody, let policies = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [Any], !policies.isEmpty else {
                throw GateError.badFormat(grant.name)
            }
            // The policies go as written: parsing and writing them again could reorder their members.
            let name = "hushporter-\(grant.name.lowercased())-\(Int(now.timeIntervalSince1970))"
            let body = #"{"name":\#(Receipts.quote(name)),"policies":\#(raw),"expires_on":"\#(iso.string(from: now.addingTimeInterval(3600)))"}"#
            r.setValue("Bearer \(grant.value)", forHTTPHeaderField: "Authorization")
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
            r.httpBody = Data(body.utf8)
        case "oauth_jwt_bearer":
            // S8, RFC 7523 (Google service accounts): the value is the private key PEM, clientId the issuer email,
            // mintBody the scope; the assertion is signed here and lives five minutes, for one token request.
            let assertion = try Minter.serviceJWT(issuer: grant.clientId ?? "", subject: grant.mintSubject, audience: grant.mintAudience ?? url.absoluteString,
                                                  scope: grant.mintBody, pem: grant.value, now: now)
            r.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            r.httpBody = Data("grant_type=\(SigV4.encode("urn:ietf:params:oauth:grant-type:jwt-bearer"))&assertion=\(assertion)".utf8)
        default: throw GateError.badFormat(grant.name)
        }
        let (status, body) = try await post(r)
        // Stand-in 5.2: a 2xx answer of at most 64 KiB, JSON in valid UTF-8 with nothing after the value, holding a
        // usable token where the kind puts it; anything else fails the mint.
        guard (200..<300).contains(status), body.count <= 65536, String(validating: [UInt8](body), as: UTF8.self) != nil,
              let j = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else {
            throw GateError.badIntake("\(grant.name): token endpoint answered \(status), no usable JSON")
        }
        let bad = GateError.badIntake("\(grant.name): no usable token in the response")
        switch grant.processor {
        case "github_app":   // GitHub installation token, expires in 1 h
            guard let t = j["token"] as? String, Minter.usable(t) else { throw bad }
            var exp = now.addingTimeInterval(3600)
            if let e = j["expires_at"] {
                guard let e = e as? String, let d = Minter.rfc3339(e) else { throw bad }
                exp = d
            }
            return (t, exp.timeIntervalSince(now), nil)
        case "cloudflare_child":   // the child token, an hour
            guard let t = (j["result"] as? [String: Any])?["value"] as? String, Minter.usable(t) else { throw bad }
            return (t, 3600, nil)
        default:
            guard let t = j["access_token"] as? String, Minter.usable(t) else { throw bad }
            var life: TimeInterval = 3600
            if let e = j["expires_in"] {
                guard let n = e as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), let i = GrantJOSE.integer(n), i > 0 else { throw bad }
                life = TimeInterval(i)
            }
            var rotated: String?
            if grant.processor == "oauth_refresh", let r = j["refresh_token"] {
                guard let r = r as? String, Minter.usable(r) else { throw bad }
                rotated = r
            }
            return (t, life, rotated)
        }
    }

    /// RFC 3339 and nothing else (Stand-in C40): ISO8601DateFormatter also reads a one-digit hour, so the layout is
    /// checked first, as the reference and the Go gate do.
    static func rfc3339(_ s: String) -> Date? {
        let all = NSRange(s.startIndex..., in: s)
        guard rfc3339Layout.firstMatch(in: s, range: all) != nil else { return nil }
        return s.contains(".") ? isoFraction.date(from: s) : ISO8601DateFormatter().date(from: s)
    }

    static let rfc3339Layout = try! NSRegularExpression(pattern: #"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$"#)

    static let isoFraction: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    #if DEBUG
    public static var allowHTTP = false
    #else
    static let allowHTTP = false
    #endif

    /// An RSA private key from PEM, PKCS#1 (`BEGIN RSA PRIVATE KEY`) or PKCS#8 (`BEGIN PRIVATE KEY`, as Google issues).
    static func rsaKey(_ pem: String) -> SecKey? {
        let b64 = pem.components(separatedBy: .newlines).filter { !$0.hasPrefix("-----") }.joined().filter { !$0.isWhitespace }
        guard var der = Data(base64Encoded: b64) else { return nil }
        if pem.contains("BEGIN PRIVATE KEY"), let inner = pkcs8Inner(der) { der = inner }
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
        return SecKeyCreateWithData(der as CFData, attrs as CFDictionary, nil)
    }

    /// PKCS#8 is SEQUENCE { INTEGER, SEQUENCE { OID, NULL }, OCTET STRING { PKCS#1 } }: return the octet string.
    static func pkcs8Inner(_ d: Data) -> Data? {
        let b = [UInt8](d)
        var i = 0
        func len() -> Int? {
            guard i < b.count else { return nil }
            var n = Int(b[i]); i += 1
            if n & 0x80 != 0 {
                let k = n & 0x7f; n = 0
                for _ in 0..<k { guard i < b.count else { return nil }; n = n << 8 | Int(b[i]); i += 1 }
            }
            return n
        }
        guard b.first == 0x30 else { return nil }
        i = 1; _ = len()                                    // outer SEQUENCE
        guard i < b.count, b[i] == 0x02 else { return nil }; i += 1; guard let vl = len() else { return nil }; i += vl   // version
        guard i < b.count, b[i] == 0x30 else { return nil }; i += 1; guard let al = len() else { return nil }; i += al   // algorithm
        guard i < b.count, b[i] == 0x04 else { return nil }; i += 1; guard let ol = len(), i + ol <= b.count else { return nil }
        return Data(b[i..<(i + ol)])
    }

    static func rs256(_ claims: [String: Any], pem: String) throws -> String {
        guard let key = rsaKey(pem) else { throw GateError.badIntake("bad RSA private key PEM") }
        let url = { (d: Data) in d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
        let head = url(Data(#"{"alg":"RS256","typ":"JWT"}"#.utf8))
        let body = url(try JSONSerialization.data(withJSONObject: claims, options: [.sortedKeys]))
        guard let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, Data("\(head).\(body)".utf8) as CFData, nil) as Data? else {
            throw GateError.badIntake("signing failed")
        }
        return "\(head).\(body).\(url(sig))"
    }

    /// RFC 7523 assertion (Stand-in 5.2): the client is the issuer and, unless the policy names another, the subject
    /// (3: `sub` is required); the audience is the policy's or else the token URL; an optional scope; five minutes; a
    /// fresh `jti` of 16 random bytes each time, so a server that refuses a replayed assertion takes it.
    public static func serviceJWT(issuer: String, subject: String? = nil, audience: String, scope: String?, pem: String, now: Date) throws -> String {
        guard !issuer.isEmpty else { throw GateError.badIntake("oauth_jwt_bearer: the issuer (client id) is empty") }
        let t = Int(now.timeIntervalSince1970)
        var id = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, id.count, &id) == errSecSuccess else { throw GateError.badIntake("oauth_jwt_bearer: no randomness") }
        var c: [String: Any] = ["iss": issuer, "sub": subject ?? issuer, "aud": audience, "iat": t, "exp": t + 300,
                                "jti": Data(id).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")]
        if let scope { c["scope"] = scope }
        return try rs256(c, pem: pem)
    }

    /// RS256 JWT for a GitHub App: iat 60 s in the past, exp 9 min ahead (GitHub allows 10).
    public static func githubJWT(appId: String, pem: String, now: Date) throws -> String {
        let b64 = pem.components(separatedBy: .newlines).filter { !$0.hasPrefix("-----") }.joined().filter { !$0.isWhitespace }
        guard !appId.isEmpty, let der = Data(base64Encoded: b64) else { throw GateError.badIntake("github_app: bad PEM or app id") }
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
        guard let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, nil) else {
            throw GateError.badIntake("github_app: key must be PKCS#1 (BEGIN RSA PRIVATE KEY), as GitHub issues it")
        }
        let url = { (d: Data) in d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
        let t = Int(now.timeIntervalSince1970)
        let head = url(Data(#"{"alg":"RS256","typ":"JWT"}"#.utf8))
        let claims = url(Data(#"{"iat":\#(t - 60),"exp":\#(t + 540),"iss":"\#(appId)"}"#.utf8))
        let input = Data("\(head).\(claims)".utf8)
        guard let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, input as CFData, nil) as Data? else {
            throw GateError.badIntake("github_app: signing failed")
        }
        return "\(head).\(claims).\(url(sig))"
    }
}
