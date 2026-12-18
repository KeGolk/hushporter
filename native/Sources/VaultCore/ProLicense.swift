import CryptoKit
import Foundation

/// Offline Ed25519 license token (`HPLIC1.<base64url-payload>.<base64url-sig>`) shared byte-compatibly with Go `cross/license`.
///
/// RT-13 (3), HPLIC2 (`HPLIC2.<payload>.<sig>`): the payload names its signing key (`kid`, from `rootKeys`), and the
/// signature covers `"hushporter-license-v2\0" + kid + "\0" + payload`, so an HPLIC1 signature (over the bare payload)
/// never verifies as HPLIC2 and a key can be rotated by id. Every token is checked against `revokedIDs`, shipped in the
/// binary, and, where the caller keeps one, a `Watermark`: a token issued before the newest one this Mac accepted is
/// refused, and expiry is judged against the latest clock this Mac has seen, so setting the clock back does not revive
/// an expired licence. HPLIC1 tokens still verify with the original key.
public enum ProLicense {
    public static let rootPublicKeyHex = "5757d410fe4cf7f1c57145a156255b6229e52a30e68b26529bea82ea6bfeefbc"
    public static let tokenPrefix = "HPLIC1."
    public static let tokenPrefixV2 = "HPLIC2."
    /// Signing keys by id. Rotation adds an id here; retiring one moves it to `revokedKids`.
    public static let rootKeys: [String: String] = ["hp-root-2026": rootPublicKeyHex]
    public static let revokedKids: Set<String> = []
    /// Licence ids refused whatever their signature. The self-test id keeps the check exercised in every build.
    public static let revocationSelfTestID = "lic_revoked_selftest"
    public static let revokedIDs: Set<String> = [revocationSelfTestID]
    static let domainV2 = Data("hushporter-license-v2".utf8) + Data([0])

    /// The bytes an HPLIC2 signature covers.
    public static func signedBytesV2(kid: String, payload: Data) -> Data {
        domainV2 + Data(kid.utf8) + Data([0]) + payload
    }

    /// The newest licence issue time and the latest clock this Mac has accepted (kept in the keychain by the caller).
    public struct Watermark: Codable, Equatable, Sendable {
        public var newestIssuedAt: Date
        public var newestNow: Date
        public init(newestIssuedAt: Date, newestNow: Date) { self.newestIssuedAt = newestIssuedAt; self.newestNow = newestNow }

        public static func advanced(_ w: Watermark?, by claims: Claims?, now: Date) -> Watermark {
            let issued = claims.flatMap { ISO8601DateFormatter().date(from: $0.issuedAt) } ?? .distantPast
            return Watermark(newestIssuedAt: max(w?.newestIssuedAt ?? .distantPast, issued),
                             newestNow: max(w?.newestNow ?? .distantPast, now))
        }
        public func encoded() -> Data { (try? JSONEncoder().encode(self)) ?? Data() }
        public static func decode(_ d: Data) -> Watermark? { try? JSONDecoder().decode(Watermark.self, from: d) }
    }

    public struct Claims: Codable, Equatable, Sendable {
        public var v: Int
        public var id: String
        public var tier: String
        public var holder: String
        public var seats: Int
        public var issuedAt: String
        public var expiresAt: String
        public var features: [String]
        /// HPLIC2: the id of the key that signed it (one of `rootKeys`). Absent in HPLIC1.
        public var kid: String?

        public init(v: Int = 1, id: String, tier: String, holder: String, seats: Int, issuedAt: String, expiresAt: String, features: [String]) {
            self.v = v; self.id = id; self.tier = tier; self.holder = holder
            self.seats = seats; self.issuedAt = issuedAt; self.expiresAt = expiresAt; self.features = features
        }

        public static let validTiers: Set<String> = ["community", "pro", "team"]
        public static let teamAllowedFeatures: Set<String> = Set(ProFeatures.all.map(\.id))

        public func allows(feature id: String) -> Bool {
            if tier == "team" && Self.teamAllowedFeatures.contains(id) { return true }
            return features.contains(id)
        }
    }

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case badFormat
        case badSignature
        case expired(String)
        case revoked(String)
        case rolledBack
        public var description: String {
            switch self {
            case .badFormat: "malformed HPLIC license token"
            case .badSignature: "invalid HPLIC license signature"
            case .expired(let d): "license expired on \(d)"
            case .revoked(let id): "license \(id) has been revoked"
            case .rolledBack: "license is older than one this Mac already accepted"
            }
        }
    }

    public static func decodeBase64URL(_ s: String) -> Data? {
        guard !s.isEmpty else { return nil }
        // HIGH-12: strict unpadded base64url alphabet only (reject +, /, =, whitespace, and non-canonical trailing bits).
        for b in s.utf8 {
            let ok = (65...90).contains(b) || (97...122).contains(b) || (48...57).contains(b) || b == 45 || b == 95
            if !ok { return nil }
        }
        let rem = s.count % 4
        if rem == 1 { return nil }
        var b64 = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        if rem > 0 { b64 += String(repeating: "=", count: 4 - rem) }
        guard let decoded = Data(base64Encoded: b64) else { return nil }
        let reencoded = decoded.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return reencoded == s ? decoded : nil
    }

    static func dataFromHex(_ hex: String) -> Data? {
        guard hex.count % 2 == 0 else { return nil }
        var out = Data(capacity: hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            guard let byte = UInt8(hex[idx..<next], radix: 16) else { return nil }
            out.append(byte)
            idx = next
        }
        return out
    }

    static func key(_ hex: String) -> Curve25519.Signing.PublicKey? {
        dataFromHex(hex).flatMap { try? Curve25519.Signing.PublicKey(rawRepresentation: $0) }
    }

    /// The shipped keys: HPLIC2 by id, HPLIC1 with the original root key.
    public static func verify(_ token: String, now: Date = Date(), watermark: Watermark? = nil) throws -> Claims {
        guard let legacy = key(rootPublicKeyHex) else { throw Failure.badSignature }
        let keys = rootKeys.compactMapValues(key)
        return try verify(token, keys: keys, legacyKey: legacy, now: now, watermark: watermark)
    }

    /// HPLIC1 with one key (kept for callers and tests that pass the key).
    public static func verify(_ token: String, publicKey: Curve25519.Signing.PublicKey, now: Date = Date()) throws -> Claims {
        try verify(token, keys: [:], legacyKey: publicKey, now: now)
    }

    public static func verify(_ token: String, keys: [String: Curve25519.Signing.PublicKey], legacyKey: Curve25519.Signing.PublicKey? = nil,
                              now: Date = Date(), watermark: Watermark? = nil, revoked: Set<String> = revokedIDs) throws -> Claims {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        let v2 = trimmed.hasPrefix(tokenPrefixV2)
        guard v2 || trimmed.hasPrefix(tokenPrefix) else { throw Failure.badFormat }
        let body = String(trimmed.dropFirst(tokenPrefix.count))
        let parts = body.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 2,
              let payloadRaw = decodeBase64URL(parts[0]),
              let sig = decodeBase64URL(parts[1]),
              sig.count == 64 else { throw Failure.badFormat }

        if v2 {
            // The key id is read before the signature is checked only to pick the key; it is covered by the signature.
            guard let peek = try? JSONDecoder().decode(Claims.self, from: payloadRaw), let kid = peek.kid,
                  !revokedKids.contains(kid), let k = keys[kid] else { throw Failure.badSignature }
            guard k.isValidSignature(sig, for: signedBytesV2(kid: kid, payload: payloadRaw)) else { throw Failure.badSignature }
        } else {
            guard let legacyKey, legacyKey.isValidSignature(sig, for: payloadRaw) else { throw Failure.badSignature }
        }
        let iso = ISO8601DateFormatter()
        guard let claims = try? JSONDecoder().decode(Claims.self, from: payloadRaw),
              claims.v == (v2 ? 2 : 1),
              v2 == (claims.kid != nil),
              !claims.id.isEmpty,
              Claims.validTiers.contains(claims.tier),
              claims.seats >= 1,
              let issued = iso.date(from: claims.issuedAt),
              let exp = iso.date(from: claims.expiresAt),
              issued <= exp,
              issued <= now.addingTimeInterval(300) else {
            throw Failure.badFormat
        }
        if revoked.contains(claims.id) { throw Failure.revoked(claims.id) }
        if let watermark, issued < watermark.newestIssuedAt { throw Failure.rolledBack }
        // Expiry against the latest clock seen: a clock set back does not revive an expired licence.
        if max(now, watermark?.newestNow ?? now) > exp { throw Failure.expired(claims.expiresAt) }
        return claims
    }
}
