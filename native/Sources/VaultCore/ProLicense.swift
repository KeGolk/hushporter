import CryptoKit
import Foundation

/// Offline Ed25519 license token (`HPLIC1.<base64url-payload>.<base64url-sig>`) shared byte-compatibly with Go `cross/license`.
public enum ProLicense {
    public static let rootPublicKeyHex = "5757d410fe4cf7f1c57145a156255b6229e52a30e68b26529bea82ea6bfeefbc"
    public static let tokenPrefix = "HPLIC1."

    public struct Claims: Codable, Equatable, Sendable {
        public var v: Int
        public var id: String
        public var tier: String
        public var holder: String
        public var seats: Int
        public var issuedAt: String
        public var expiresAt: String
        public var features: [String]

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
        public var description: String {
            switch self {
            case .badFormat: "malformed HPLIC1 license token"
            case .badSignature: "invalid HPLIC1 license signature"
            case .expired(let d): "license expired on \(d)"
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

    public static func verify(_ token: String, now: Date = Date()) throws -> Claims {
        guard let pubData = dataFromHex(rootPublicKeyHex),
              let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: pubData) else {
            throw Failure.badSignature
        }
        return try verify(token, publicKey: pub, now: now)
    }

    public static func verify(_ token: String, publicKey: Curve25519.Signing.PublicKey, now: Date = Date()) throws -> Claims {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(tokenPrefix) else { throw Failure.badFormat }
        let body = String(trimmed.dropFirst(tokenPrefix.count))
        let parts = body.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 2,
              let payloadRaw = decodeBase64URL(parts[0]),
              let sig = decodeBase64URL(parts[1]),
              sig.count == 64 else { throw Failure.badFormat }

        guard publicKey.isValidSignature(sig, for: payloadRaw) else { throw Failure.badSignature }
        let iso = ISO8601DateFormatter()
        guard let claims = try? JSONDecoder().decode(Claims.self, from: payloadRaw),
              claims.v == 1,
              !claims.id.isEmpty,
              Claims.validTiers.contains(claims.tier),
              claims.seats >= 1,
              let issued = iso.date(from: claims.issuedAt),
              let exp = iso.date(from: claims.expiresAt),
              issued <= exp,
              issued <= now.addingTimeInterval(300) else {
            throw Failure.badFormat
        }
        if now > exp { throw Failure.expired(claims.expiresAt) }
        return claims
    }
}
