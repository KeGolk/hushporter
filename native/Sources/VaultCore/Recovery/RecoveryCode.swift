import CryptoKit
import Foundation
import Security

/// Recovery spec section 2: the code printed on the kit. `H1-` then 30 Crockford base32 characters in 6 groups of 5.
/// 26 characters carry the 128-bit secret (2 zero pad bits); 4 carry a 20-bit checksum, so a typo is told apart from
/// a wrong passphrase before any slow key derivation runs.
public enum RecoveryCode {
    public static let prefix = "H1"
    public static let secretBytes = 16
    /// Crockford base32: no I, L, O or U.
    static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    static let checkLabel = Data("hushporter-recovery-check".utf8)

    /// The 128 random bits. Never printed by `description`, so a failed test or a log line cannot leak it.
    public struct Secret: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
        public let bytes: Data
        public init?(bytes: Data) {
            guard bytes.count == RecoveryCode.secretBytes else { return nil }
            self.bytes = bytes
        }
        public var description: String { "RecoveryCode.Secret(hidden)" }
        public var debugDescription: String { description }
    }

    /// Why typed text is not a recovery code. None of these messages repeats what was typed.
    public enum Failure: Error, Equatable, Sendable, CustomStringConvertible {
        case wrongVersion
        case wrongLength(Int)
        case badCharacter(position: Int)
        case typo

        public var description: String {
            switch self {
            case .wrongVersion: return "this is not a version 1 recovery code; it should start with H1"
            case .wrongLength(let n): return "the kit code should have 30 characters after H1; this has \(n)"
            case .badCharacter(let p): return "character \(p) of the kit code is not one a code can hold"
            case .typo: return "the kit code has a typo in it"
            }
        }
    }

    public static func generate() -> Secret {
        var b = [UInt8](repeating: 0, count: secretBytes)
        precondition(SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess)
        return Secret(bytes: Data(b))!
    }

    /// 5 bits per character, most significant bit first; bits past the end of `bytes` read as zero.
    static func encode(_ bytes: [UInt8], chars: Int) -> [Character] {
        (0..<chars).map { i in
            var v = 0
            for b in 0..<5 {
                let bit = i * 5 + b, at = bit / 8
                v = v << 1 | (at < bytes.count ? Int(bytes[at] >> UInt8(7 - bit % 8)) & 1 : 0)
            }
            return alphabet[v]
        }
    }

    static func checksum(_ secret: Secret) -> [Character] {
        encode(Array(SHA256.hash(data: checkLabel + secret.bytes)), chars: 4)
    }

    /// The 30 payload characters: 26 of secret, 4 of checksum.
    static func payload(_ secret: Secret) -> [Character] {
        encode(Array(secret.bytes), chars: 26) + checksum(secret)
    }

    /// Six groups of five, as printed and as asked for in the "type groups 2 and 5" confirmation.
    public static func groups(_ secret: Secret) -> [String] {
        let p = payload(secret)
        return (0..<6).map { String(p[$0 * 5..<$0 * 5 + 5]) }
    }

    /// `H1-AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF`.
    public static func format(_ secret: Secret) -> String { ([prefix] + groups(secret)).joined(separator: "-") }

    /// Upper case, spaces and dashes (any kind) dropped, I and L read as 1, O as 0.
    static func normalise(_ text: String) -> [Character] {
        text.uppercased().compactMap { c -> Character? in
            if c.isWhitespace || c.unicodeScalars.allSatisfy({ $0.properties.generalCategory == .dashPunctuation }) { return nil }
            switch c { case "I", "L": return "1"; case "O": return "0"; default: return c }
        }
    }

    /// Reads typed text. The checksum is checked here, so nothing slow runs on a typo.
    public static func parse(_ text: String) throws -> Secret {
        let chars = normalise(text)
        guard chars.count >= 2, String(chars[0..<2]) == prefix else {
            if chars.count < 2 { throw Failure.wrongLength(0) }
            throw Failure.wrongVersion
        }
        let body = Array(chars[2...])
        guard body.count == 30 else { throw Failure.wrongLength(body.count) }
        var values: [Int] = []
        for (i, c) in body.enumerated() {
            guard let v = alphabet.firstIndex(of: c) else { throw Failure.badCharacter(position: i + 1) }
            values.append(v)
        }
        // 26 characters hold 130 bits: 128 of secret, then 2 pad bits that must be zero.
        var bits: [UInt8] = []
        for v in values[0..<26] { for b in (0..<5).reversed() { bits.append(UInt8(v >> b & 1)) } }
        guard bits[128] == 0, bits[129] == 0 else { throw Failure.typo }
        var raw = [UInt8](repeating: 0, count: secretBytes)
        for i in 0..<128 where bits[i] == 1 { raw[i / 8] |= 1 << UInt8(7 - i % 8) }
        let secret = Secret(bytes: Data(raw))!
        guard Array(body[26...]) == checksum(secret) else { throw Failure.typo }
        return secret
    }

    /// Whether `typed` is group `index` (1 to 6) of this code. Forgiving in the same way as `parse`.
    public static func groupMatches(_ typed: String, index: Int, of secret: Secret) -> Bool {
        guard (1...6).contains(index) else { return false }
        return normalise(typed) == Array(groups(secret)[index - 1])
    }
}

/// 64 random bits that name a vault: printed on the kit and in every backup header so a person can match them.
public struct VaultID: Equatable, Hashable, Sendable, Codable {
    public let bytes: Data
    public init?(bytes: Data) { guard bytes.count == 8 else { return nil }; self.bytes = bytes }

    public static func generate() -> VaultID {
        var b = [UInt8](repeating: 0, count: 8)
        precondition(SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess)
        return VaultID(bytes: Data(b))!
    }

    /// 16 lower-case hex characters, as stored in a header.
    public var hex: String { bytes.map { String(format: "%02x", $0) }.joined() }
    /// Four groups of four, as printed: `A1B2-C3D4-E5F6-0718`.
    public var display: String {
        let h = hex.uppercased()
        return stride(from: 0, to: 16, by: 4).map { String(h.dropFirst($0).prefix(4)) }.joined(separator: "-")
    }
    /// The first four characters, used in backup file names.
    public var short: String { String(hex.uppercased().prefix(4)) }

    public init?(hex: String) {
        // ASCII hex only: Character.isHexDigit also takes fullwidth digits, which UInt8(_:radix:) refuses, and this
        // reads a backup header, which is untrusted until its tag and signature check out.
        let u = Array(hex.utf8)
        guard u.count == 16, u.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x46) || ($0 >= 0x61 && $0 <= 0x66) }) else { return nil }
        var out = Data()
        for i in stride(from: 0, to: 16, by: 2) {
            guard let b = UInt8(String(decoding: u[i..<i + 2], as: UTF8.self), radix: 16) else { return nil }
            out.append(b)
        }
        self.bytes = out
    }

    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let v = VaultID(hex: s) else { throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "bad vault ID")) }
        self = v
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(hex)
    }
}
