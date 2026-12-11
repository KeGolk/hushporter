import CommonCrypto
import CryptoKit
import Foundation

/// The backup file: AES-GCM under a key from PBKDF2-SHA256 of the passphrase.
public enum Sealing {
    static var enc: JSONEncoder { let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; e.outputFormatting = [.sortedKeys]; return e }
    static var dec: JSONDecoder { let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d }

    public struct Sealed: Codable { var format = "hushporter-backup-1"; var rounds: Int; var salt: Data; var box: Data }
    public struct Contents: Codable, Equatable {
        public var keys: [String: String]; public var policy: Policy
        public init(keys: [String: String], policy: Policy) { self.keys = keys; self.policy = policy }
    }

    public static func derive(_ passphrase: String, salt: Data, rounds: Int) -> SymmetricKey {
        var key = [UInt8](repeating: 0, count: 32)
        let pw = Array(passphrase.utf8)
        _ = salt.withUnsafeBytes { s in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw.map { Int8(bitPattern: $0) }, pw.count,
                                 s.bindMemory(to: UInt8.self).baseAddress, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                                 UInt32(rounds), &key, key.count)
        }
        return SymmetricKey(data: key)
    }

    public static func seal(_ c: Contents, passphrase: String, rounds: Int = 600_000) throws -> Data {
        var salt = Data(count: 16)
        _ = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        let box = try AES.GCM.seal(enc.encode(c), using: derive(passphrase, salt: salt, rounds: rounds)).combined!
        return try enc.encode(Sealed(rounds: rounds, salt: salt, box: box))
    }

    public struct Refused: Error, CustomStringConvertible { public let description: String }
    /// L9: the file's header is not covered by AES-GCM, so its rounds are checked before they are used. Fewer than
    /// 600,000 is weaker than any file Hushporter writes; more than 10,000,000 (or past UInt32, which crashed) is not one.
    public static let allowedRounds = 600_000...10_000_000

    public static func open(_ data: Data, passphrase: String) throws -> Contents {
        let s = try dec.decode(Sealed.self, from: data)
        guard s.format == "hushporter-backup-1" else { throw Refused(description: "not a Hushporter backup (format \(s.format))") }
        guard allowedRounds.contains(s.rounds) else {
            throw Refused(description: "this backup asks for \(s.rounds) key-derivation rounds; a Hushporter backup uses 600,000 to 10,000,000")
        }
        let plain = try AES.GCM.open(AES.GCM.SealedBox(combined: s.box), using: derive(passphrase, salt: s.salt, rounds: s.rounds))
        return try dec.decode(Contents.self, from: plain)
    }

}
