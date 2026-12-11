import CommonCrypto
import CryptoKit
import Foundation

/// How the passphrase is stretched. Lives in `_recovery` and in every backup header; when writing, the keychain copy is
/// the only one used. When reading, the file's copy is bounds-checked before it costs anything.
public struct KDFParams: Codable, Equatable, Sendable {
    public static let algorithm = "pbkdf2-sha256"
    public static let saltLength = 16

    public var alg: String
    public var rounds: Int
    public var salt: Data

    public init(rounds: Int, salt: Data, alg: String = KDFParams.algorithm) { self.alg = alg; self.rounds = rounds; self.salt = salt }

    /// A new salt. Rounds outside 600,000 to 10,000,000 are refused.
    public static func fresh(rounds: Int, bounds: ClosedRange<Int> = Sealing.allowedRounds) throws -> KDFParams {
        guard bounds.contains(rounds) else { throw RecoveryKeys.Failure.rounds(rounds) }
        var salt = [UInt8](repeating: 0, count: saltLength)
        precondition(SecRandomCopyBytes(kSecRandomDefault, salt.count, &salt) == errSecSuccess)
        return KDFParams(rounds: rounds, salt: Data(salt))
    }

    /// The bytes the writer tag covers: algorithm, rounds and salt with fixed widths, so no two settings share bytes.
    var canonical: Data {
        var d = Data()
        let a = Data(alg.utf8)
        d.append(contentsOf: be16(a.count)); d.append(a)
        d.append(contentsOf: be64(UInt64(max(rounds, 0))))
        d.append(contentsOf: be16(salt.count)); d.append(salt)
        return d
    }
}

func be16(_ n: Int) -> [UInt8] { [UInt8(n >> 8 & 0xff), UInt8(n & 0xff)] }
func be32(_ n: Int) -> [UInt8] { (0..<4).map { UInt8(n >> (24 - 8 * $0) & 0xff) } }
func be64(_ n: UInt64) -> [UInt8] { (0..<8).map { UInt8(n >> UInt64(56 - 8 * $0) & 0xff) } }

/// Recovery spec section 2, "Passphrase floor". The strength score comes from zxcvbn, which is JavaScript and lives in
/// the app target, so it arrives as a closure.
public enum PassphrasePolicy {
    public static let minLength = 12
    public static let minScore = 3

    public enum Refusal: Error, Equatable, Sendable, CustomStringConvertible {
        case tooShort(have: Int)
        case tooWeak(score: Int)
        public var description: String {
            switch self {
            case .tooShort(let n): return "use at least \(PassphrasePolicy.minLength) characters; this has \(n)"
            case .tooWeak(let s): return "this passphrase is too easy to guess (score \(s) of 4; it needs \(PassphrasePolicy.minScore))"
            }
        }
    }

    public static func check(_ passphrase: String, score: (String) -> Int) throws {
        guard passphrase.count >= minLength else { throw Refusal.tooShort(have: passphrase.count) }
        let s = score(passphrase)
        guard s >= minScore else { throw Refusal.tooWeak(score: s) }
    }
}

/// The backup key: derived from passphrase plus recovery secret, never stored.
public enum RecoveryKeys {
    public enum Failure: Error, Equatable, Sendable, CustomStringConvertible {
        case rounds(Int)
        case unsupportedKDF(String)
        case badSalt
        case derivationFailed(Int32)
        public var description: String {
            switch self {
            case .rounds(let n): return "this backup asks for \(n) key-derivation rounds; a Hushporter backup uses 600,000 to 10,000,000"
            // The name comes from the file, which is not trusted yet: it is never repeated.
            case .unsupportedKDF: return "this backup uses a key-derivation method this version does not know"
            case .badSalt: return "this backup has a salt of the wrong size"
            case .derivationFailed(let s): return "key derivation failed (status \(s))"
            }
        }
    }

    public struct Keys {
        /// The HPKE recipient key (`xk`).
        public let recipientKey: Curve25519.KeyAgreement.PrivateKey
        /// The key that tags the writer key (`ak`).
        public let tagKey: SymmetricKey
        /// SHA-256 of the recipient public key, first 16 bytes: lets a restore say "wrong passphrase or kit" cleanly.
        public var recipientKeyID: Data { RecoveryKeys.keyID(of: recipientKey.publicKey.rawRepresentation) }
    }

    public static func keyID(of recipientPublicKey: Data) -> Data { Data(SHA256.hash(data: recipientPublicKey).prefix(16)) }

    /// NFKD, so composed and decomposed forms of the same letters (Serbian Latin, Cyrillic) give one key. No trimming.
    static func passphraseBytes(_ passphrase: String) -> Data { Data(passphrase.decomposedStringWithCompatibilityMapping.utf8) }

    static func pbkdf2(_ password: Data, salt: Data, rounds: Int) throws -> Data {
        var key = [UInt8](repeating: 0, count: 32)
        let pw = password.map { Int8(bitPattern: $0) }
        let status = salt.withUnsafeBytes { s in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, pw.count, s.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                 CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(rounds), &key, key.count)
        }
        guard status == 0 else { throw Failure.derivationFailed(status) }
        return Data(key)
    }

    static func hkdf(_ ikm: Data, salt: Data, info: Data, count: Int) -> Data {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info, outputByteCount: count)
            .withUnsafeBytes { Data($0) }
    }

    /// Section 2, "Key derivation". Rounds are bounds-checked before the first round runs. `bounds` is replaceable only
    /// inside the module, so tests need not spend a second per derivation.
    static func derive(passphrase: String, secret: RecoveryCode.Secret, vaultID: VaultID, params: KDFParams,
                       bounds: ClosedRange<Int>) throws -> Keys {
        guard params.alg == KDFParams.algorithm else { throw Failure.unsupportedKDF(params.alg) }
        guard bounds.contains(params.rounds) else { throw Failure.rounds(params.rounds) }
        guard params.salt.count == KDFParams.saltLength else { throw Failure.badSalt }
        let k1 = try pbkdf2(passphraseBytes(passphrase), salt: params.salt, rounds: params.rounds)
        let k2 = hkdf(secret.bytes, salt: params.salt, info: Data("hushporter-recovery-2".utf8) + vaultID.bytes, count: 32)
        let seed = hkdf(k1 + k2, salt: params.salt, info: Data("hushporter-backup-2 seed".utf8), count: 64)
        let xk = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seed.prefix(32))
        return Keys(recipientKey: xk, tagKey: SymmetricKey(data: seed.suffix(32)))
    }

    public static func derive(passphrase: String, secret: RecoveryCode.Secret, vaultID: VaultID, params: KDFParams) throws -> Keys {
        try derive(passphrase: passphrase, secret: secret, vaultID: vaultID, params: params, bounds: Sealing.allowedRounds)
    }

    /// `HMAC-SHA256(ak, "hushporter-writer" || writerPublicKey || kdfParams || vaultID)`.
    public static func writerTag(tagKey: SymmetricKey, writerPublicKey: Data, params: KDFParams, vaultID: VaultID) -> Data {
        let msg = Data("hushporter-writer".utf8) + writerPublicKey + params.canonical + vaultID.bytes
        return Data(HMAC<SHA256>.authenticationCode(for: msg, using: tagKey))
    }

    public static func tagIsValid(_ tag: Data, tagKey: SymmetricKey, writerPublicKey: Data, params: KDFParams, vaultID: VaultID) -> Bool {
        let msg = Data("hushporter-writer".utf8) + writerPublicKey + params.canonical + vaultID.bytes
        return HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: msg, using: tagKey)
    }
}

/// What the keychain item `_recovery` holds. It is backed up too, so backups continue with the same kit after a restore.
/// It holds the recovery secret and the writer private key: nothing here is ever printed or logged.
public struct RecoveryState: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public static let account = VaultItems.recoveryAccount

    public var vaultID: VaultID
    public var secret: Data
    public var kdf: KDFParams
    /// Public half of the HPKE recipient key: all a scheduled backup needs.
    public var recipientPublicKey: Data
    public var writerPrivateKey: Data
    public var writerPublicKey: Data
    public var tag: Data
    public var created: Date
    /// When the person last typed groups from the paper kit.
    public var kitConfirmed: Date?
    /// Reserved for the later trusted-people shares (spec 4.4). Unused in 1.0.
    public var shares: [Data]?
    /// Writer public keys this kit used before a passphrase change, newest first, at most `writerHistory`. Backups made
    /// before the change carry one of them and still count as this vault's. Optional: a `_recovery` from before has none.
    public var earlierWriterKeys: [Data]?

    public static let writerHistory = 8

    /// Every writer key a backup of this vault can carry: the current one, then the earlier ones.
    public var writerKeys: [Data] { [writerPublicKey] + (earlierWriterKeys ?? []) }

    public var description: String { "RecoveryState(vault \(vaultID.display), secret hidden)" }
    public var debugDescription: String { description }

    public var recoveryCode: String? { RecoveryCode.Secret(bytes: secret).map(RecoveryCode.format) }
}

/// Section 2, "Writer key": set-up of the recovery state.
public enum RecoverySetup {
    /// A new kit: new secret, new vault ID, new keys. The passphrase must pass the floor.
    public static func create(passphrase: String, score: (String) -> Int, rounds: Int, now: Date = Date()) throws -> RecoveryState {
        try make(passphrase: passphrase, score: score, rounds: rounds, now: now, secret: nil, vaultID: nil, bounds: Sealing.allowedRounds)
    }

    /// A kit around a code that is already known: a new passphrase and writer key on that code. The app calls it for the test
    /// vault's fixed fake code; `create` makes a random one.
    public static func create(passphrase: String, secret: RecoveryCode.Secret, score: (String) -> Int, rounds: Int, now: Date = Date()) throws -> RecoveryState {
        try make(passphrase: passphrase, score: score, rounds: rounds, now: now, secret: secret, vaultID: nil, bounds: Sealing.allowedRounds)
    }

    /// A new passphrase on the same kit: same code and vault ID, new salt, writer key and tag.
    public static func changePassphrase(of state: RecoveryState, to passphrase: String, score: (String) -> Int, rounds: Int,
                                        now: Date = Date()) throws -> RecoveryState {
        try changePassphrase(of: state, to: passphrase, score: score, rounds: rounds, now: now, bounds: Sealing.allowedRounds)
    }

    /// `bounds` is replaceable only inside the module, so tests need not spend a second per derivation.
    static func changePassphrase(of state: RecoveryState, to passphrase: String, score: (String) -> Int, rounds: Int, now: Date,
                                 bounds: ClosedRange<Int>) throws -> RecoveryState {
        guard let secret = RecoveryCode.Secret(bytes: state.secret) else { throw RecoveryCode.Failure.typo }
        var s = try make(passphrase: passphrase, score: score, rounds: rounds, now: now, secret: secret, vaultID: state.vaultID,
                         bounds: bounds)
        s.kitConfirmed = state.kitConfirmed
        var earlier: [Data] = []
        for k in state.writerKeys where k != s.writerPublicKey && !earlier.contains(k) { earlier.append(k) }
        s.earlierWriterKeys = Array(earlier.prefix(RecoveryState.writerHistory))
        return s
    }

    static func make(passphrase: String, score: (String) -> Int, rounds: Int, now: Date, secret: RecoveryCode.Secret?,
                     vaultID: VaultID?, bounds: ClosedRange<Int>) throws -> RecoveryState {
        try PassphrasePolicy.check(passphrase, score: score)
        let secret = secret ?? RecoveryCode.generate()
        let id = vaultID ?? VaultID.generate()
        let params = try KDFParams.fresh(rounds: rounds, bounds: bounds)
        let keys = try RecoveryKeys.derive(passphrase: passphrase, secret: secret, vaultID: id, params: params, bounds: bounds)
        let writer = Curve25519.Signing.PrivateKey()
        let tag = RecoveryKeys.writerTag(tagKey: keys.tagKey, writerPublicKey: writer.publicKey.rawRepresentation, params: params, vaultID: id)
        return RecoveryState(vaultID: id, secret: secret.bytes, kdf: params,
                             recipientPublicKey: keys.recipientKey.publicKey.rawRepresentation,
                             writerPrivateKey: writer.rawRepresentation, writerPublicKey: writer.publicKey.rawRepresentation,
                             tag: tag, created: now)
    }
}

extension RecoveryKeys {
    /// Rounds that take about `target` seconds on this Mac, clamped to the allowed range. `time` runs PBKDF2 for a probe round
    /// count and returns the seconds it took; it is injectable so a test needs no real clock.
    public static func calibratedRounds(target: Double = 1.0, probe: Int = 200_000,
                                        time: (Int) -> Double = RecoveryKeys.measure) -> Int {
        let secs = max(time(probe), 0.000_001)
        let wanted = Double(probe) * target / secs
        let lo = Sealing.allowedRounds.lowerBound, hi = Sealing.allowedRounds.upperBound
        guard wanted.isFinite else { return lo }
        return min(max(Int(wanted), lo), hi)
    }

    /// Seconds PBKDF2-SHA256 takes for `rounds` over a fixed throwaway password.
    public static func measure(_ rounds: Int) -> Double {
        let t0 = DispatchTime.now().uptimeNanoseconds
        _ = try? pbkdf2(Data("calibration".utf8), salt: Data(count: 16), rounds: rounds)
        return Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e9
    }
}
