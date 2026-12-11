import CryptoKit
import Foundation
import Testing
@testable import VaultCore

/// Recovery spec section 6.1, "KDF". The vectors were made with Python (hashlib.pbkdf2_hmac, an HKDF written from RFC
/// 5869, and the `cryptography` package's X25519), not with this code.
struct RecoveryKeysTests {
    static let secret = RecoveryCode.Secret(bytes: Data(0..<16))!
    static let vaultID = VaultID(bytes: Data(0xa0..<0xa8))!
    static let salt = Data(0x10..<0x20)
    /// Test-only floor, so a derivation need not cost a second.
    static let cheap = 1_000...10_000_000
    static let strong: @Sendable (String) -> Int = { _ in 4 }

    static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    @Test func fixedVectorAtTheRealFloor() throws {
        let k = try RecoveryKeys.derive(passphrase: "correct horse battery staple", secret: Self.secret, vaultID: Self.vaultID,
                                        params: KDFParams(rounds: 600_000, salt: Self.salt))
        #expect(Self.hex(k.recipientKeyID) == "bee3200bde03145a9f8b2ae44e54591e")
        #expect(Self.hex(k.recipientKey.publicKey.rawRepresentation) == "04c31bfddc50224b1607c5fa1a1a247ddcc89ce96a203fc0442b4bd5af16fe27")
        #expect(Self.hex(k.tagKey.withUnsafeBytes { Data($0) }) == "53d7c99aa7b64cb500b5f6a50e5b75846d09a577a0839df0df4563dfa476c21e")
    }

    @Test func fixedVectorsForLatinAndCyrillicAtLowRounds() throws {
        let p = KDFParams(rounds: 1_000, salt: Self.salt)
        let latin = try RecoveryKeys.derive(passphrase: "čćžšđ-lozinka-12345", secret: Self.secret, vaultID: Self.vaultID, params: p, bounds: Self.cheap)
        #expect(Self.hex(latin.recipientKeyID) == "e03d5cc2f4ab6a525a67a754115cef0e")
        let cyr = try RecoveryKeys.derive(passphrase: "йогурт-ёлка-пароль-12", secret: Self.secret, vaultID: Self.vaultID, params: p, bounds: Self.cheap)
        #expect(Self.hex(cyr.recipientKeyID) == "489a2430d2189c6ebff80d6d85da9213")
    }

    @Test func composedAndDecomposedLettersGiveOneKey() throws {
        let p = KDFParams(rounds: 1_000, salt: Self.salt)
        for word in ["čćžšđ-lozinka-12345", "йогурт-ёлка-пароль-12"] {
            let nfc = word.precomposedStringWithCanonicalMapping, nfd = word.decomposedStringWithCanonicalMapping
            // The forms really are different bytes, or this test proves nothing.
            #expect(Array(nfc.utf8) != Array(nfd.utf8))
            let a = try RecoveryKeys.derive(passphrase: nfc, secret: Self.secret, vaultID: Self.vaultID, params: p, bounds: Self.cheap)
            let b = try RecoveryKeys.derive(passphrase: nfd, secret: Self.secret, vaultID: Self.vaultID, params: p, bounds: Self.cheap)
            let c = try RecoveryKeys.derive(passphrase: word.decomposedStringWithCompatibilityMapping, secret: Self.secret, vaultID: Self.vaultID, params: p, bounds: Self.cheap)
            #expect(a.recipientKeyID == b.recipientKeyID && b.recipientKeyID == c.recipientKeyID)
        }
    }

    @Test func eachInputChangesTheKey() throws {
        let p = KDFParams(rounds: 1_000, salt: Self.salt)
        func id(_ pass: String = "correct horse battery", secret: RecoveryCode.Secret = Self.secret, vault: VaultID = Self.vaultID, params: KDFParams = p) throws -> Data {
            try RecoveryKeys.derive(passphrase: pass, secret: secret, vaultID: vault, params: params, bounds: Self.cheap).recipientKeyID
        }
        let base = try id()
        #expect(try id() == base)
        #expect(try id("correct horse batterz") != base)
        #expect(try id("correct horse battery ") != base)   // no trimming
        #expect(try id(secret: RecoveryCode.Secret(bytes: Data(1..<17))!) != base)
        #expect(try id(vault: VaultID(bytes: Data(0xa1..<0xa9))!) != base)
        #expect(try id(params: KDFParams(rounds: 1_001, salt: Self.salt)) != base)
        #expect(try id(params: KDFParams(rounds: 1_000, salt: Data(0x11..<0x21))) != base)
    }

    @Test func roundsAreCheckedBeforeAnyDerivation() {
        for rounds in [599_999, 10_000_001, 0, -5, Int.max] {
            #expect(throws: RecoveryKeys.Failure.rounds(rounds)) {
                try RecoveryKeys.derive(passphrase: "correct horse battery", secret: Self.secret, vaultID: Self.vaultID,
                                        params: KDFParams(rounds: rounds, salt: Self.salt))
            }
        }
        #expect(throws: RecoveryKeys.Failure.unsupportedKDF("argon2id")) {
            try RecoveryKeys.derive(passphrase: "x", secret: Self.secret, vaultID: Self.vaultID,
                                    params: KDFParams(rounds: 600_000, salt: Self.salt, alg: "argon2id"))
        }
        #expect(throws: RecoveryKeys.Failure.badSalt) {
            try RecoveryKeys.derive(passphrase: "x", secret: Self.secret, vaultID: Self.vaultID, params: KDFParams(rounds: 600_000, salt: Data(0..<8)))
        }
        #expect(throws: RecoveryKeys.Failure.self) { try KDFParams.fresh(rounds: 599_999) }
        #expect(throws: RecoveryKeys.Failure.self) { try KDFParams.fresh(rounds: 10_000_001) }
        #expect((try? KDFParams.fresh(rounds: 600_000).salt.count) == 16)
    }

    @Test func passphraseFloor() throws {
        #expect(throws: PassphrasePolicy.Refusal.tooShort(have: 11)) { try PassphrasePolicy.check("elevenchars", score: Self.strong) }
        try PassphrasePolicy.check("twelvechars!", score: Self.strong)
        #expect(throws: PassphrasePolicy.Refusal.tooWeak(score: 2)) { try PassphrasePolicy.check("password1234", score: { _ in 2 }) }
        try PassphrasePolicy.check("password1234", score: { _ in 3 })
        // Short is refused without asking the scorer, so a weak scorer cannot hide a length refusal.
        var asked = false
        #expect(throws: PassphrasePolicy.Refusal.self) { try PassphrasePolicy.check("short", score: { _ in asked = true; return 4 }) }
        #expect(!asked)
        // Characters, not bytes: twelve Cyrillic letters pass, eleven do not.
        try PassphrasePolicy.check("абвгдежзийкл", score: Self.strong)
        #expect(throws: PassphrasePolicy.Refusal.tooShort(have: 11)) { try PassphrasePolicy.check("абвгдежзийк", score: Self.strong) }
    }

    @Test func setupMakesAConsistentState() throws {
        let s = try RecoverySetup.make(passphrase: "correct horse battery", score: Self.strong, rounds: 1_000, now: Date(timeIntervalSince1970: 0),
                                       secret: nil, vaultID: nil, bounds: Self.cheap)
        let secret = RecoveryCode.Secret(bytes: s.secret)!
        // The recipient public key and the tag come from the passphrase and the kit, and nothing else.
        let k = try RecoveryKeys.derive(passphrase: "correct horse battery", secret: secret, vaultID: s.vaultID, params: s.kdf, bounds: Self.cheap)
        #expect(k.recipientKey.publicKey.rawRepresentation == s.recipientPublicKey)
        #expect(RecoveryKeys.tagIsValid(s.tag, tagKey: k.tagKey, writerPublicKey: s.writerPublicKey, params: s.kdf, vaultID: s.vaultID))
        let writer = try Curve25519.Signing.PrivateKey(rawRepresentation: s.writerPrivateKey)
        #expect(writer.publicKey.rawRepresentation == s.writerPublicKey)
        #expect(s.recoveryCode == RecoveryCode.format(secret))
        #expect(!"\(s)".contains(s.recoveryCode!) && !String(reflecting: s).contains(RecoveryCode.groups(secret)[0]))
    }

    @Test func setupRefusesAWeakOrShortPassphraseAndBadRounds() {
        #expect(throws: PassphrasePolicy.Refusal.self) {
            try RecoverySetup.create(passphrase: "short", score: Self.strong, rounds: 600_000)
        }
        #expect(throws: PassphrasePolicy.Refusal.self) {
            try RecoverySetup.create(passphrase: "a long but weak one", score: { _ in 1 }, rounds: 600_000)
        }
        #expect(throws: RecoveryKeys.Failure.rounds(1_000)) {
            try RecoverySetup.create(passphrase: "correct horse battery", score: Self.strong, rounds: 1_000)
        }
    }

    @Test func changingThePassphraseKeepsTheCodeAndChangesTheKeys() throws {
        let a = try RecoverySetup.make(passphrase: "correct horse battery", score: Self.strong, rounds: 1_000, now: Date(), secret: nil, vaultID: nil, bounds: Self.cheap)
        let b = try RecoverySetup.make(passphrase: "another long phrase", score: Self.strong, rounds: 1_000, now: Date(),
                                       secret: RecoveryCode.Secret(bytes: a.secret), vaultID: a.vaultID, bounds: Self.cheap)
        #expect(a.secret == b.secret && a.vaultID == b.vaultID)
        #expect(a.recipientPublicKey != b.recipientPublicKey && a.kdf.salt != b.kdf.salt && a.tag != b.tag)
    }

    @Test func theRealSetupUsesTheFloor() throws {
        let s = try RecoverySetup.create(passphrase: "correct horse battery", score: Self.strong, rounds: 600_000)
        #expect(s.kdf.rounds == 600_000 && s.kdf.salt.count == 16 && s.secret.count == 16 && s.shares == nil)
        let again = try RecoverySetup.changePassphrase(of: s, to: "a different long phrase", score: Self.strong, rounds: 600_000)
        #expect(again.secret == s.secret && again.vaultID == s.vaultID && again.tag != s.tag)
    }
}
