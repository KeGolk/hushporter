import CryptoKit
import Foundation

/// What a scheduled backup needs to write: public data and the writer key, all from `_recovery`. No passphrase.
public struct BackupWriter: Equatable, Sendable {
    public var vaultID: VaultID
    public var kdf: KDFParams
    public var recipientPublicKey: Data
    public var writerPrivateKey: Data
    public var tag: Data

    public init(vaultID: VaultID, kdf: KDFParams, recipientPublicKey: Data, writerPrivateKey: Data, tag: Data) {
        self.vaultID = vaultID; self.kdf = kdf; self.recipientPublicKey = recipientPublicKey
        self.writerPrivateKey = writerPrivateKey; self.tag = tag
    }

    public init(_ state: RecoveryState) {
        self.init(vaultID: state.vaultID, kdf: state.kdf, recipientPublicKey: state.recipientPublicKey,
                  writerPrivateKey: state.writerPrivateKey, tag: state.tag)
    }
}

/// The readable part of a format 2 file. It is covered by the writer tag (through the KDF settings) and by the
/// signature over the whole file.
public struct Backup2Header: Codable, Equatable, Sendable {
    public var format: String
    /// UTC, `2026-11-09T21:04:00Z`.
    public var created: String
    /// 16 lower-case hex characters.
    public var vaultID: String
    public var appVersion: String
    public var kdf: KDFParams
    public var recipientKeyID: Data
    public var writerPublicKey: Data
    public var tag: Data
    public var hpkeSuite: String
    public var encapsulatedKey: Data
}

/// Recovery spec section 2: file format `hushporter-backup-2`.
///
/// ```
/// "HPBK2\n"  u32 header length  header (canonical JSON, sorted keys)
/// chunks     each: u32 length, then the HPKE ciphertext of up to 1 MiB of plaintext,
///            aad = SHA-256(header) || chunk index (u64 BE) || final flag (1 byte)
/// trailer    Ed25519 signature (64 bytes) over SHA-256(header || every chunk ciphertext)
/// ```
public enum Backup2 {
    public static let magic = Data("HPBK2\n".utf8)
    public static let format = "hushporter-backup-2"
    public static let suiteName = "X25519-HKDF-SHA256-ChaChaPoly"
    public static let chunkSize = 1 << 20
    static let tagSize = 16
    static let signatureSize = 64
    static let maxHeader = 16 * 1024
    /// Fixed HPKE info, so the key schedule is bound to this format.
    static let info = Data("hushporter-backup-2".utf8)
    static let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)

    /// Why a file would not open. Everything after the derivation says only the two plain sentences in `description`;
    /// the case is for tests and logs and tells nothing an attacker could use.
    public enum Failure: Error, Equatable, Sendable, CustomStringConvertible {
        case notABackup
        case damaged(String)
        case unsupported(String)
        case rounds(Int)
        case kitMissing
        case kitCode(RecoveryCode.Failure)
        case wrongKey
        case tag
        case signature
        case decrypt

        public var description: String {
            switch self {
            case .notABackup: return "this is not a Hushporter backup"
            case .damaged(let w): return "this backup file is damaged or cut short (\(w))"
            case .unsupported(let w): return "this backup uses something this version does not know (\(w))"
            case .rounds(let n): return RecoveryKeys.Failure.rounds(n).description
            case .kitMissing: return "this backup needs the recovery kit code"
            case .kitCode(let f): return f.description
            case .wrongKey: return "wrong passphrase or kit, or the file was changed"
            case .tag, .signature, .decrypt: return "the file was changed: your passphrase and kit are right, but this backup does not check out"
            }
        }
    }

    public struct Opened {
        public let contents: Contents2
        public let header: Backup2Header
    }

    static var headerEncoder: JSONEncoder { let e = JSONEncoder(); e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]; return e }
    static var plistEncoder: PropertyListEncoder { let e = PropertyListEncoder(); e.outputFormat = .binary; return e }

    static func timestamp(_ d: Date) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        f.timeZone = TimeZone(identifier: "UTC")
        return f.string(from: d)
    }

    // MARK: writing

    public static func seal(_ contents: Contents2, writer: BackupWriter, appVersion: String, now: Date = Date()) throws -> Data {
        try seal(plaintext: plistEncoder.encode(contents), writer: writer, appVersion: appVersion, now: now, chunkSize: chunkSize)
    }

    /// `chunkSize` is replaceable only inside the module, so tests can make many small chunks.
    static func seal(plaintext: Data, writer: BackupWriter, appVersion: String, now: Date, chunkSize: Int) throws -> Data {
        let signer = try Curve25519.Signing.PrivateKey(rawRepresentation: writer.writerPrivateKey)
        let recipient = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: writer.recipientPublicKey)
        var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: suite, info: info)
        let header = Backup2Header(format: format, created: timestamp(now), vaultID: writer.vaultID.hex, appVersion: appVersion,
                                   kdf: writer.kdf, recipientKeyID: RecoveryKeys.keyID(of: writer.recipientPublicKey),
                                   writerPublicKey: signer.publicKey.rawRepresentation, tag: writer.tag, hpkeSuite: suiteName,
                                   encapsulatedKey: sender.encapsulatedKey)
        let headerBytes = try headerEncoder.encode(header)
        let headerHash = Data(SHA256.hash(data: headerBytes))

        var pieces: [Data] = []
        var at = plaintext.startIndex
        repeat {
            let end = plaintext.index(at, offsetBy: min(chunkSize, plaintext.distance(from: at, to: plaintext.endIndex)))
            pieces.append(plaintext[at..<end])
            at = end
        } while at < plaintext.endIndex

        var out = magic + Data(be32(headerBytes.count)) + headerBytes
        var digest = SHA256()
        digest.update(data: headerBytes)
        for (i, piece) in pieces.enumerated() {
            let ct = try sender.seal(Data(piece), authenticating: aad(headerHash, index: UInt64(i), final: i == pieces.count - 1))
            digest.update(data: ct)
            out += Data(be32(ct.count)) + ct
        }
        out += try signer.signature(for: Data(digest.finalize()))
        return out
    }

    static func aad(_ headerHash: Data, index: UInt64, final: Bool) -> Data {
        headerHash + Data(be64(index)) + Data([final ? 1 : 0])
    }

    // MARK: reading

    public static func open(_ file: Data, passphrase: String, kitCode: String) throws -> Opened {
        try open(file, passphrase: passphrase, kitCode: kitCode, bounds: Sealing.allowedRounds)
    }

    static func u32(_ d: Data, at i: Int) -> Int { d[d.startIndex + i..<d.startIndex + i + 4].reduce(0) { $0 << 8 | Int($1) } }

    /// The open order of the spec: parse the header, check bounds (rounds, sizes, suite) before any work, check the
    /// typed kit code's checksum, derive, compare the key ID, check the tag, check the signature over the whole file,
    /// then decrypt.
    static func open(_ file: Data, passphrase: String, kitCode: String, bounds: ClosedRange<Int>) throws -> Opened {
        let file = Data(file)   // zero-based indices
        guard file.starts(with: magic) else { throw Failure.notABackup }
        var pos = magic.count
        guard file.count >= pos + 4 else { throw Failure.damaged("no header") }
        let hl = u32(file, at: pos)
        pos += 4
        guard hl > 0, hl <= maxHeader, file.count >= pos + hl + signatureSize else { throw Failure.damaged("header size") }
        let headerBytes = file[pos..<pos + hl]
        pos += hl
        guard let header = try? JSONDecoder().decode(Backup2Header.self, from: headerBytes) else { throw Failure.damaged("header") }
        // These names come from the file, which is not trusted yet: a message names the field, never what it holds.
        guard header.format == format else { throw Failure.unsupported("its format") }
        guard header.hpkeSuite == suiteName else { throw Failure.unsupported("its cipher suite") }
        guard header.kdf.alg == KDFParams.algorithm else { throw Failure.unsupported("its key derivation") }
        guard bounds.contains(header.kdf.rounds) else { throw Failure.rounds(header.kdf.rounds) }
        guard header.kdf.salt.count == KDFParams.saltLength, header.recipientKeyID.count == 16, header.writerPublicKey.count == 32,
              header.tag.count == 32, header.encapsulatedKey.count == 32, let vaultID = VaultID(hex: header.vaultID),
              let created = parseTimestamp(header.created), Self.isPlainVersion(header.appVersion) else {
            throw Failure.damaged("header fields")
        }

        // The chunks, framed by their lengths, up to the 64-byte trailer.
        let trailerStart = file.count - signatureSize
        var chunks: [Data] = []
        while pos < trailerStart {
            guard trailerStart - pos >= 4 else { throw Failure.damaged("chunk frame") }
            let n = u32(file, at: pos)
            pos += 4
            guard n >= tagSize, n <= chunkSize + tagSize, pos + n <= trailerStart else { throw Failure.damaged("chunk size") }
            chunks.append(file[pos..<pos + n])
            pos += n
        }
        guard !chunks.isEmpty else { throw Failure.damaged("no chunks") }

        let secret: RecoveryCode.Secret
        do { secret = try RecoveryCode.parse(kitCode) } catch let f as RecoveryCode.Failure { throw Failure.kitCode(f) }

        let keys: RecoveryKeys.Keys
        do { keys = try RecoveryKeys.derive(passphrase: passphrase, secret: secret, vaultID: vaultID, params: header.kdf, bounds: bounds) }
        catch let f as RecoveryKeys.Failure {
            if case .rounds(let n) = f { throw Failure.rounds(n) }
            throw Failure.unsupported(f.description)
        }
        guard keys.recipientKeyID == header.recipientKeyID else { throw Failure.wrongKey }
        guard RecoveryKeys.tagIsValid(header.tag, tagKey: keys.tagKey, writerPublicKey: header.writerPublicKey, params: header.kdf, vaultID: vaultID)
        else { throw Failure.tag }

        var digest = SHA256()
        digest.update(data: headerBytes)
        for c in chunks { digest.update(data: c) }
        guard let writer = try? Curve25519.Signing.PublicKey(rawRepresentation: header.writerPublicKey),
              writer.isValidSignature(file[trailerStart...], for: Data(digest.finalize())) else { throw Failure.signature }

        let headerHash = Data(SHA256.hash(data: headerBytes))
        var plain = Data()
        do {
            var receiver = try HPKE.Recipient(privateKey: keys.recipientKey, ciphersuite: suite, info: info, encapsulatedKey: header.encapsulatedKey)
            for (i, c) in chunks.enumerated() {
                plain += try receiver.open(c, authenticating: aad(headerHash, index: UInt64(i), final: i == chunks.count - 1))
            }
        } catch { throw Failure.decrypt }
        guard var contents = try? PropertyListDecoder().decode(Contents2.self, from: plain) else { throw Failure.unsupported("its contents") }
        contents.sealedBy = BackupSeal(vaultID: vaultID, writerPublicKey: header.writerPublicKey, created: created)
        return Opened(contents: contents, header: header)
    }

    /// The header of a file, without opening it: the backup list shows its date and vault ID. Nothing here is
    /// authenticated, so a header comes back only when its format, vault ID, date and version are all well formed, and
    /// the vault ID is in its one canonical spelling. Anything else is not listed as a backup.
    public static func peek(_ file: Data) -> Backup2Header? {
        let file = Data(file)
        guard file.starts(with: magic), file.count >= magic.count + 4 else { return nil }
        let hl = u32(file, at: magic.count)
        guard hl > 0, hl <= maxHeader, file.count >= magic.count + 4 + hl,
              var h = try? JSONDecoder().decode(Backup2Header.self, from: file[magic.count + 4..<magic.count + 4 + hl]),
              h.format == format, let id = VaultID(hex: h.vaultID), parseTimestamp(h.created) != nil, isPlainVersion(h.appVersion)
        else { return nil }
        h.vaultID = id.hex
        return h
    }

    /// The UTC form `timestamp` writes, and nothing else.
    static func parseTimestamp(_ s: String) -> Date? {
        guard s.utf8.count == 20 else { return nil }
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        f.timeZone = TimeZone(identifier: "UTC")
        guard let d = f.date(from: s), timestamp(d) == s else { return nil }
        return d
    }

    /// An app version as Hushporter writes one: 1 to 32 ASCII letters, digits, dots, dashes and plus signs.
    static func isPlainVersion(_ s: String) -> Bool {
        (1...32).contains(s.utf8.count) && s.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x2E || $0 == 0x2D || $0 == 0x2B }
    }
}

/// Either format, by looking at the first bytes. Format 1 files open through the existing `Sealing` code, on the
/// passphrase alone ("older format, made before your recovery kit").
public enum BackupFile {
    public enum Format: Equatable, Sendable { case v1, v2, unknown }
    public enum Opened {
        case legacy(Sealing.Contents)
        case current(Contents2, Backup2Header)
    }

    public static func format(of data: Data) -> Format {
        if data.starts(with: Backup2.magic) { return .v2 }
        if let s = try? Sealing.dec.decode(Sealing.Sealed.self, from: data), s.format == "hushporter-backup-1" { return .v1 }
        return .unknown
    }

    public static func open(_ data: Data, passphrase: String, kitCode: String?) throws -> Opened {
        switch format(of: data) {
        case .v1: return .legacy(try Sealing.open(data, passphrase: passphrase))
        case .v2:
            guard let kitCode else { throw Backup2.Failure.kitMissing }
            let o = try Backup2.open(data, passphrase: passphrase, kitCode: kitCode)
            return .current(o.contents, o.header)
        case .unknown: throw Backup2.Failure.notABackup
        }
    }
}
