import CommonCrypto
import CryptoKit
import Foundation

/// Cross-platform portable encrypted export/import container (`HPVAULT1`), byte-compatible with Go `cross/bundle`.
public enum PortableBundle {
    public static let magic = Data("HPVAULT1\n".utf8)
    public static let formatName = "hushporter-vault-1"
    public static let cxfFormatName = "hushporter-cxf-1"
    public static let defaultIterations = 600_000
    public static let minIterations = 100_000
    public static let maxIterations = 2_000_000
    public static let maxHeaderBytes = 64 * 1024

    public struct KDFParams: Codable, Equatable, Sendable {
        public var alg: String
        public var iterations: Int
        public var salt: Data
        public init(alg: String = "pbkdf2-sha256", iterations: Int = PortableBundle.defaultIterations, salt: Data) {
            self.alg = alg; self.iterations = iterations; self.salt = salt
        }
    }

    public struct Header: Codable, Equatable, Sendable {
        public var alg: String
        public var created: String
        public var deviceID: String
        public var format: String
        public var kdf: KDFParams
        public var nonce: Data

        enum CodingKeys: String, CodingKey {
            case alg, created, format, kdf, nonce
            case deviceID = "device_id"
        }
    }

    public struct Item: Codable, Equatable, Sendable {
        public var name: String
        public var kind: String
        public var value: String?
        public var hosts: [String]
        public var mode: String
        public var note: String?
        public var updatedAt: String
        public var deviceID: String
        public var deleted: Bool?

        public init(
            name: String, kind: String = "api_key", value: String? = nil, hosts: [String] = [],
            mode: String = "ask", note: String? = nil, updatedAt: String, deviceID: String, deleted: Bool? = nil
        ) {
            self.name = name; self.kind = kind; self.value = value; self.hosts = hosts
            self.mode = mode; self.note = note; self.updatedAt = updatedAt; self.deviceID = deviceID; self.deleted = deleted
        }
    }

    public struct Payload: Codable, Equatable, Sendable {
        public var format: String
        public var exportedAt: String
        public var items: [Item]
        public init(format: String, exportedAt: String, items: [Item]) {
            self.format = format; self.exportedAt = exportedAt; self.items = items
        }
    }

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case weakPassphrase
        case badFormat
        case decryptFailed
        public var description: String {
            switch self {
            case .weakPassphrase: "passphrase must be at least 8 characters"
            case .badFormat: "not a Hushporter portable vault bundle (HPVAULT1)"
            case .decryptFailed: "bundle does not open with this passphrase, or its contents were altered"
            }
        }
    }

    static func derivePBKDF2(passphrase: Data, salt: Data, iterations: Int) throws -> SymmetricKey {
        var derived = [UInt8](repeating: 0, count: 32)
        let status = passphrase.withUnsafeBytes { passBuf in
            salt.withUnsafeBytes { saltBuf in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passBuf.baseAddress?.assumingMemoryBound(to: Int8.self), passphrase.count,
                    saltBuf.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    &derived, derived.count
                )
            }
        }
        guard status == kCCSuccess else { throw Failure.decryptFailed }
        defer { derived.resetBytes(in: 0..<derived.count) }
        return SymmetricKey(data: derived)
    }

    static func randomBytes(_ count: Int) -> Data {
        var buf = [UInt8](repeating: 0, count: count)
        precondition(SecRandomCopyBytes(kSecRandomDefault, count, &buf) == errSecSuccess)
        return Data(buf)
    }

    static var canonicalEncoder: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }

    public static func seal(
        passphrase: Data, deviceID: String, items: [Item], cxf: Bool = false, now: Date = Date()
    ) throws -> Data {
        guard passphrase.count >= 8 else { throw Failure.weakPassphrase }
        let salt = randomBytes(16)
        let nonceBytes = randomBytes(12)
        let fmt = cxf ? cxfFormatName : formatName
        let ts = ISO8601DateFormatter().string(from: now)
        let hdr = Header(
            alg: "AES-256-GCM",
            created: ts,
            deviceID: deviceID,
            format: fmt,
            kdf: KDFParams(iterations: defaultIterations, salt: salt),
            nonce: nonceBytes
        )
        let hdrBytes = try canonicalEncoder.encode(hdr)
        let payloadBytes = try canonicalEncoder.encode(Payload(format: fmt, exportedAt: ts, items: items))
        let key = try derivePBKDF2(passphrase: passphrase, salt: salt, iterations: defaultIterations)
        let nonce = try AES.GCM.Nonce(data: nonceBytes)
        let aad = magic + hdrBytes
        let sealed = try AES.GCM.seal(payloadBytes, using: key, nonce: nonce, authenticating: aad)

        var out = Data()
        out.append(magic)
        let len = UInt32(hdrBytes.count)
        out.append(contentsOf: [UInt8(len >> 24 & 0xff), UInt8(len >> 16 & 0xff), UInt8(len >> 8 & 0xff), UInt8(len & 0xff)])
        out.append(hdrBytes)
        out.append(sealed.ciphertext)
        out.append(sealed.tag)
        return out
    }

    public static func open(_ raw: Data, passphrase: Data) throws -> (payload: Payload, header: Header) {
        guard raw.starts(with: magic), raw.count >= magic.count + 4 + 16 else { throw Failure.badFormat }
        let off = magic.count
        let hdrLen = (Int(raw[off]) << 24) | (Int(raw[off + 1]) << 16) | (Int(raw[off + 2]) << 8) | Int(raw[off + 3])
        guard hdrLen > 0, hdrLen <= maxHeaderBytes, raw.count >= off + 4 + hdrLen + 16 else { throw Failure.badFormat }

        let hdrBytes = raw[(off + 4)..<(off + 4 + hdrLen)]
        let ctAndTag = raw[(off + 4 + hdrLen)...]
        guard let hdr = try? JSONDecoder().decode(Header.self, from: hdrBytes) else { throw Failure.badFormat }
        guard hdr.alg == "AES-256-GCM",
              hdr.kdf.alg == "pbkdf2-sha256",
              (minIterations...maxIterations).contains(hdr.kdf.iterations),
              hdr.kdf.salt.count >= 16,
              hdr.nonce.count == 12 else { throw Failure.decryptFailed }

        let key = try derivePBKDF2(passphrase: passphrase, salt: hdr.kdf.salt, iterations: hdr.kdf.iterations)
        let nonce = try AES.GCM.Nonce(data: hdr.nonce)
        let ct = ctAndTag.dropLast(16)
        let tag = ctAndTag.suffix(16)
        guard let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag),
              let plain = try? AES.GCM.open(box, using: key, authenticating: magic + hdrBytes),
              let payload = try? JSONDecoder().decode(Payload.self, from: plain) else {
            throw Failure.decryptFailed
        }
        return (payload, hdr)
    }

    /// Exports policy names and rules with zero secret values.
    public static func exportRulesOnly(_ policy: Policy) throws -> Data {
        var rules: [String: Item] = [:]
        let ts = ISO8601DateFormatter().string(from: Date())
        for (name, r) in policy.keys where !name.hasPrefix("_") {
            rules[name] = Item(
                name: name,
                kind: r.login != nil ? "password" : "api_key",
                value: nil,
                hosts: r.hosts.sorted(),
                mode: r.mode.rawValue,
                note: r.note,
                updatedAt: ts,
                deviceID: "local"
            )
        }
        let doc: [String: Any] = [
            "version": 1,
            "format": "hushporter-rules-1",
            "rules": try JSONSerialization.jsonObject(with: canonicalEncoder.encode(rules))
        ]
        return try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    }
}
