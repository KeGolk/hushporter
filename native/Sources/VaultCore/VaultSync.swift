import CryptoKit
import Foundation

/// Cross-platform zero-knowledge encrypted sync (`HPSYNC1`) compatible with Go `cross/sync`.
public enum VaultSync {
    public static let magic = Data("HPSYNC1\n".utf8)
    public static let formatName = "hushporter-sync-1"
    public static let signatureSize = 64

    public struct Header: Codable, Equatable, Sendable {
        public var alg: String
        public var deviceID: String
        public var devicePubKey: Data
        public var format: String
        public var kdf: PortableBundle.KDFParams
        public var nonce: Data
        public var revision: Int
        public var updatedAt: String

        enum CodingKeys: String, CodingKey {
            case alg, format, kdf, nonce, revision
            case deviceID = "device_id"
            case devicePubKey = "device_pubkey"
            case updatedAt = "updated_at"
        }
    }

    public struct SyncState: Codable, Equatable, Sendable {
        public var revision: Int
        public var items: [PortableBundle.Item]
        public init(revision: Int, items: [PortableBundle.Item]) {
            self.revision = revision; self.items = items
        }
    }

    public struct PendingRuleApproval: Equatable, Sendable {
        public var key: String
        public var reason: String
        public var remote: PortableBundle.Item
    }

    public struct MergeResult: Equatable, Sendable {
        public var merged: [PortableBundle.Item]
        public var pendingApprovals: [PendingRuleApproval]
        public var updatedCount: Int
        public var revision: Int
    }

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case badFormat
        case badSignature
        case untrustedPeer
        case downgrade(local: Int, remote: Int)
        case decryptFailed
        public var description: String {
            switch self {
            case .badFormat: "not a Hushporter sync envelope (HPSYNC1)"
            case .badSignature: "HPSYNC1 Ed25519 device signature verification failed"
            case .untrustedPeer: "HPSYNC1 signer is not in trustedPeers (CRIT-05)"
            case .downgrade(let l, let r): "HPSYNC1 revision \(r) is older than local minimum revision \(l)"
            case .decryptFailed: "sync envelope does not open with this passphrase"
            }
        }
    }

    public static func seal(
        passphrase: Data, deviceID: String, signingKey: Curve25519.Signing.PrivateKey, state: SyncState, now: Date = Date()
    ) throws -> Data {
        guard passphrase.count >= 8 else { throw PortableBundle.Failure.weakPassphrase }
        let salt = PortableBundle.randomBytes(16)
        let nonceBytes = PortableBundle.randomBytes(12)
        let ts = ISO8601DateFormatter().string(from: now)
        let hdr = Header(
            alg: "AES-256-GCM",
            deviceID: deviceID,
            devicePubKey: signingKey.publicKey.rawRepresentation,
            format: formatName,
            kdf: PortableBundle.KDFParams(iterations: PortableBundle.defaultIterations, salt: salt),
            nonce: nonceBytes,
            revision: state.revision,
            updatedAt: ts
        )
        let hdrBytes = try PortableBundle.canonicalEncoder.encode(hdr)
        let plain = try PortableBundle.canonicalEncoder.encode(state)
        let key = try PortableBundle.derivePBKDF2(passphrase: passphrase, salt: salt, iterations: PortableBundle.defaultIterations)
        let nonce = try AES.GCM.Nonce(data: nonceBytes)
        let sealed = try AES.GCM.seal(plain, using: key, nonce: nonce, authenticating: magic + hdrBytes)

        var body = Data()
        body.append(magic)
        let len = UInt32(hdrBytes.count)
        body.append(contentsOf: [UInt8(len >> 24 & 0xff), UInt8(len >> 16 & 0xff), UInt8(len >> 8 & 0xff), UInt8(len & 0xff)])
        body.append(hdrBytes)
        body.append(sealed.ciphertext)
        body.append(sealed.tag)

        let digest = Data(SHA256.hash(data: body))
        let sig = try signingKey.signature(for: digest)
        return body + sig
    }

    public static func open(
        _ raw: Data,
        passphrase: Data,
        trustedPeers: [Data],
        minRevision: Int = 0
    ) throws -> (state: SyncState, header: Header) {
        guard !trustedPeers.isEmpty else { throw Failure.untrustedPeer }
        guard raw.starts(with: magic), raw.count >= magic.count + 4 + 16 + signatureSize else { throw Failure.badFormat }
        let body = raw.dropLast(signatureSize)
        let sig = raw.suffix(signatureSize)

        let off = magic.count
        let hdrLen = (Int(body[off]) << 24) | (Int(body[off + 1]) << 16) | (Int(body[off + 2]) << 8) | Int(body[off + 3])
        guard hdrLen > 0, hdrLen <= PortableBundle.maxHeaderBytes, body.count >= off + 4 + hdrLen + 16 else { throw Failure.badFormat }

        let hdrBytes = body[(off + 4)..<(off + 4 + hdrLen)]
        let ctAndTag = body[(off + 4 + hdrLen)...]
        guard let hdr = try? JSONDecoder().decode(Header.self, from: hdrBytes),
              hdr.format == formatName,
              hdr.revision >= 0,
              let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: hdr.devicePubKey) else {
            throw Failure.badFormat
        }
        guard trustedPeers.contains(hdr.devicePubKey) else { throw Failure.untrustedPeer }
        let digest = Data(SHA256.hash(data: body))
        guard pub.isValidSignature(sig, for: digest) else { throw Failure.badSignature }

        guard hdr.alg == "AES-256-GCM",
              hdr.kdf.alg == "pbkdf2-sha256",
              (PortableBundle.minIterations...PortableBundle.maxIterations).contains(hdr.kdf.iterations),
              hdr.kdf.salt.count >= 16,
              hdr.nonce.count == 12 else { throw Failure.decryptFailed }

        let key = try PortableBundle.derivePBKDF2(passphrase: passphrase, salt: hdr.kdf.salt, iterations: hdr.kdf.iterations)
        let nonce = try AES.GCM.Nonce(data: hdr.nonce)
        let ct = ctAndTag.dropLast(16)
        let tag = ctAndTag.suffix(16)
        guard let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag),
              let plain = try? AES.GCM.open(box, using: key, authenticating: magic + hdrBytes),
              let st = try? JSONDecoder().decode(SyncState.self, from: plain),
              st.revision == hdr.revision else {
            throw Failure.decryptFailed
        }
        if st.revision < minRevision { throw Failure.downgrade(local: minRevision, remote: st.revision) }
        return (st, hdr)
    }

    /// Deterministic per-item LWW + tombstone merge with automatic widening protection.
    public static func merge(localRevision: Int, local: [PortableBundle.Item], remoteRevision: Int, remote: [PortableBundle.Item]) -> MergeResult {
        var map = Dictionary(uniqueKeysWithValues: local.map { ($0.name, $0) })
        var pending: [PendingRuleApproval] = []
        var updated = 0

        for rem in remote {
            guard let loc = map[rem.name] else {
                // CRIT-05 / RT-04: quarantine ANY new automatic/none/unset non-deleted key, even with empty hosts.
                if rem.deleted != true && modeRank(rem.mode) <= 1 {
                    var safe = rem
                    safe.mode = "ask"
                    map[rem.name] = safe
                    pending.append(PendingRuleApproval(key: rem.name, reason: "new automatic key from peer held at ask until approved", remote: rem))
                } else {
                    map[rem.name] = rem
                }
                updated += 1
                continue
            }
            if isNewer(rem, than: loc) {
                if rem.deleted == true && loc.deleted != true {
                    pending.append(PendingRuleApproval(key: rem.name, reason: "peer deleted existing key; held until approved", remote: rem))
                } else if widensRule(local: loc, remote: rem) {
                    // RT-04: never silently swap secret value/note/kind when a peer widens rules; hold entire remote item.
                    pending.append(PendingRuleApproval(key: rem.name, reason: "peer rule widens hosts or lowers approval mode; held until approved", remote: rem))
                } else {
                    map[rem.name] = rem
                    updated += 1
                }
            }
        }

        let sorted = map.values.sorted { $0.name < $1.name }
        return MergeResult(merged: sorted, pendingApprovals: pending, updatedCount: updated, revision: max(localRevision, remoteRevision) + 1)
    }

    private static func parseRFC3339(_ s: String) -> Date? {
        let f1 = ISO8601DateFormatter()
        f1.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f1.date(from: s) { return d }
        let f2 = ISO8601DateFormatter()
        f2.formatOptions = [.withInternetDateTime]
        return f2.date(from: s)
    }

    private static func isNewer(_ a: PortableBundle.Item, than b: PortableBundle.Item) -> Bool {
        let da = parseRFC3339(a.updatedAt)
        let db = parseRFC3339(b.updatedAt)
        switch (da, db) {
        case let (la?, lb?):
            if la != lb { return la > lb }
            return a.deviceID > b.deviceID
        case (.some, .none):
            return true
        case (.none, .some):
            // RT-04: a malformed non-RFC3339 timestamp (e.g. "z") must never beat a valid local RFC3339 timestamp.
            return false
        case (.none, .none):
            return false
        }
    }

    /// Strictness rank covering both Hushporter modes (`ask`/`automatic`) and Stand-in approval levels (`each`/`writes`/`none`).
    private static func modeRank(_ mode: String) -> Int {
        switch mode.lowercased() {
        case "ask", "each": return 3
        case "writes": return 2
        default: return 1 // "automatic", "none", ""
        }
    }

    private static func widensRule(local: PortableBundle.Item, remote: PortableBundle.Item) -> Bool {
        if remote.deleted == true { return false }
        if modeRank(remote.mode) < modeRank(local.mode) { return true }
        if !local.hosts.isEmpty && remote.hosts.isEmpty { return true }
        let have = Set(local.hosts.map { $0.lowercased() })
        return remote.hosts.contains { !have.contains($0.lowercased()) }
    }
}
