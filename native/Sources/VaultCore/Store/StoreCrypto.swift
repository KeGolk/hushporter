import CryptoKit
import Foundation

/// P1: the store's keys and the associated data that ties every ciphertext to where it belongs. Spec:
/// `store-and-items-spec.md` sections 4 and 5. One root key (SRK, in the keychain) gives, through HKDF with the store
/// id as salt, a key-wrapping key, an index key and the manifest's HMAC key. Each item and each attachment has its own
/// random key, stored only wrapped.
public struct StoreKeyring: Sendable {
    let wrap: SymmetricKey
    let index: SymmetricKey
    let manifest: SymmetricKey
    let storeId: String

    public init(root: SymmetricKey, storeId: String) {
        let salt = Data(storeId.utf8)
        func derive(_ info: String) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: root, salt: salt, info: Data("hp-store-v1 \(info)".utf8), outputByteCount: 32)
        }
        wrap = derive("wrap"); index = derive("index"); manifest = derive("manifest")
        self.storeId = storeId
    }

    // MARK: associated data. Every field is joined with `|`; ids are hex and types are fixed words, so no field can
    // contain the separator and two different contexts never produce the same bytes.

    func itemKeyAD(_ id: String, _ version: UInt64) -> Data { Data("hp-store-v1|itemkey|\(storeId)|\(id)|\(version)".utf8) }
    func itemBodyAD(_ id: String, _ version: UInt64) -> Data { Data("hp-store-v1|item|\(storeId)|\(id)|\(version)".utf8) }
    func indexAD(_ counter: UInt64) -> Data { Data("hp-store-v1|index|\(storeId)|\(counter)".utf8) }
    func fileKeyAD(_ item: String, _ file: String) -> Data { Data("hp-store-v1|filekey|\(storeId)|\(item)|\(file)".utf8) }
    func chunkAD(_ item: String, _ file: String, _ n: UInt64, last: Bool) -> Data {
        Data("hp-store-v1|file|\(storeId)|\(item)|\(file)|\(n)|\(last ? 1 : 0)".utf8)
    }

    // MARK: sealing

    static func seal(_ plain: Data, _ key: SymmetricKey, _ ad: Data) throws -> Data {
        guard let c = try AES.GCM.seal(plain, using: key, authenticating: ad).combined else { throw StoreError.crypto }
        return c
    }

    static func open(_ combined: Data, _ key: SymmetricKey, _ ad: Data) throws -> Data {
        try AES.GCM.open(AES.GCM.SealedBox(combined: combined), using: key, authenticating: ad)
    }

    func wrapKey(_ k: SymmetricKey, ad: Data) throws -> Data { try Self.seal(k.withUnsafeBytes { Data($0) }, wrap, ad) }
    func unwrapKey(_ blob: Data, ad: Data) throws -> SymmetricKey { SymmetricKey(data: try Self.open(blob, wrap, ad)) }

    func mac(_ data: Data) -> Data { Data(HMAC<SHA256>.authenticationCode(for: data, using: manifest)) }
    func macValid(_ mac: Data, for data: Data) -> Bool { HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: data, using: manifest) }

    /// 128 random bits as lower-case hex: item ids, attachment ids and the store id.
    public static func newId() -> String {
        SymmetricKey(size: SymmetricKeySize(bitCount: 128)).withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() }
    }
}

public enum StoreError: Error, Equatable, CustomStringConvertible {
    case crypto
    case badFile(String)
    /// The store failed its checks on open; it stays read-only until the user decides (`ItemStore.acknowledge`).
    case untrusted([StoreProblem])
    case noSuchItem(String)
    case tooLarge(String)
    case conflictingItemChanges

    public var description: String {
        switch self {
        case .crypto: "encryption failed"
        case .badFile(let f): "unreadable store file \(f)"
        case .untrusted(let p): "the store failed its checks: " + p.map(\.description).joined(separator: "; ")
        case .noSuchItem(let id): "no item \(id)"
        case .conflictingItemChanges: "a batch contains more than one change to the same item"
        case .tooLarge(let what): "\(what) is over the limit"
        }
    }
}

/// What `ItemStore.open` can find, each with its own words for the user (spec section 5).
public enum StoreProblem: Equatable, Sendable, CustomStringConvertible {
    case manifestTampered
    case missing(String)
    case replaced(String)
    case rolledBack(manifest: UInt64, expected: UInt64)
    case counterAhead(manifest: UInt64, expected: UInt64)
    case unlisted(Int)

    public var description: String {
        switch self {
        case .manifestTampered: "the store was changed outside Hushporter"
        case .missing: "an item was deleted outside Hushporter"
        case .replaced: "an item was replaced outside Hushporter"
        case .rolledBack(let m, let e): "the store was rolled back to an older copy (step \(m), expected \(e))"
        case .counterAhead(let m, let e): "the store is ahead of this Mac's record (step \(m), expected \(e))"
        case .unlisted(let n): "\(n) file\(n == 1 ? "" : "s") not written by Hushporter set aside"
        }
    }
}
