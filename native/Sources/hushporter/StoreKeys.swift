import CryptoKit
import Foundation
import VaultCore

/// P1 step B: the store's root key and counter in the keychain, under the same code-hash ACL as the vault keys.
/// Both accounts start with `_`, so `Keychain.accounts()` (the key list) leaves them out; `Handover` names them.
final class KeychainStoreKeys: StoreKeySource {
    static let rootAccount = "_store_root"
    static let counterAccount = "_store_counter"

    /// `~/Library/Application Support/Hushporter/store`.
    static var storeDir: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/Hushporter/store", isDirectory: true)
    }

    func rootKey() throws -> SymmetricKey {
        // CRIT-06: distinguish missing vs refused so another build's unreadable root key is NEVER overwritten.
        switch Keychain.stored(Self.rootAccount) {
        case .value(let d) where d.count == 32: return SymmetricKey(data: d)
        case .value: throw StoreError.badFile("store root key has invalid length")
        case .refused: throw StoreError.badFile("store root key unreadable by this build")
        case .missing: break
        }
        switch Keychain.stored(Self.counterAccount) {
        case .missing: break
        case .value, .refused: throw StoreError.badFile("store root key missing while store counter exists")
        }
        let k = SymmetricKey(size: .bits256)
        try Keychain.write(Self.rootAccount, k.withUnsafeBytes { Data($0) }, label: "hushporter: store key")
        return k
    }

    func counter() -> UInt64 {
        switch Keychain.stored(Self.counterAccount) {
        case .value(let d):
            guard let s = String(data: d, encoding: .utf8), let v = UInt64(s) else { return 0 }
            return v
        case .missing:
            return 0
        case .refused:
            // Fail closed: return max so rollback detection cannot treat an unreadable counter as 0.
            return UInt64.max
        }
    }

    func setCounter(_ n: UInt64) throws { try Keychain.update(Self.counterAccount, Data(String(n).utf8), label: "hushporter: store counter") }

    /// The store as this build sees it.
    static func open() throws -> ItemStore { try ItemStore(dir: storeDir, keys: KeychainStoreKeys(), appVersion: appVersion) }
}
