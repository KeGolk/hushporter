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
        if let d = Keychain.read(Self.rootAccount), d.count == 32 { return SymmetricKey(data: d) }
        // Never replace a root key that exists but cannot be read (another build's item): the store would be lost.
        guard Keychain.read(Self.counterAccount) == nil else { throw StoreError.badFile("store root key unreadable by this build") }
        let k = SymmetricKey(size: .bits256)
        try Keychain.write(Self.rootAccount, k.withUnsafeBytes { Data($0) }, label: "hushporter: store key")
        return k
    }

    func counter() -> UInt64 {
        guard let d = Keychain.read(Self.counterAccount), let s = String(data: d, encoding: .utf8) else { return 0 }
        return UInt64(s) ?? 0
    }

    func setCounter(_ n: UInt64) throws { try Keychain.update(Self.counterAccount, Data(String(n).utf8), label: "hushporter: store counter") }

    /// The store as this build sees it.
    static func open() throws -> ItemStore { try ItemStore(dir: storeDir, keys: KeychainStoreKeys(), appVersion: appVersion) }
}
