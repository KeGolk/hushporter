import Foundation
import Security
import VaultCore

/// Stand-in 9 for `hushporter gate`: the receipt key (32 random bytes) and the head of the gate's receipt log live in
/// the keychain, outside the log, and move with the vault on install like every `_` item. The gate gets both on stdin
/// and hands each new head back on a framed line, which the broker stores here.
enum ReceiptVault {
    static let keyAccount = "_receipts"
    static let headAccount = "_receipts_head"

    /// The receipt key, made on the first gate start. Only the installed build keeps one: a development build's
    /// keychain item would belong to the wrong binary (as with the audit key, S18).
    static func key() -> Data? {
        guard Proc.realPath(getpid()) == Handover.installed else { return nil }
        if let k = Keychain.read(keyAccount), k.count >= 32 { return k }
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return nil }
        try? Keychain.write(keyAccount, Data(bytes), label: "hushporter: receipt key")
        return Keychain.read(keyAccount).flatMap { $0.count >= 32 ? $0 : nil }
    }

    /// The key if one was made, never a new one (the reset only reads it).
    static func storedKey() -> Data? {
        #if DEBUG
        // Samples of the reset panel on a machine whose debug build cannot read the installed build's items.
        if let h = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_RECEIPT_KEY"] { return Data(hexString: h) }
        #endif
        return Keychain.read(keyAccount).flatMap { $0.count >= 32 ? $0 : nil }
    }

    #if DEBUG
    /// scripts/receiptcheck: with HUSHPORTER_TEST_STATE set, the head is a file in that folder, so a check never reads
    /// or deletes the real keychain item.
    static var testHead: URL? { ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"].map { URL(fileURLWithPath: $0).appendingPathComponent("receipts-head.json") } }
    #endif

    /// The head the last gate run handed back; nil before its first line.
    static func head() -> (count: Int, last: String)? {
        var stored = Keychain.read(headAccount)
        #if DEBUG
        if let t = testHead { stored = try? Data(contentsOf: t) }
        #endif
        guard let d = stored else { return nil }
        return ReceiptHeadLine.parse(Data(ReceiptHeadLine.prefix.utf8) + d) ?? nil
    }

    /// Forget the head (a new log starts with the next gate).
    static func clearHead() {
        #if DEBUG
        if let t = testHead { try? FileManager.default.removeItem(at: t); return }
        #endif
        Keychain.delete(headAccount)
    }

    static func store(count: Int, last: String) {
        let body = String(ReceiptHeadLine.line(count: count, last: last).dropFirst(ReceiptHeadLine.prefix.count)).trimmingCharacters(in: .newlines)
        do { try Keychain.update(headAccount, Data(body.utf8), label: "hushporter: receipt log head") }
        catch { FileHandle.standardError.write(Data("hushporter: could not keep the receipt log's head: \(error)\n".utf8)) }
    }
}
