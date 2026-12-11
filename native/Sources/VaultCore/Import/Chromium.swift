import CommonCrypto
import CryptoKit
import Foundation
import SQLite3

/// Chrome, Brave, Edge, Vivaldi, Arc, Opera and Chromium, read directly with no export file (import spec 2.1).
/// Split as the spec asks: `rows` runs in the helper and opens the `Login Data` bytes in memory, returning passwords
/// still encrypted; `batch` runs in the main process with the key from the browser's Safe Storage keychain item.
/// The helper never sees the key, and the database is never copied to disk.
public enum Chromium {
    public struct Row: Equatable, Sendable {
        public var origin: String, action: String, username: String, realm: String
        public var password: Data
        public var created: Int64, modified: Int64
        public var neverSave: Bool
        public var note: Data?
    }

    /// `Login Data` (and `Login Data For Account`) bytes. A non-empty `-wal` file means the browser has writes not
    /// yet in the main file: refuse, so the user quits the browser rather than getting a partial import.
    public static func rows(db: Data, walBytes: Int = 0, limits: ImportLimits = ImportLimits()) throws -> [Row] {
        guard walBytes == 0 else { throw ImportError.unreadable("the browser is still open; quit it and try again") }
        guard db.count <= limits.maxBytes else { throw ImportError.tooLarge }
        guard db.starts(with: Data("SQLite format 3\u{0}".utf8)) else { throw ImportError.unreadable("not a browser password database") }
        var h: OpaquePointer?
        guard sqlite3_open_v2(":memory:", &h, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, let h else { throw ImportError.unreadable("SQLite") }
        defer { sqlite3_close(h) }
        // sqlite3_deserialize takes ownership of memory from sqlite3_malloc64.
        guard let buf = sqlite3_malloc64(sqlite3_uint64(db.count)) else { throw ImportError.tooLarge }
        db.copyBytes(to: buf.assumingMemoryBound(to: UInt8.self), count: db.count)
        let flags = UInt32(SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_READONLY)
        guard sqlite3_deserialize(h, "main", buf.assumingMemoryBound(to: UInt8.self), sqlite3_int64(db.count), sqlite3_int64(db.count), flags) == SQLITE_OK else {
            throw ImportError.unreadable("not a browser password database")
        }
        let hasNotes = table(h, "password_notes")
        let sql = "SELECT l.id, l.origin_url, l.action_url, l.username_value, l.password_value, l.signon_realm, l.date_created, " +
            "l.date_password_modified, l.blacklisted_by_user" + (hasNotes ? ", (SELECT value FROM password_notes n WHERE n.parent_id = l.id LIMIT 1)" : ", NULL") +
            " FROM logins l"
        var st: OpaquePointer?
        guard sqlite3_prepare_v2(h, sql, -1, &st, nil) == SQLITE_OK, let st else { throw ImportError.unreadable("not a browser password database") }
        defer { sqlite3_finalize(st) }
        func text(_ i: Int32) -> String { sqlite3_column_text(st, i).map { String(cString: $0) } ?? "" }
        func blob(_ i: Int32) -> Data? {
            guard let p = sqlite3_column_blob(st, i) else { return nil }
            return Data(bytes: p, count: Int(sqlite3_column_bytes(st, i)))
        }
        var out: [Row] = []
        while sqlite3_step(st) == SQLITE_ROW {
            guard out.count < limits.maxItems else { throw ImportError.tooLarge }
            out.append(Row(origin: text(1), action: text(2), username: text(3), realm: text(5), password: blob(4) ?? Data(),
                           created: sqlite3_column_int64(st, 6), modified: sqlite3_column_int64(st, 7),
                           neverSave: sqlite3_column_int(st, 8) != 0, note: blob(9)))
        }
        return out
    }

    static func table(_ h: OpaquePointer, _ name: String) -> Bool {
        var st: OpaquePointer?
        guard sqlite3_prepare_v2(h, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", -1, &st, nil) == SQLITE_OK else { return false }
        defer { sqlite3_finalize(st) }
        sqlite3_bind_text(st, 1, name, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        return sqlite3_step(st) == SQLITE_ROW
    }

    /// The AES key from the Safe Storage item's password: PBKDF2-SHA1, salt `saltysalt`, 1003 rounds, 128 bits.
    public static func key(safeStorage password: Data) -> Data {
        var key = [UInt8](repeating: 0, count: 16)
        let salt = Array("saltysalt".utf8)
        password.withUnsafeBytes { pw in
            _ = CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw.bindMemory(to: Int8.self).baseAddress, password.count, salt, salt.count,
                                     CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), 1003, &key, key.count)
        }
        return Data(key)
    }

    /// `v10` + AES-128-CBC with an IV of 16 spaces and PKCS7 padding. Any other prefix is refused.
    public static func decrypt(_ value: Data, key: Data) -> Data? {
        guard value.starts(with: Data("v10".utf8)) else { return nil }
        return cbc(value.dropFirst(3), key: key, op: CCOperation(kCCDecrypt))
    }

    static func cbc(_ input: Data, key: Data, op: CCOperation) -> Data? {
        let iv = [UInt8](repeating: 0x20, count: 16)
        var out = [UInt8](repeating: 0, count: input.count + 16)
        var moved = 0
        let s = input.withUnsafeBytes { i in key.withUnsafeBytes { k in
            CCCrypt(op, CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), k.baseAddress, key.count, iv,
                    i.baseAddress, input.count, &out, out.count, &moved)
        } }
        return s == kCCSuccess ? Data(out.prefix(moved)) : nil
    }

    /// Marks a password that is still the browser's ciphertext: the review counts rows before the touch, and the
    /// Safe Storage key is read only after it. The prefix starts with a zero byte, which no real password has.
    static let sealedPrefix = Data([0]) + Data("hushporter-sealed:".utf8)
    public static func isSealed(_ v: Data) -> Bool { v.starts(with: sealedPrefix) }

    /// The batch the review counts before the touch: same items, skips and dates as `batch`, but every password is the
    /// sealed ciphertext. Never written: the engine writes `batch` with the real key after the touch.
    public static func preview(_ rows: [Row], browser: String, now: Date = Date()) -> ImportBatch {
        let sealed = rows.map { r -> Row in
            var r = r
            if r.password.starts(with: Data("v10".utf8)) { r.password = sealedPrefix + r.password }
            r.note = nil
            return r
        }
        return batch(sealed, key: Data(), browser: browser, now: now, sealed: true)
    }

    /// Rows to items, in the main process. Never-save sites, federated sign-ins and values with a prefix we do not
    /// know are counted, not imported.
    public static func batch(_ rows: [Row], key: Data, browser: String, now: Date = Date()) -> ImportBatch {
        batch(rows, key: key, browser: browser, now: now, sealed: false)
    }

    static func batch(_ rows: [Row], key: Data, browser: String, now: Date, sealed: Bool) -> ImportBatch {
        var b = ImportBatch(format: .chromiumDirect, dated: true)
        // WebKit time: microseconds since 1601-01-01.
        func date(_ us: Int64) -> Date? { us > 0 ? Date(timeIntervalSince1970: Double(us) / 1_000_000 - 11_644_473_600) : nil }
        for r in rows {
            if r.neverSave { b.skip("sites you told \(browser) never to save"); continue }
            if r.password.isEmpty { b.skip("sign-in through another account (no password)"); continue }
            if sealed && !isSealed(r.password) { b.skip("passwords \(browser) encrypted in a way we do not read"); continue }
            guard let pw = sealed ? r.password : decrypt(r.password, key: key) else { b.skip("passwords \(browser) encrypted in a way we do not read"); continue }
            let note = r.note.flatMap { decrypt($0, key: key) }.map { String(decoding: $0, as: UTF8.self) }
            let isApp = r.realm.hasPrefix("android://")
            var item = ImportParse.login(title: isApp ? r.realm.components(separatedBy: "@").last?.trimmingCharacters(in: CharacterSet(charactersIn: "/")) : nil,
                                         url: isApp ? nil : (r.origin.isEmpty ? r.realm : r.origin), username: r.username,
                                         password: String(decoding: pw, as: UTF8.self), otp: nil, notes: note, format: .chromiumDirect,
                                         created: date(r.created), changed: date(r.modified) ?? date(r.created), now: now)
            item.source?.app = browser
            b.items.append(item)
        }
        return b
    }
}
