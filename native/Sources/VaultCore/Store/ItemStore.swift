import CryptoKit
import Foundation

/// Where the root key and the counter live. The app keeps both in the keychain under the code-hash ACL
/// (`_store_root`, `_store_counter`); tests use memory.
public protocol StoreKeySource: AnyObject {
    /// The root key, created on first use.
    func rootKey() throws -> SymmetricKey
    func counter() -> UInt64
    func setCounter(_ n: UInt64) throws
}

public final class MemoryKeySource: StoreKeySource {
    public var root = SymmetricKey(size: .bits256)
    public var count: UInt64 = 0
    public init() {}
    public func rootKey() throws -> SymmetricKey { root }
    public func counter() -> UInt64 { count }
    public func setCounter(_ n: UInt64) throws { count = n }
}

/// The signed list of what the store holds (spec section 5). Plain, so it can be checked before anything is
/// decrypted; it says how many items there are and their sizes, never what they are.
struct Manifest: Codable, Equatable {
    var format = "hp-manifest-1"
    var storeId: String
    var counter: UInt64
    var items: [String: Entry] = [:]
    var files: [String: FileEntry] = [:]
    var writtenBy: String
    /// Older writers may have indexed hidden fields with the username purpose.
    var indexExcludesHiddenFields: Bool?
    struct Entry: Codable, Equatable { var version: UInt64; var sha256: Data }
    struct FileEntry: Codable, Equatable { var size: Int; var chunks: UInt64 }

    func body() throws -> Data { try ItemStore.encoder.encode(self) }
}

struct SignedManifest: Codable { var manifest: Data; var mac: Data }

/// One item file: the item key wrapped under the store's wrapping key, and the body sealed under the item key.
struct ItemFile: Codable { var format = "hp-item-1"; var wrappedKey: Data; var body: Data }

/// The encrypted search index: titles, types, hosts, usernames and tags, never a hidden field.
public struct IndexEntry: Codable, Equatable, Sendable {
    public var id: String
    public var type: ItemType
    public var title: String
    public var hosts: [String]
    public var username: String?
    public var tags: [String]
    public var archived: Bool
}

/// One change to the store; everything in it lands, or nothing does.
public struct StoreChange {
    public var put: [VaultItem] = []
    public var delete: [String] = []
    /// (item id, attachment id) to bytes: new attachments. Attachments never change; a new version gets a new id.
    public var addFiles: [String: Data] = [:]
    public var deleteFiles: [String] = []
    public init(put: [VaultItem] = [], delete: [String] = [], addFiles: [String: Data] = [:], deleteFiles: [String] = []) {
        self.put = put; self.delete = delete; self.addFiles = addFiles; self.deleteFiles = deleteFiles
    }
    public static func fileKey(_ item: String, _ attachment: String) -> String { "\(item)/\(attachment)" }
}

/// P1: the login store. A hostile process running as the user can read, delete, replace, reorder or roll back any
/// file here; it learns sizes and counts, and every change is caught on open (spec section 2, rule 2).
public final class ItemStore {
    public static let chunkSize = 64 * 1024
    public static let maxFile = 100 * 1024 * 1024
    public static let maxItemFiles = 1024 * 1024 * 1024

    static var encoder: PropertyListEncoder { let e = PropertyListEncoder(); e.outputFormat = .binary; return e }
    static let decoder = PropertyListDecoder()

    let dir: URL
    let keys: StoreKeySource
    let appVersion: String
    /// For crash tests: called after each durable step of a commit; throwing there stops the commit like a crash.
    var afterStep: ((String) throws -> Void)?

    private(set) var manifest: Manifest
    /// Transactions so far; also the keychain counter once a commit finishes.
    public var step: UInt64 { manifest.counter }
    private var ring: StoreKeyring
    public private(set) var problems: [StoreProblem] = []

    var itemsDir: URL { dir.appendingPathComponent("items") }
    var filesDir: URL { dir.appendingPathComponent("files") }
    var tmpDir: URL { dir.appendingPathComponent("tmp") }
    var manifestURL: URL { dir.appendingPathComponent("manifest.hpm") }
    var indexURL: URL { dir.appendingPathComponent("index.hpx") }
    var pendingURL: URL { dir.appendingPathComponent("tmp/pending.plist") }

    /// Opens the store at `dir`, creating it when the folder holds no manifest, and runs every check.
    public init(dir: URL, keys: StoreKeySource, appVersion: String = "dev") throws {
        self.dir = dir; self.keys = keys; self.appVersion = appVersion
        let fm = FileManager.default
        for d in [dir, dir.appendingPathComponent("items"), dir.appendingPathComponent("files"), dir.appendingPathComponent("tmp")] {
            try fm.createDirectory(at: d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: d.path)
        }
        let root = try keys.rootKey()
        if !fm.fileExists(atPath: dir.appendingPathComponent("manifest.hpm").path), keys.counter() == 0 {
            let id = StoreKeyring.newId()
            manifest = Manifest(storeId: id, counter: 0, writtenBy: appVersion)
            ring = StoreKeyring(root: root, storeId: id)
            return
        }
        guard let data = fm.contents(atPath: dir.appendingPathComponent("manifest.hpm").path),
              let signed = try? Self.decoder.decode(SignedManifest.self, from: data),
              let m = try? Self.decoder.decode(Manifest.self, from: signed.manifest) else {
            // No readable manifest while this Mac's counter says the store existed: deleted or tampered.
            manifest = Manifest(storeId: "", counter: 0, writtenBy: appVersion)
            ring = StoreKeyring(root: root, storeId: "")
            problems = [.manifestTampered]
            return
        }
        manifest = m
        ring = StoreKeyring(root: root, storeId: m.storeId)
        guard ring.macValid(signed.mac, for: signed.manifest) else { problems = [.manifestTampered]; return }
        problems = try check()
    }

    // MARK: open checks

    private func check() throws -> [StoreProblem] {
        var found: [StoreProblem] = []
        let expected = keys.counter()
        // `counter()` gives UInt64.max when the keychain refuses the counter item (fail closed); `expected + 1` would
        // then trap, so that case goes straight to the comparisons below.
        if expected < UInt64.max, manifest.counter == expected + 1 {
            // A commit that stopped after its manifest rename but before the counter write (spec section 5).
            try keys.setCounter(manifest.counter)
        } else if manifest.counter < expected {
            found.append(.rolledBack(manifest: manifest.counter, expected: expected))
        } else if manifest.counter > expected {
            found.append(.counterAhead(manifest: manifest.counter, expected: expected))
        }
        for (id, e) in manifest.items.sorted(by: { $0.key < $1.key }) {
            guard let d = FileManager.default.contents(atPath: itemURL(id, e.version).path) else { found.append(.missing(id)); continue }
            if Data(SHA256.hash(data: d)) != e.sha256 { found.append(.replaced(id)) }
        }
        for (key, e) in manifest.files.sorted(by: { $0.key < $1.key }) {
            let size = (try? FileManager.default.attributesOfItem(atPath: fileURL(key).path)[.size] as? Int) ?? nil
            if size == nil { found.append(.missing(key)) } else if size != e.size { found.append(.replaced(key)) }
        }
        let unlisted = try setAsideUnlisted()
        if unlisted > 0 { found.append(.unlisted(unlisted)) }
        try? FileManager.default.removeItem(at: pendingURL)
        return found
    }

    /// Files nobody listed: an old version left by a finished commit, a commit that stopped early, or something
    /// planted. All are moved to `tmp/` unread; only a planted one is reported, which is anything that is not an
    /// earlier version of a listed item.
    private func setAsideUnlisted() throws -> Int {
        let fm = FileManager.default
        var planted = 0
        let pending = Set((fm.contents(atPath: pendingURL.path).flatMap { try? Self.decoder.decode([String].self, from: $0) }) ?? [])
        let listed = Set(manifest.items.map { "\($0.key).\($0.value.version).hpi" })
        for name in (try? fm.contentsOfDirectory(atPath: itemsDir.path)) ?? [] where !listed.contains(name) {
            let parts = name.split(separator: ".")
            let isOldVersion = parts.count == 3 && parts[2] == "hpi" && UInt64(parts[1]).map { v in manifest.items[String(parts[0])].map { v < $0.version } ?? false } == true
            if !isOldVersion && !pending.contains(name) { planted += 1 }
            try? fm.removeItem(at: tmpDir.appendingPathComponent(name))
            try fm.moveItem(at: itemsDir.appendingPathComponent(name), to: tmpDir.appendingPathComponent(name))
        }
        let listedFiles = Set(manifest.files.keys)
        for item in (try? fm.contentsOfDirectory(atPath: filesDir.path)) ?? [] {
            for name in (try? fm.contentsOfDirectory(atPath: filesDir.appendingPathComponent(item).path)) ?? [] {
                let key = "\(item)/\(name.replacingOccurrences(of: ".hpa", with: ""))"
                guard !listedFiles.contains(key) else { continue }
                if !pending.contains(name) { planted += 1 }
                try? fm.removeItem(at: tmpDir.appendingPathComponent("\(item)-\(name)"))
                try fm.moveItem(at: filesDir.appendingPathComponent(item).appendingPathComponent(name), to: tmpDir.appendingPathComponent("\(item)-\(name)"))
            }
        }
        return planted
    }

    /// The user's decision after a failed check: keep what still opens, forget what is missing or replaced, and sign
    /// that as the new state. Rolled-back and tampered manifests cannot be accepted this way; restore a backup.
    public func acknowledge() throws {
        let forbidden = problems.contains { p in
            switch p {
            case .manifestTampered, .rolledBack, .counterAhead: true
            default: false
            }
        }
        guard !forbidden else { throw StoreError.untrusted(problems) }
        for p in problems {
            switch p {
            case .missing(let id), .replaced(let id):
                if id.contains("/") { manifest.files[id] = nil } else { manifest.items[id] = nil }
            case .rolledBack, .counterAhead, .unlisted, .manifestTampered: break
            }
        }
        manifest.counter = max(manifest.counter, keys.counter())
        problems = []
        try commit(StoreChange())
    }

    // MARK: reading

    public var itemIds: [String] { manifest.items.keys.sorted() }

    public func item(_ id: String) throws -> VaultItem {
        try trusted()
        guard let e = manifest.items[id] else { throw StoreError.noSuchItem(id) }
        guard let d = FileManager.default.contents(atPath: itemURL(id, e.version).path),
              Data(SHA256.hash(data: d)) == e.sha256 else { throw StoreError.untrusted([.replaced(id)]) }
        let f = try Self.decoder.decode(ItemFile.self, from: d)
        let k = try ring.unwrapKey(f.wrappedKey, ad: ring.itemKeyAD(id, e.version))
        let body = try StoreKeyring.open(f.body, k, ring.itemBodyAD(id, e.version))
        let item = try JSONDecoder.store.decode(VaultItem.self, from: body)
        guard item.id == id else { throw StoreError.untrusted([.replaced(id)]) }
        return item
    }

    public func items() throws -> [VaultItem] { try itemIds.map(item) }

    public func index() throws -> [IndexEntry] {
        try trusted()
        if let entries = cachedIndex() { return entries }
        return try itemIds.map { Self.entry(try item($0)) }
    }

    // The manifest may already be durable while a crash left the index at the previous counter.
    // Only accept a cache from the current authenticated manifest. Items remain authoritative.
    private func cachedIndex() -> [IndexEntry]? {
        guard manifest.indexExcludesHiddenFields == true,
              let data = FileManager.default.contents(atPath: indexURL.path),
              let plain = try? StoreKeyring.open(data, ring.index, ring.indexAD(manifest.counter)) else { return nil }
        return try? JSONDecoder.store.decode([IndexEntry].self, from: plain)
    }

    public func attachment(item: String, _ id: String) throws -> Data {
        try trusted()
        let key = StoreChange.fileKey(item, id)
        guard let e = manifest.files[key] else { throw StoreError.noSuchItem(key) }
        guard let h = FileHandle(forReadingAtPath: fileURL(key).path) else { throw StoreError.untrusted([.missing(key)]) }
        defer { try? h.close() }
        func record() throws -> Data? {
            guard let len = try h.read(upToCount: 4), len.count == 4 else { return nil }
            let n = Int(len.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.bigEndian)
            guard n <= Self.chunkSize + 64, let d = try h.read(upToCount: n), d.count == n else { throw StoreError.untrusted([.replaced(key)]) }
            return d
        }
        do {
            guard let wrapped = try record() else { throw StoreError.untrusted([.replaced(key)]) }
            let k = try ring.unwrapKey(wrapped, ad: ring.fileKeyAD(item, id))
            var out = Data()
            for n in 0..<e.chunks {
                guard let c = try record() else { throw StoreError.untrusted([.replaced(key)]) }
                out += try StoreKeyring.open(c, k, ring.chunkAD(item, id, n, last: n == e.chunks - 1))
            }
            guard try record() == nil else { throw StoreError.untrusted([.replaced(key)]) }
            return out
        } catch is CryptoKitError { throw StoreError.untrusted([.replaced(key)]) }
    }

    private func trusted() throws { if !problems.isEmpty { throw StoreError.untrusted(problems) } }

    // MARK: writing

    /// One transaction (spec section 5): new files into `tmp/` and fsync, rename into place, the new manifest into
    /// `tmp/`, fsync, rename over the old one, then raise the keychain counter. Old item versions go last.
    public func commit(_ change: StoreChange) throws {
        try trusted()
        let putIDs = Set(change.put.map(\.id))
        guard putIDs.count == change.put.count, putIDs.isDisjoint(with: change.delete) else {
            throw StoreError.conflictingItemChanges
        }
        let fm = FileManager.default
        var next = manifest
        next.counter = manifest.counter + 1
        next.writtenBy = appVersion
        next.indexExcludesHiddenFields = true
        var staged: [(URL, URL)] = []
        var retired: [URL] = []

        for var item in change.put {
            let version = (manifest.items[item.id]?.version ?? 0) + 1
            let total = item.attachments.reduce(0) { $0 + $1.size }
            guard total <= Self.maxItemFiles else { throw StoreError.tooLarge("files of one item") }
            item.attachments.sort { $0.id < $1.id }
            let itemKey = SymmetricKey(size: .bits256)
            let body = try StoreKeyring.seal(JSONEncoder.store.encode(item), itemKey, ring.itemBodyAD(item.id, version))
            let file = try Self.encoder.encode(ItemFile(wrappedKey: try ring.wrapKey(itemKey, ad: ring.itemKeyAD(item.id, version)), body: body))
            let tmp = tmpDir.appendingPathComponent("\(item.id).\(version).hpi")
            try Self.writeDurably(file, to: tmp)
            staged.append((tmp, itemURL(item.id, version)))
            if let old = manifest.items[item.id] { retired.append(itemURL(item.id, old.version)) }
            next.items[item.id] = .init(version: version, sha256: Data(SHA256.hash(data: file)))
        }
        for id in change.delete {
            if let old = manifest.items[id] { retired.append(itemURL(id, old.version)) }
            next.items[id] = nil
            for key in next.files.keys where key.hasPrefix(id + "/") { next.files[key] = nil; retired.append(fileURL(key)) }
        }
        for (key, bytes) in change.addFiles.sorted(by: { $0.key < $1.key }) {
            guard bytes.count <= Self.maxFile else { throw StoreError.tooLarge("a file") }
            let parts = key.split(separator: "/").map(String.init)
            guard parts.count == 2 else { throw StoreError.badFile(key) }
            let (sealed, chunks) = try sealFile(bytes, item: parts[0], id: parts[1])
            let tmp = tmpDir.appendingPathComponent("\(parts[0])-\(parts[1]).hpa")
            try Self.writeDurably(sealed, to: tmp)
            staged.append((tmp, fileURL(key)))
            next.files[key] = .init(size: sealed.count, chunks: chunks)
        }
        for key in change.deleteFiles { next.files[key] = nil; retired.append(fileURL(key)) }
        // Names about to be placed or retired: if the commit stops part way, the next open sets them aside without
        // calling them planted. A forged list can only hide a planted file from the count; it is never read.
        try Self.writeDurably(Self.encoder.encode(staged.map { $0.1.lastPathComponent } + retired.map(\.lastPathComponent)), to: pendingURL)
        try afterStep?("staged")

        for (from, to) in staged {
            try fm.createDirectory(at: to.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try fm.moveItem(at: from, to: to)
        }
        try afterStep?("placed")

        let indexPlain = try JSONEncoder.store.encode(try indexEntries(after: change, next: next))
        try Self.writeDurably(try StoreKeyring.seal(indexPlain, ring.index, ring.indexAD(next.counter)), to: tmpDir.appendingPathComponent("index.hpx"))
        let body = try next.body()
        let signed = try Self.encoder.encode(SignedManifest(manifest: body, mac: ring.mac(body)))
        try Self.writeDurably(signed, to: tmpDir.appendingPathComponent("manifest.hpm"))
        try afterStep?("manifest staged")
        _ = try fm.replaceItemAt(manifestURL, withItemAt: tmpDir.appendingPathComponent("manifest.hpm"))
        manifest = next
        try afterStep?("manifest placed")
        _ = try? fm.replaceItemAt(indexURL, withItemAt: tmpDir.appendingPathComponent("index.hpx"))
        try keys.setCounter(next.counter)
        try afterStep?("counted")
        for u in retired { try? fm.removeItem(at: u) }
        try? fm.removeItem(at: pendingURL)
    }

    private func indexEntries(after change: StoreChange, next: Manifest) throws -> [IndexEntry] {
        let changed = Dictionary(uniqueKeysWithValues: change.put.map { ($0.id, $0) })
        var old: [String: IndexEntry] = [:]
        if let list = cachedIndex() {
            old = Dictionary(uniqueKeysWithValues: list.map { ($0.id, $0) })
        }
        return try next.items.keys.sorted().map { id in
            if let i = changed[id] { return Self.entry(i) }
            if let e = old[id] { return e }
            return Self.entry(try item(id))
        }
    }

    static func entry(_ i: VaultItem) -> IndexEntry {
        let username = i.fields.first { $0.purpose == .username && !$0.isHidden && !$0.value.isEmpty }
        return IndexEntry(id: i.id, type: i.type, title: i.title,
                   hosts: i.urls.compactMap { URLComponents(string: $0)?.host?.lowercased() },
                   username: username.map { String(decoding: $0.value, as: UTF8.self) },
                   tags: i.tags, archived: i.archived)
    }

    /// Wrapped key, then chunks, each a 4-byte big-endian length and an AES-GCM box (the STREAM construction: the
    /// chunk number and a last-chunk flag are in each chunk's associated data).
    private func sealFile(_ bytes: Data, item: String, id: String) throws -> (Data, UInt64) {
        let k = SymmetricKey(size: .bits256)
        var out = Data()
        func put(_ d: Data) { var n = UInt32(d.count).bigEndian; out += Data(bytes: &n, count: 4); out += d }
        put(try ring.wrapKey(k, ad: ring.fileKeyAD(item, id)))
        let count = max(1, (bytes.count + Self.chunkSize - 1) / Self.chunkSize)
        for n in 0..<count {
            let start = bytes.startIndex + n * Self.chunkSize
            let chunk = bytes[start..<min(start + Self.chunkSize, bytes.endIndex)]
            put(try StoreKeyring.seal(Data(chunk), k, ring.chunkAD(item, id, UInt64(n), last: n == count - 1)))
        }
        return (out, UInt64(count))
    }

    func itemURL(_ id: String, _ version: UInt64) -> URL { itemsDir.appendingPathComponent("\(id).\(version).hpi") }
    func fileURL(_ key: String) -> URL {
        let p = key.split(separator: "/").map(String.init)
        return filesDir.appendingPathComponent(p[0]).appendingPathComponent("\(p.count > 1 ? p[1] : "").hpa")
    }

    static func writeDurably(_ d: Data, to url: URL) throws {
        try? FileManager.default.removeItem(at: url)
        guard FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600]),
              let h = FileHandle(forWritingAtPath: url.path) else { throw StoreError.badFile(url.lastPathComponent) }
        defer { try? h.close() }
        try h.write(contentsOf: d)
        try h.synchronize()
    }
}

extension JSONEncoder {
    static var store: JSONEncoder {
        // Dates as exact seconds (the default), so an item reads back equal to what was written.
        let e = JSONEncoder(); e.dataEncodingStrategy = .base64; e.outputFormatting = [.sortedKeys]; return e
    }
}

extension JSONDecoder {
    static var store: JSONDecoder { JSONDecoder() }
}
