import CryptoKit
import Foundation

/// What a backup reads from a vault. The app implements it over the keychain and the login store; tests implement it in
/// memory. Nothing here is a screen or a keychain call, so the whole backup and restore path runs against a fake.
public protocol RecoverySource: AnyObject {
    /// Every key value and relay token by name (every account without a `_`).
    func keyValues() throws -> [String: Data]
    func policy() throws -> Policy
    func storeItems() throws -> [VaultItem]
    func attachments() throws -> [Contents2.Attachment]
    func honey() throws -> [Honey.Entry]
    /// A `_` account: `_team`, `_team_local`, `_receipts`, `_receipts_head`, `_recovery`.
    func account(_ name: String) throws -> Data?
    /// `audit.jsonl`, an archive: it holds no values.
    func auditArchive() throws -> Data?
    func madeOn() -> Contents2.MadeOn
}

/// What a restore writes. Each call is one kind of thing, so a restore can say "restored 29 keys" and mean it.
public protocol RecoverySink: RecoverySource {
    func putKey(_ name: String, _ value: Data) throws
    func deleteKey(_ name: String) throws
    func savePolicy(_ policy: Policy) throws
    /// Verifies immutable attachment contents and returns only files that need writing.
    func attachmentsToRestore(_ incoming: [Contents2.Attachment]) throws -> [Contents2.Attachment]
    /// Writes these items and attachments into the store (a new store when this Mac has none).
    func commitStore(items: [VaultItem], attachments: [Contents2.Attachment]) throws
    func saveHoney(_ honey: [Honey.Entry]) throws
    func putAccount(_ name: String, _ data: Data) throws
    /// The existing `receipts reset` path: the old log is kept and a new one starts, naming `oldHead`.
    func startNewReceiptLog(oldHead: Data?) throws
    /// One audit line. The text names counts and a backup ID, never a value.
    func audit(_ text: String)
}

public extension RecoverySink {
    func attachmentsToRestore(_ incoming: [Contents2.Attachment]) throws -> [Contents2.Attachment] {
        guard !incoming.isEmpty else { return [] }
        let existing = Dictionary(try attachments().map { (AttachmentKey(item: $0.item, id: $0.id), $0.data) },
                                  uniquingKeysWith: { first, _ in first })
        return try RestoreRun.missingAttachments(incoming) { existing[$0] }
    }
}

public extension RecoveryState {
    static let coder: (enc: JSONEncoder, dec: JSONDecoder) = {
        let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; e.outputFormatting = [.sortedKeys]
        let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601
        return (e, d)
    }()
    /// The bytes `_recovery` holds.
    func encoded() throws -> Data { try Self.coder.enc.encode(self) }
    static func decode(_ data: Data) -> RecoveryState? { try? coder.dec.decode(RecoveryState.self, from: data) }
}

/// Reads a vault into the plaintext a backup seals, and takes the digest the schedule watches.
public enum BackupCollector {
    public static func contents(from v: RecoverySource) throws -> Contents2 {
        let receiptKey = try v.account("_receipts")
        return Contents2(keys: try v.keyValues(), policy: try v.policy(), storeItems: try v.storeItems(), attachments: try v.attachments(),
                         honey: try v.honey(),
                         team: try { () throws -> Contents2.Team? in
                             let o = try v.account("_team"), l = try v.account("_team_local")
                             return o == nil && l == nil ? nil : Contents2.Team(owner: o, local: l)
                         }(),
                         receipts: try receiptKey.map { Contents2.Receipts(key: $0, head: try v.account("_receipts_head")) },
                         recovery: try v.account("_recovery").flatMap(RecoveryState.decode),
                         auditArchive: try v.auditArchive(), madeOn: v.madeOn())
    }

    /// SHA-256 over sorted (account, SHA-256(data)) of what a backup holds, taken in memory. Churn that is not a change
    /// to the vault is left out: when a key was last used, the fingerprints cache, the receipt log's head and the audit
    /// log, so a busy day of key use does not start a backup every 15 minutes.
    public static func digest(of v: RecoverySource) throws -> String {
        var lines: [(String, Data)] = []
        func add(_ name: String, _ data: Data) { lines.append((name, Data(SHA256.hash(data: data)))) }
        for (k, d) in try v.keyValues() { add("key:\(k)", d) }
        var p = try v.policy()
        p.fingerprints = nil
        p.keys = p.keys.mapValues { var r = $0; r.lastUsed = nil; return r }
        add("policy", try Self.digestEncoder.encode(p))
        for i in try v.storeItems() { add("item:\(i.id)", try Self.digestEncoder.encode(i)) }
        for a in try v.attachments() { add("file:\(a.item)/\(a.id)", a.data) }
        for h in try v.honey() { add("honey:\(h.name)", try Self.digestEncoder.encode(h)) }
        for a in ["_team", "_team_local", "_receipts", "_recovery"] { if let d = try v.account(a) { add(a, d) } }
        var h = SHA256()
        for (n, d) in lines.sorted(by: { $0.0 < $1.0 }) { h.update(data: Data(n.utf8)); h.update(data: d) }
        return h.finalize().map { String(format: "%02x", $0) }.joined()
    }

    static var digestEncoder: JSONEncoder { let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; e.outputFormatting = [.sortedKeys]; return e }

    /// What this Mac's vault holds, for the restore planner.
    public static func snapshot(of v: RecoverySource) throws -> VaultSnapshot {
        var accounts = Set<String>()
        for a in ["_team", "_team_local", "_receipts", "_recovery"] where try v.account(a) != nil { accounts.insert(a) }
        let kit = try v.account(VaultItems.recoveryAccount).flatMap(RecoveryState.decode).map(KitIdentity.init)
        return VaultSnapshot(keys: try v.keyValues(), policy: try v.policy(), storeItems: try v.storeItems(), honey: try v.honey(), accounts: accounts,
                             kit: kit)
    }
}

/// A vault in memory: the fake the tests use, and what the debug build's test-state hook reads. Not a store of
/// anything real; every write is recorded so a test can say what a restore touched.
public final class MemoryVault: RecoverySink {
    public var keys: [String: Data] = [:]
    public var policyValue = Policy()
    public var items: [VaultItem] = []
    public var files: [Contents2.Attachment] = []
    public var honeyValue: [Honey.Entry] = []
    public var accounts: [String: Data] = [:]
    public var archive: Data?
    public var mac = Contents2.MadeOn(name: "Test Mac", model: "Mac0,0", macOS: "26.0")
    public private(set) var written: [String] = []
    public private(set) var auditLines: [String] = []
    public private(set) var receiptLogStarts: [Data?] = []
    public var failWrites = false

    public init() {}

    public func keyValues() throws -> [String: Data] { keys }
    public func policy() throws -> Policy { policyValue }
    public func storeItems() throws -> [VaultItem] { items }
    public func attachments() throws -> [Contents2.Attachment] { files }
    public func honey() throws -> [Honey.Entry] { honeyValue }
    public func account(_ name: String) throws -> Data? { accounts[name] }
    public func auditArchive() throws -> Data? { archive }
    public func madeOn() -> Contents2.MadeOn { mac }

    struct WriteFailed: Error, CustomStringConvertible { var description: String { "the vault refused the write" } }
    private func check(_ what: String) throws { if failWrites { throw WriteFailed() }; written.append(what) }

    public func putKey(_ name: String, _ value: Data) throws { try check("key:\(name)"); keys[name] = value }
    public func deleteKey(_ name: String) throws { try check("delete:\(name)"); keys[name] = nil }
    public func savePolicy(_ policy: Policy) throws { try check("_policy"); policyValue = policy }
    public func commitStore(items: [VaultItem], attachments: [Contents2.Attachment]) throws {
        try check("store")
        var byID = Dictionary(self.items.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        for i in items { byID[i.id] = i }
        self.items = byID.values.sorted { $0.id < $1.id }
        for a in attachments where !files.contains(where: { $0.item == a.item && $0.id == a.id }) { files.append(a) }
    }
    public func saveHoney(_ honey: [Honey.Entry]) throws { try check("_honey"); honeyValue = honey }
    public func putAccount(_ name: String, _ data: Data) throws { try check(name); accounts[name] = data }
    public func startNewReceiptLog(oldHead: Data?) throws { try check("receipt-log"); receiptLogStarts.append(oldHead) }
    public func audit(_ text: String) { auditLines.append(text) }
}
