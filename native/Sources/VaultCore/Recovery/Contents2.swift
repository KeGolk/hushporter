import Foundation

/// Recovery spec section 2: what a format 2 backup holds once the chunks are joined. A binary plist. Counts and names
/// live only in here, never in the header, so a stolen file shows nothing about the vault.
public struct Contents2: Codable, Equatable, Sendable {
    /// One file of one store item, decrypted (the backup as a whole is sealed).
    public struct Attachment: Codable, Equatable, Sendable {
        public var item: String
        public var id: String
        public var data: Data
        public init(item: String, id: String, data: Data) { self.item = item; self.id = id; self.data = data }
    }

    public struct Team: Codable, Equatable, Sendable {
        /// `_team`: the signing key, when this Mac owns a team.
        public var owner: Data?
        /// `_team_local`: the team this Mac trusts.
        public var local: Data?
        public init(owner: Data? = nil, local: Data? = nil) { self.owner = owner; self.local = local }
    }

    public struct Receipts: Codable, Equatable, Sendable {
        public var key: Data
        /// The head of the log at backup time; a restore names it when it starts a new log.
        public var head: Data?
        public init(key: Data, head: Data? = nil) { self.key = key; self.head = head }
    }

    public struct MadeOn: Codable, Equatable, Sendable {
        public var name: String
        public var model: String
        public var macOS: String
        public init(name: String, model: String, macOS: String) { self.name = name; self.model = model; self.macOS = macOS }
    }

    public struct Counts: Codable, Equatable, Sendable {
        public var keys, rules, relayConsumers, logins, attachments, decoys: Int
    }

    public var version = 1
    /// Key values and relay tokens by name (every account without a `_`).
    public var keys: [String: Data]
    /// Rules, pins and settings. The fingerprints cache is dropped on the way in: it is rebuilt per Mac.
    public var policy: Policy
    public var storeItems: [VaultItem]
    public var attachments: [Attachment]
    public var honey: [Honey.Entry]
    public var team: Team?
    public var receipts: Receipts?
    /// `_recovery`, so backups continue with the same kit. Its `shares` field is unused in 1.0.
    public var recovery: RecoveryState?
    /// `audit.jsonl` as an archive. It holds no values; the chain key is never in a backup.
    public var auditArchive: Data?
    public var madeOn: MadeOn
    /// Set by `init` from the content above.
    public var counts: Counts
    /// Who sealed it, from the header once the tag and signature checked out. Set only by `Backup2.open`; never stored in
    /// the file and not part of what the backup holds, so it is left out of `==`. nil for contents read from a live vault.
    public internal(set) var sealedBy: BackupSeal?

    enum CodingKeys: String, CodingKey {
        case version, keys, policy, storeItems, attachments, honey, team, receipts, recovery, auditArchive, madeOn, counts
    }

    public static func == (a: Contents2, b: Contents2) -> Bool {
        a.version == b.version && a.keys == b.keys && a.policy == b.policy && a.storeItems == b.storeItems && a.attachments == b.attachments
            && a.honey == b.honey && a.team == b.team && a.receipts == b.receipts && a.recovery == b.recovery
            && a.auditArchive == b.auditArchive && a.madeOn == b.madeOn && a.counts == b.counts
    }

    public init(keys: [String: Data], policy: Policy, storeItems: [VaultItem] = [], attachments: [Attachment] = [],
                honey: [Honey.Entry] = [], team: Team? = nil, receipts: Receipts? = nil, recovery: RecoveryState? = nil,
                auditArchive: Data? = nil, madeOn: MadeOn) {
        var p = policy
        p.fingerprints = nil
        p.unreadable = false
        self.keys = keys; self.policy = p; self.storeItems = storeItems; self.attachments = attachments; self.honey = honey
        self.team = team; self.receipts = receipts; self.recovery = recovery; self.auditArchive = auditArchive; self.madeOn = madeOn
        self.counts = Counts(keys: keys.count, rules: p.keys.count, relayConsumers: p.settings.relayConsumers?.count ?? 0,
                             logins: storeItems.count, attachments: attachments.count, decoys: honey.count)
    }
}

/// Who sealed a backup: the vault ID and writer key from its header, and when, all covered by the writer tag and the
/// signature. Only `Backup2.open` makes one, after both checked out.
public struct BackupSeal: Equatable, Sendable {
    public var vaultID: VaultID
    public var writerPublicKey: Data
    public var created: Date
}
