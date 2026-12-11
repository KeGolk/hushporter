import Foundation

/// How a restore treats a vault that already holds things (recovery spec section 5.1, step 3).
public enum RestoreMode: Equatable, Sendable {
    /// Everything the backup holds wins, settings included. Never deletes what is only on this Mac.
    case whole
    /// Adds what is only in the backup and changes nothing else.
    case addMissing
    /// Exactly the ticked keys and logins take the backup's version (a key not here yet is added). Off by default.
    case replaceChosen(keys: Set<String>, items: Set<String>)
}

/// What this Mac's vault holds now, as plain data for the planner. The caller reads it; the planner reads nothing.
public struct VaultSnapshot: Equatable, Sendable {
    public var keys: [String: Data]
    public var policy: Policy
    public var storeItems: [VaultItem]
    public var honey: [Honey.Entry]
    /// The `_` accounts this vault already holds, for example `_team`.
    public var accounts: Set<String>
    /// This vault's kit, from `_recovery`. nil when there is none, or when `_recovery` is there but does not read (then
    /// `accounts` still names it, and no backup counts as this vault's).
    public var kit: KitIdentity?

    public init(keys: [String: Data] = [:], policy: Policy = Policy(), storeItems: [VaultItem] = [], honey: [Honey.Entry] = [],
                accounts: Set<String> = [], kit: KitIdentity? = nil) {
        self.keys = keys; self.policy = policy; self.storeItems = storeItems; self.honey = honey; self.accounts = accounts; self.kit = kit
    }

    public var isEmpty: Bool { keys.isEmpty && policy.keys.isEmpty && storeItems.isEmpty }
    /// This vault has a recovery kit (or a `_recovery` it cannot read).
    public var hasKit: Bool { kit != nil || accounts.contains(VaultItems.recoveryAccount) }
}

/// What a backup must carry to count as this vault's: the kit's vault ID and one of its writer keys. Public data only.
public struct KitIdentity: Equatable, Sendable {
    public var vaultID: VaultID
    public var writerKeys: [Data]
    public init(vaultID: VaultID, writerKeys: [Data]) { self.vaultID = vaultID; self.writerKeys = writerKeys }
    public init(_ state: RecoveryState) { self.init(vaultID: state.vaultID, writerKeys: state.writerKeys) }
}

/// Whose backup this is, as far as this vault can tell. A vault ID alone is public (it is in every file name), so a
/// backup counts as this vault's only when its sealed header carries this vault's ID and a writer key this vault's kit
/// has used: only the holder of that writer key can sign such a file.
public enum BackupOrigin: Equatable, Sendable {
    /// Sealed by this vault's kit.
    case thisVault
    /// This vault has no kit and holds no keys, rules or logins yet (a new Mac): any backup restores as before.
    case newVault
    /// Another vault's backup, or one this vault cannot vouch for.
    case foreign

    public static func of(_ seal: BackupSeal?, vault: VaultSnapshot) -> BackupOrigin {
        guard vault.hasKit else { return vault.isEmpty ? .newVault : .foreign }
        guard let kit = vault.kit, let seal, seal.vaultID == kit.vaultID, kit.writerKeys.contains(seal.writerPublicKey) else { return .foreign }
        return .thisVault
    }

    /// The one sentence a refused restore or incident says.
    public static func refusal(vault: VaultSnapshot) -> String {
        vault.hasKit
            ? "This backup was not made by this vault, so nothing was restored; add --from-another-vault to restore it anyway."
            : "This vault has no recovery kit, so it cannot tell whether this backup is its own; nothing was restored; add --from-another-vault to restore it anyway."
    }
}

public struct AttachmentKey: Equatable, Hashable, Sendable {
    public var item: String
    public var id: String
}

/// What a restore will do, before it does anything. Names and states only.
public struct RestorePlan: Equatable, Sendable {
    public enum KeyState: Equatable, Sendable {
        case onlyInBackup
        case same
        /// `backupIsNewer` compares the rule dates (rotated, else added); nil when either is unknown or they are equal.
        case different(backupIsNewer: Bool?)
        case onlyHere
    }
    public enum ItemState: Equatable, Sendable {
        case onlyInBackup
        case same
        case different(backupIsNewer: Bool)
        case onlyHere
    }
    public struct KeyLine: Equatable, Sendable {
        public var name: String
        public var state: KeyState
        /// The rule (hosts, programs, pins) differs between backup and this Mac. `lastUsed` does not count.
        public var ruleDiffers: Bool
        /// The value will be written.
        public var writes: Bool
    }
    public struct ItemLine: Equatable, Sendable {
        public var id: String
        public var title: String
        public var state: ItemState
        public var writes: Bool
    }
    public struct Counts: Equatable, Sendable {
        public var keys = 0, rules = 0, relayConsumers = 0, logins = 0, attachments = 0, decoys = 0
    }

    public var mode: RestoreMode
    public var keys: [KeyLine]
    public var items: [ItemLine]
    public var keysToWrite: [String]
    public var itemsToWrite: [String]
    public var attachmentsToWrite: [AttachmentKey]
    /// The policy to save. Its fingerprints are this Mac's own, never the backup's.
    public var policyAfter: Policy
    public var honeyAfter: [Honey.Entry]
    /// The `_` accounts that get a write. Only accounts the table says are backed up; never `_audit`, `_session`, the
    /// store root or counter, `_backup_state`, `_incident`.
    public var accountsToWrite: [String]
    /// A restored receipt key starts a new log through the existing reset, naming this old head.
    public var startsNewReceiptLog: Bool
    public var oldReceiptsHead: Data?
    public var counts: Counts
    /// Whose backup it is, against the vault the plan was made for.
    public var origin: BackupOrigin = .newVault
    /// A foreign backup the person did not allow: the plan writes nothing and `RestoreRun.apply` refuses it.
    public var refused = false
    /// The person allowed a foreign backup (`--from-another-vault`).
    public var allowsForeign = false

    private static func noun(_ n: Int, _ one: String, _ many: String) -> String { "\(n) \(n == 1 ? one : many)" }

    /// One audit line per kind that changed: "restored 29 keys from backup ID".
    public func auditLines(backupID: String) -> [String] {
        let c = counts
        let parts: [(Int, String, String)] = [(c.keys, "key", "keys"), (c.rules, "rule", "rules"), (c.relayConsumers, "relay consumer", "relay consumers"),
                                              (c.logins, "item", "items"), (c.attachments, "attachment", "attachments"), (c.decoys, "decoy", "decoys")]
        return parts.filter { $0.0 > 0 }.map { "restored \(Self.noun($0.0, $0.1, $0.2)) from backup \(backupID)" }
    }

    /// The first line of the audit chain a restored Mac starts for itself. The chain key is never restored.
    public static func auditStartLine(backupID: String) -> String { "restored from backup \(backupID)" }
}

/// Recovery spec section 5.1, steps 3 to 4. Pure: the caller reads the backup and the vault and applies the plan.
public enum RestorePlanner {
    /// Whole on an empty vault, add missing on one that has keys.
    public static func recommendedMode(for vault: VaultSnapshot) -> RestoreMode { vault.isEmpty ? .whole : .addMissing }

    static func stamp(_ r: KeyRule?) -> Date? { r.map { $0.rotated ?? $0.added } }

    static func comparable(_ r: KeyRule?) -> KeyRule? { r.map { var c = $0; c.lastUsed = nil; return c } }

    /// Entries of `primary` win over `secondary`.
    static func union<V>(_ primary: [String: V]?, _ secondary: [String: V]?) -> [String: V]? {
        guard primary != nil || secondary != nil else { return nil }
        return (secondary ?? [:]).merging(primary ?? [:]) { _, p in p }
    }

    static func isDifferent(_ s: RestorePlan.KeyState) -> Bool { if case .different = s { return true } else { return false } }

    /// - Parameter allowForeign: the person asked for a backup that is not this vault's (`--from-another-vault`). Without
    ///   it a foreign backup gives a refused plan that writes nothing. With it, whole mode restores everything, the rules
    ///   and the kit included; the other modes bring keys and logins only, never rules, relay consumers, decoys or a `_`
    ///   account.
    public static func plan(backup: Contents2, vault: VaultSnapshot, mode: RestoreMode, allowForeign: Bool = false) -> RestorePlan {
        let origin = BackupOrigin.of(backup.sealedBy, vault: vault)
        let refused = origin == .foreign && !allowForeign
        let isWhole = mode == .whole
        // Keys and logins only: a refused plan, and a foreign backup outside whole mode.
        let valuesOnly = refused || (origin == .foreign && !isWhole)
        // Keys.
        func keyState(_ n: String) -> RestorePlan.KeyState {
            switch (backup.keys[n], vault.keys[n]) {
            case (.some, nil): return .onlyInBackup
            case (nil, .some): return .onlyHere
            case (let b?, let v?) where b == v: return .same
            default:
                let (b, v) = (stamp(backup.policy.keys[n]), stamp(vault.policy.keys[n]))
                guard let b, let v, b != v else { return .different(backupIsNewer: nil) }
                return .different(backupIsNewer: b > v)
            }
        }
        func keyWrites(_ n: String, _ s: RestorePlan.KeyState) -> Bool {
            guard !refused, s == .onlyInBackup || isDifferent(s) else { return false }
            switch mode {
            case .whole: return true
            case .addMissing: return s == .onlyInBackup
            case .replaceChosen(let keys, _): return keys.contains(n)
            }
        }
        // A key name never starts with `_`: those are the vault's own accounts (VaultItems), which restore writes only
        // from its fixed list. A backup that names one as a key is not obeyed, however well it is sealed.
        let keyLines = Set(backup.keys.keys.filter { !$0.hasPrefix("_") }).union(vault.keys.keys).sorted().map { n -> RestorePlan.KeyLine in
            let s = keyState(n)
            return .init(name: n, state: s, ruleDiffers: comparable(backup.policy.keys[n]) != comparable(vault.policy.keys[n]), writes: keyWrites(n, s))
        }

        // Store items.
        let mine = Dictionary(vault.storeItems.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        let theirs = Dictionary(backup.storeItems.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        func itemState(_ id: String) -> RestorePlan.ItemState {
            switch (theirs[id], mine[id]) {
            case (.some, nil): return .onlyInBackup
            case (nil, .some): return .onlyHere
            case (let b?, let v?) where b == v: return .same
            case (let b?, let v?): return .different(backupIsNewer: b.changed > v.changed)
            default: return .same
            }
        }
        let itemLines = Set(theirs.keys).union(mine.keys).sorted().map { id -> RestorePlan.ItemLine in
            let s = itemState(id)
            var writes = false
            switch (s, mode) {
            case _ where refused: writes = false
            case (.onlyInBackup, .addMissing): writes = true
            case (.onlyInBackup, .whole), (.different, .whole): writes = true
            case (.onlyInBackup, .replaceChosen(_, let items)), (.different, .replaceChosen(_, let items)): writes = items.contains(id)
            default: writes = false
            }
            return .init(id: id, title: (theirs[id] ?? mine[id])?.title ?? id, state: s, writes: writes)
        }
        let itemsToWrite = itemLines.filter(\.writes).map(\.id)
        let written = Set(itemsToWrite)
        let attachments = backup.attachments.filter { written.contains($0.item) }.map { AttachmentKey(item: $0.item, id: $0.id) }

        // Policy: rules, then settings.
        var after: Policy
        switch mode {
        case .whole:
            after = backup.policy
            for (n, r) in vault.policy.keys where after.keys[n] == nil { after.keys[n] = r }
            after.settings.relayConsumers = union(backup.policy.settings.relayConsumers, vault.policy.settings.relayConsumers)
            after.settings.mcpPins = union(backup.policy.settings.mcpPins, vault.policy.settings.mcpPins)
            after.settings.bitwardenPins = union(backup.policy.settings.bitwardenPins, vault.policy.settings.bitwardenPins)
        case .addMissing:
            after = vault.policy
            for (n, r) in backup.policy.keys where after.keys[n] == nil { after.keys[n] = r }
            after.settings.relayConsumers = union(vault.policy.settings.relayConsumers, backup.policy.settings.relayConsumers)
            after.settings.mcpPins = union(vault.policy.settings.mcpPins, backup.policy.settings.mcpPins)
            after.settings.bitwardenPins = union(vault.policy.settings.bitwardenPins, backup.policy.settings.bitwardenPins)
        case .replaceChosen(let keys, _):
            after = vault.policy
            for n in keys { if let r = backup.policy.keys[n] { after.keys[n] = r } }
        }
        if valuesOnly { after = vault.policy }
        after.fingerprints = vault.policy.fingerprints   // a cache of this Mac's programs: never from a backup
        after.unreadable = false
        var current = vault.policy
        current.unreadable = false

        // Decoys.
        var honeyAfter = vault.honey
        switch mode {
        case .whole:
            let names = Set(backup.honey.map(\.name))
            honeyAfter = vault.honey.filter { !names.contains($0.name) } + backup.honey
        case .addMissing:
            let names = Set(vault.honey.map(\.name))
            honeyAfter += backup.honey.filter { !names.contains($0.name) }
        case .replaceChosen: break
        }
        if valuesOnly { honeyAfter = vault.honey }

        // The other `_` items.
        func writesAccount(_ account: String) -> Bool {
            if valuesOnly { return false }
            // This vault's own backup never replaces the kit it already has: the live one is the same kit, and may be
            // newer (a passphrase change since), with the writer keys that make later backups count as this vault's.
            if account == VaultItems.recoveryAccount, origin == .thisVault { return false }
            switch mode {
            case .whole: return true
            case .addMissing: return !vault.accounts.contains(account)
            case .replaceChosen: return false
            }
        }
        var accounts: [String] = []
        if after != current { accounts.append("_policy") }
        if honeyAfter != vault.honey { accounts.append("_honey") }
        if backup.team?.owner != nil, writesAccount("_team") { accounts.append("_team") }
        if backup.team?.local != nil, writesAccount("_team_local") { accounts.append("_team_local") }
        let receipts = backup.receipts != nil && writesAccount("_receipts")
        if receipts { accounts.append("_receipts") }
        if backup.recovery != nil, writesAccount("_recovery") { accounts.append("_recovery") }
        accounts = accounts.filter { VaultItems.isBackedUp($0) == true }

        // Counts for the audit lines.
        var counts = RestorePlan.Counts()
        counts.keys = keyLines.filter(\.writes).count
        counts.rules = after.keys.filter { current.keys[$0.key] != $0.value }.count
        counts.relayConsumers = (after.settings.relayConsumers ?? [:]).filter { current.settings.relayConsumers?[$0.key] != $0.value }.count
        counts.logins = itemsToWrite.count
        counts.attachments = attachments.count
        let mineHoney = Dictionary(vault.honey.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        counts.decoys = honeyAfter.filter { mineHoney[$0.name] != $0 }.count

        return RestorePlan(mode: mode, keys: keyLines, items: itemLines, keysToWrite: keyLines.filter(\.writes).map(\.name),
                           itemsToWrite: itemsToWrite, attachmentsToWrite: attachments, policyAfter: after, honeyAfter: honeyAfter,
                           accountsToWrite: accounts, startsNewReceiptLog: receipts, oldReceiptsHead: receipts ? backup.receipts?.head : nil,
                           counts: counts, origin: origin, refused: refused, allowsForeign: allowForeign)
    }
}

/// Recovery spec section 5.1, step 5: after a restore, every binding is compared with the program at that path on
/// this Mac. Nothing is re-pinned by itself.
public enum Repin {
    public enum Status: Equatable, Sendable {
        /// The program here has the pinned fingerprint.
        case same
        /// The program is here but different: the first use asks once with Touch ID (the M7 changed path).
        case changed
        /// No program at that path: "not installed here".
        case missing
        /// The binding has no pin yet; it takes one on its next allowed run.
        case unpinned
    }
    public struct Line: Equatable, Sendable {
        public var key: String
        public var program: String
        public var status: Status
    }

    /// `fingerprint` returns the program's fingerprint now (`Program.fingerprint` in the app), or nil when it is not there.
    public static func report(_ policy: Policy, fingerprint: (String) -> String?) -> [Line] {
        var out: [Line] = []
        for key in policy.keys.keys.sorted() {
            let rule = policy.keys[key]!
            for program in rule.programs.sorted() {
                guard let now = fingerprint(program) else { out.append(.init(key: key, program: program, status: .missing)); continue }
                guard let pinned = rule.pins?[program] else { out.append(.init(key: key, program: program, status: .unpinned)); continue }
                out.append(.init(key: key, program: program, status: pinned == now ? .same : .changed))
            }
        }
        return out
    }

    /// Program names only, once each, for the "Copy list" button: nothing a rule holds beyond the file name.
    public static func missingNames(_ lines: [Line]) -> [String] {
        Array(Set(lines.filter { $0.status == .missing }.map { ($0.program as NSString).lastPathComponent })).sorted()
    }
}
