import Foundation

/// Recovery spec section 1: every `_` keychain account the vault uses, and whether a backup carries it. A unit test
/// reads the sources and fails when an account string is missing here; the install check fails when the Mac holds a
/// `_` item this table does not know. That keeps "covers rules, relay consumers and pins, not only keys" true as the
/// vault grows.
public enum VaultItems {
    public static let policyAccount = "_policy"
    public static let recoveryAccount = "_recovery"
    public static let backupStateAccount = "_backup_state"
    public static let incidentAccount = "_incident"

    public struct Account: Equatable, Sendable {
        public let name: String
        /// Whether a backup holds it. A false here can still mean the contents travel in another form (see `how`).
        public let backedUp: Bool
        public let how: String
    }

    public static let classified: [Account] = [
        Account(name: "_policy", backedUp: true, how: "rules, pins, settings; without the fingerprints cache, which is rebuilt per Mac"),
        Account(name: "_store_root", backedUp: false, how: "never the root key; the items travel decrypted inside the sealed backup and restore writes a new store"),
        Account(name: "_store_counter", backedUp: false, how: "never; restore writes a new store with its own counter"),
        Account(name: "_api_files", backedUp: false, how: "SHA-256 of each api tools file this Mac wrote (MCP lists only those); never backed up"),
        Account(name: "_license.watermark", backedUp: false, how: "per-Mac licence watermark (newest issuedAt and clock seen); never backed up"),
        Account(name: "_honey", backedUp: true, how: "decoy tokens; a decoy that stops matching is a dead alarm"),
        Account(name: "_team", backedUp: true, how: "the team signing key (owner)"),
        Account(name: "_team_local", backedUp: true, how: "the team this Mac trusts"),
        Account(name: "_receipts", backedUp: true, how: "the receipt key; restore starts a new log naming the old head"),
        Account(name: "_receipts_head", backedUp: true, how: "the head of the receipt log, so the new log can name it"),
        Account(name: "_audit", backedUp: false, how: "never the chain key; the log travels as an archive and a restored Mac starts its own chain"),
        Account(name: "_session", backedUp: false, how: "the unlock window, never"),
        Account(name: "_pass", backedUp: false, how: "the crash mark of a running use pass, never"),
        Account(name: "_pass.journal", backedUp: false, how: "what the last full pass changed, until its summary is closed; never"),
        Account(name: "_recovery", backedUp: true, how: "so backups continue with the same kit"),
        Account(name: "_backup_state", backedUp: false, how: "per Mac state of the backup places"),
        Account(name: "_incident", backedUp: false, how: "progress of an incident on this device"),
        Account(name: "_sync_ed25519", backedUp: false, how: "per-device sync Ed25519 signing key; never backed up"),
        Account(name: "_sync_cfg_mac", backedUp: false, how: "per-Mac HMAC authenticating sync.json trusted peers and revision watermark; never backed up"),
        Account(name: "_mcp_pending_mac", backedUp: false, how: "per-Mac HMAC key authenticating pending MCP tool-pin updates; never backed up"),
    ]

    /// Accounts named by a prefix: a full pass's sealed copies of the values it replaced or forgot
    /// (`FullPassJournal.tombstone(pass:seq:)`), kept until its summary is closed. Never backed up.
    public static let classifiedPrefixes: [Account] = [
        Account(name: "_pass.t.", backedUp: false, how: "a full pass's sealed copy of a value it replaced or forgot, until its summary is closed; never"),
    ]

    public static var backedUpAccounts: [String] { classified.filter(\.backedUp).map(\.name) }

    /// nil for a `_` account the table does not know. An account without `_` is a key value or a relay token: backed up.
    public static func isBackedUp(_ account: String) -> Bool? {
        guard account.hasPrefix("_") else { return true }
        return classified.first { $0.name == account }?.backedUp ?? classifiedPrefixes.first { account.hasPrefix($0.name) }?.backedUp
    }

    /// The `_` accounts in `accounts` that the table does not know: the install check fails when this is not empty.
    public static func unknown(in accounts: [String]) -> [String] {
        accounts.filter { $0.hasPrefix("_") && isBackedUp($0) == nil }.sorted()
    }
}
