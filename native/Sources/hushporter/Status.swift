import Foundation
import VaultCore

/// Everything the window, the menu bar and the Claude pane show. Names, rules and times only: never a value.
struct Status: Codable {
    struct Key: Codable, Identifiable {
        var id: String { name }
        var name: String
        var mode: String
        var programs: [String]
        var hosts: [String]
        var source: String
        var lastUsed: Date?
        var added: Date
        var needsRotation: Bool
        var stored: Bool
        /// N11: when the gate stops accepting the key (`rule NAME expires`).
        var expires: Date?
        /// Pass step 2: marked always ask (no pass and no remembered answer skips its panel). Optional so an older
        /// status still decodes.
        var alwaysAsk: Bool? = nil
    }

    struct Account: Codable, Identifiable {
        var id: String { email }
        var email: String
        var checked: String
        var breaches: Int
        var withPasswords: Int
        var stealerLogs: Int
        var items: [Item]
        struct Item: Codable, Identifiable {
            var id: String { name }
            var name: String
            var date: String
            var data: String
            var site: String?
            var done: Bool
        }
    }

    var version: String
    var unlockedUntil: Date?
    var keys: [Key]
    var recent: [Audit.Entry]
    var accounts: [Account]
    var touchIDForSudo: Bool
    var sudoTouchIDReady: Bool
    var unlockHours: Double
    var plaintextLeft: [String]
    var health: HealthReport?
    var source: String
    var language: String?
    var checkOnOpen: Bool
    /// The keychain refused the rules to this build (or they did not decode): the keys shown are not the vault's.
    var vaultUnreadable: Bool?
    /// M14: the Get Started card's memory (dates, step numbers, names). Nil until a fresh install's first window open.
    var setup: SetupRecord?
    /// The newest allowed `backup` line of the audit log, so a backup made outside the card still counts for step 5.
    var backupSeenAt: Date?
    /// Backups: words and times only (spec 3). `lastBackupAt` is the value-free time `status` prints.
    var backup: BackupStatus?
    var backupCard: BackupCardInfo?
    var lastBackupAt: Date? { backup?.last }

    static func collect() -> Status {
        let p = Store.policy()
        let stored = Set(Keychain.accounts())
        let keys = p.keys.keys.sorted().map { n -> Key in
            let r = p.keys[n]!
            let src: String
            switch r.source {
            case .keychain: src = r.item.map { "item:\($0.item):\($0.field)" } ?? "keychain"
            case .bitwarden(let item, let field): src = "bitwarden:\(item):\(field)"
            }
            return Key(name: n, mode: r.mode.rawValue, programs: r.programs, hosts: r.hosts, source: src, lastUsed: r.lastUsed,
                       added: r.added, needsRotation: r.needsRotation(), stored: stored.contains(n) || src != "keychain", expires: r.gate?.expiresAt,
                       alwaysAsk: r.alwaysAsk == true ? true : nil)
        }
        let recent = Self.recent()
        let bk = Self.backupParts()
        return Status(version: appVersion, unlockedUntil: Session.current()?.until, keys: keys, recent: recent,
                      accounts: Accounts.load(), touchIDForSudo: p.settings.touchIDForSudo,
                      sudoTouchIDReady: stored.contains(MacPassword.account), unlockHours: p.settings.unlockHours,
                      plaintextLeft: Self.plaintext(), health: Check.load(), source: p.settings.passwordSource, language: p.settings.language, checkOnOpen: p.settings.checkOnOpen ?? true,
                      vaultUnreadable: p.unreadable ? true : nil, setup: p.settings.setup,
                      backupSeenAt: recent.first { $0.kind == "backup" && $0.outcome == "allowed" }?.at, backup: bk.0, backupCard: bk.1)
    }

    /// Backup status and the card, from the vault's own records. A read that fails shows "off", never a made-up good state.
    private static func backupParts() -> (BackupStatus, BackupCardInfo) {
        let v = RecoveryEnv.vault()
        let set = RecoveryEnv.settings(v), rec = RecoveryEnv.record(v), kit = RecoveryEnv.recovery(v)
        let now = Date()
        let present: (BackupSettings.Place) -> Bool = { DiskPlace($0).isPresent() }
        let st = BackupStatus.make(settings: set, record: rec, kitSetUp: kit != nil, now: now, present: present)
        return (st, BackupCardInfo.make(settings: set, record: rec, recovery: kit, status: st, now: now, present: present))
    }

    static func recent(limit: Int = 40) -> [Audit.Entry] {
        let file = Audit.dir.appendingPathComponent("audit.jsonl")
        guard let h = FileHandle(forReadingAtPath: file.path) else { return [] }
        defer { try? h.close() }
        let lines = Audit.tailLines(h, count: limit)
        return lines.reversed().compactMap { try? JSONDecoder.iso.decode(Audit.Entry.self, from: $0) }
    }

    /// Files under ~/.secrets that still hold values: what is left of the plaintext store.
    static func plaintext() -> [String] {
        var home = FileManager.default.homeDirectoryForCurrentUser
        #if DEBUG
        if let h = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_HOME"] { home = URL(fileURLWithPath: h) }   // samples, tests
        #endif
        let dir = home.appendingPathComponent(".secrets")
        let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        return names.filter { !$0.hasPrefix(".") }.sorted()
    }
}

/// The breach lists pasted from haveibeenpwned (one JSON per email) and the change-password checklist.
enum Accounts {
    static var dir: URL { Audit.dir.appendingPathComponent("accounts", isDirectory: true) }
    static var checklist: URL { dir.appendingPathComponent("checklist.json") }

    /// Breach name to its site, from HIBP's public breach list (cached by `check`). Aggregates and combo lists have none.
    /// Parsed once per file change: the window refreshes every 3 s and the list is over 1 MB.
    nonisolated(unsafe) static var cache: (Date, [String: String])?
    static func sites() -> [String: String] {
        let f = Check.dataDir.appendingPathComponent("breaches.json")
        let m = (try? f.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
        if let c = cache, c.0 == m { return c.1 }
        let v = (try? Data(contentsOf: f)).map(Datasets.parseBreaches) ?? [:]
        cache = (m, v)
        return v
    }

    static func doneSet() -> Set<String> {
        guard let d = try? Data(contentsOf: checklist), let a = try? JSONDecoder().decode([String].self, from: d) else { return [] }
        return Set(a)
    }

    static func setDone(_ id: String, _ done: Bool) {
        var s = doneSet()
        if done { s.insert(id) } else { s.remove(id) }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? JSONEncoder().encode(s.sorted()).write(to: checklist, options: .atomic)
    }

    struct Raw: Decodable { var email: String; var checked: String; var stealer_logs: Int?; var breaches: [[String]] }

    /// One JSON per address, as pasted from haveibeenpwned.
    static func raw() -> [Raw] {
        let files = ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == "json" && $0.lastPathComponent != "checklist.json" }
        return files.compactMap { f in (try? Data(contentsOf: f)).flatMap { try? JSONDecoder().decode(Raw.self, from: $0) } }
    }

    static func load() -> [Status.Account] {
        let done = doneSet()
        let sites = sites()
        return raw().map { r -> Status.Account in
            let items = r.breaches.compactMap { b -> Status.Account.Item? in
                guard b.count >= 3 else { return nil }
                return .init(name: b[0], date: b[1], data: b[2], site: sites[b[0]], done: done.contains("\(r.email)|\(b[0])"))
            }
            return .init(email: r.email, checked: r.checked, breaches: items.count, withPasswords: items.filter { $0.data.contains("Passwords") }.count,
                         stealerLogs: r.stealer_logs ?? 0, items: items)
        }.sorted { $0.email < $1.email }
    }
}
