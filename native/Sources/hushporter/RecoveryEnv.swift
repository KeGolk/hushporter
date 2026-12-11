import Foundation
import SwiftUI
import Security
import VaultCore

/// The vault as the recovery code sees it: a `RecoverySink` over the keychain and the login store. Everything above this
/// file (the backup job, restore, the drill, the incident) is VaultCore and is tested against `MemoryVault`; this is the
/// one place that touches the keychain for recovery, and it writes only accounts the `VaultItems` table says it may.
final class KeychainVault: RecoverySink {
    /// Accounts a restore, an incident or the recovery code may write. Never `_audit`, `_session` or the store's own key.
    static let writable: Set<String> = ["_team", "_team_local", "_receipts", "_receipts_head", "_recovery", "_backup_state", "_honey"]

    struct Refused: Error, CustomStringConvertible {
        let description: String
    }

    func keyValues() throws -> [String: Data] {
        var out: [String: Data] = [:]
        for n in Keychain.accounts() { if let d = Keychain.read(n) { out[n] = d } }
        return out
    }

    func policy() throws -> Policy {
        let p = Store.policy()
        if p.unreadable { throw Refused(description: Store.unreadableMessage) }
        return p
    }

    private func store() throws -> ItemStore? {
        guard FileManager.default.fileExists(atPath: KeychainStoreKeys.storeDir.path) else { return nil }
        return try KeychainStoreKeys.open()
    }

    func storeItems() throws -> [VaultItem] { try store()?.items() ?? [] }

    func attachments() throws -> [Contents2.Attachment] {
        guard let s = try store() else { return [] }
        var out: [Contents2.Attachment] = []
        for i in try s.items() { for a in i.attachments { out.append(.init(item: i.id, id: a.id, data: try s.attachment(item: i.id, a.id))) } }
        return out
    }

    func honey() throws -> [Honey.Entry] { HoneyCommand.load() }

    func account(_ name: String) throws -> Data? { Keychain.read(name) }

    func auditArchive() throws -> Data? { try? Data(contentsOf: Audit.dir.appendingPathComponent("audit.jsonl")) }

    func madeOn() -> Contents2.MadeOn {
        var size = 0
        sysctlbyname("hw.model", nil, &size, nil, 0)
        var model = [CChar](repeating: 0, count: max(size, 1))
        sysctlbyname("hw.model", &model, &size, nil, 0)
        return .init(name: Host.current().localizedName ?? "Mac", model: String(cString: model), macOS: ProcessInfo.processInfo.operatingSystemVersionString)
    }

    func putKey(_ name: String, _ value: Data) throws {
        guard KeyName.isValid(name) else { throw Refused(description: "\(name) is not a key name") }
        try Keychain.write(name, value)
    }

    func deleteKey(_ name: String) throws { Keychain.delete(name) }

    func savePolicy(_ policy: Policy) throws { try Store.save(policy) }

    func attachmentsToRestore(_ incoming: [Contents2.Attachment]) throws -> [Contents2.Attachment] {
        guard !incoming.isEmpty else { return [] }
        if let existing = try store() { return try existing.attachmentsToRestore(incoming) }
        return try RestoreRun.missingAttachments(incoming) { _ in nil }
    }

    func commitStore(items: [VaultItem], attachments: [Contents2.Attachment]) throws {
        try KeychainStoreKeys.open().commitRestoredItems(items, attachments: attachments)
    }

    func saveHoney(_ honey: [Honey.Entry]) throws { HoneyCommand.save(honey) }

    func putAccount(_ name: String, _ data: Data) throws {
        guard Self.writable.contains(name) else { throw Refused(description: "restore never writes \(name)") }
        try Keychain.write(name, data, label: "hushporter: \(name)")
    }

    /// The existing `receipts reset`: the old log is kept beside the new one and the head in the keychain is cleared. The
    /// receipt key was just restored or replaced, so a gate starts a new log on it.
    func startNewReceiptLog(oldHead: Data?) throws {
        let dir = Audit.dir.appendingPathComponent("gate")
        let log = dir.appendingPathComponent("receipts.jsonl")
        if FileManager.default.fileExists(atPath: log.path) {
            let f = DateFormatter()
            f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyyMMdd-HHmmss"
            try FileManager.default.moveItem(at: log, to: dir.appendingPathComponent("receipts-\(f.string(from: Date())).jsonl"))
        }
        ReceiptVault.clearHead()
    }

    func audit(_ text: String) { Audit.log(.init(kind: "store", outcome: "allowed", reason: text, via: "recovery")) }
}

#if DEBUG
/// Debug builds only: with `HUSHPORTER_TEST_VAULT=DIR` every recovery command reads and writes `DIR/vault.json` instead of
/// the keychain, so a check never touches the real vault. Made-up data only; compiled out of the installed build.
final class FileVault: RecoverySink {
    struct Image: Codable {
        var keys: [String: Data] = [:]
        var policy = Policy()
        var items: [VaultItem] = []
        var files: [Contents2.Attachment] = []
        var honey: [Honey.Entry] = []
        var accounts: [String: Data] = [:]
        var archive: Data?
        var receiptLogStarts: Int = 0
    }
    let dir: URL
    private let mem = MemoryVault()
    private var starts = 0

    init(dir: URL) {
        self.dir = dir
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let d = try? Data(contentsOf: dir.appendingPathComponent("vault.json")), let i = try? JSONDecoder.iso.decode(Image.self, from: d) {
            mem.keys = i.keys; mem.policyValue = i.policy; mem.items = i.items; mem.files = i.files; mem.honeyValue = i.honey
            mem.accounts = i.accounts; mem.archive = i.archive; starts = i.receiptLogStarts
        }
    }

    private func save() throws {
        let i = Image(keys: mem.keys, policy: mem.policyValue, items: mem.items, files: mem.files, honey: mem.honeyValue, accounts: mem.accounts,
                      archive: mem.archive, receiptLogStarts: starts)
        try JSONEncoder.iso.encode(i).write(to: dir.appendingPathComponent("vault.json"), options: .atomic)
    }

    func keyValues() throws -> [String: Data] { try mem.keyValues() }
    func policy() throws -> Policy { try mem.policy() }
    func storeItems() throws -> [VaultItem] { try mem.storeItems() }
    func attachments() throws -> [Contents2.Attachment] { try mem.attachments() }
    func honey() throws -> [Honey.Entry] { try mem.honey() }
    func account(_ name: String) throws -> Data? { try mem.account(name) }
    func auditArchive() throws -> Data? { try mem.auditArchive() }
    func madeOn() -> Contents2.MadeOn { mem.madeOn() }
    func putKey(_ name: String, _ value: Data) throws { try mem.putKey(name, value); try save() }
    func deleteKey(_ name: String) throws { try mem.deleteKey(name); try save() }
    func savePolicy(_ policy: Policy) throws { try mem.savePolicy(policy); try save() }
    func commitStore(items: [VaultItem], attachments: [Contents2.Attachment]) throws { try mem.commitStore(items: items, attachments: attachments); try save() }
    func saveHoney(_ honey: [Honey.Entry]) throws { try mem.saveHoney(honey); try save() }
    func putAccount(_ name: String, _ data: Data) throws {
        guard KeychainVault.writable.contains(name) else { throw KeychainVault.Refused(description: "restore never writes \(name)") }
        try mem.putAccount(name, data); try save()
    }
    func startNewReceiptLog(oldHead: Data?) throws { starts += 1; try save() }
    func audit(_ text: String) {
        mem.audit(text)
        if let h = try? FileHandle(forWritingTo: dir.appendingPathComponent("audit.txt")) { h.seekToEndOfFile(); h.write(Data((text + "\n").utf8)); try? h.close() }
        else { try? Data((text + "\n").utf8).write(to: dir.appendingPathComponent("audit.txt")) }
    }
}
#endif

/// Where the recovery commands read and write, the recovery state, the backup state and the places.
enum RecoveryEnv {
    /// The test vault folder, in a debug build only.
    static var testDir: URL? {
        #if DEBUG
        return ProcessInfo.processInfo.environment["HUSHPORTER_TEST_VAULT"].map { URL(fileURLWithPath: $0, isDirectory: true) }
        #else
        return nil
        #endif
    }

    static func vault() -> RecoverySink {
        #if DEBUG
        if let d = testDir { return FileVault(dir: d) }
        #endif
        return KeychainVault()
    }

    /// Only the installed build writes backups (the kit's keys sit under its code hash, as the audit and receipt keys do).
    static var mayWrite: Bool {
        if testDir != nil { return true }
        return Proc.realPath(getpid()) == Handover.installed
    }

    static func recovery(_ v: RecoverySource) -> RecoveryState? { ((try? v.account(VaultItems.recoveryAccount)) ?? nil).flatMap(RecoveryState.decode) }

    static func record(_ v: RecoverySource) -> BackupStateRecord { ((try? v.account(VaultItems.backupStateAccount)) ?? nil).flatMap(BackupStateRecord.decode) ?? BackupStateRecord() }

    static func saveRecord(_ r: BackupStateRecord, _ v: RecoverySink) throws { try v.putAccount(VaultItems.backupStateAccount, try r.encoded()) }

    static func settings(_ v: RecoverySource) -> BackupSettings? { (try? v.policy())?.settings.backup }

    /// A change to the backup settings. A read the keychain refused is not "no settings": it stops here.
    static func saveSettings(_ s: BackupSettings, _ v: RecoverySink) throws {
        var p = try v.policy()
        p.settings.backup = s
        try v.savePolicy(p)
    }

    static func folders(_ s: BackupSettings?) -> [PlaceFolder] { (s?.places ?? []).map { DiskPlace($0) } }

    static func status(now: Date = Date()) -> BackupStatus {
        let v = vault()
        let s = settings(v)
        return BackupStatus.make(settings: s, record: record(v), kitSetUp: recovery(v) != nil, now: now) { DiskPlace($0).isPresent() }
    }

    /// Touch ID in our panel; unattended debug tests answer by the existing test switch.
    @MainActor
    static func confirm(symbol: String = "externaldrive.fill", title: String, subtitle: String, rows: [(String, String)], action: String, reason: String,
                        destructive: Bool = false) -> Bool {
        ConfirmFlow.present(symbol: symbol, title: title, subtitle: subtitle, rows: rows, action: action, reason: reason, destructive: destructive)
    }

    /// The panel for a card, drawn without asking: for `hushporter snapshot` and the a11y dump.
    @MainActor
    static func sampleView(symbol: String, card: TouchCard) -> some View {
        ConfirmFlow.view(symbol: symbol, title: card.title, subtitle: card.subtitle, rows: card.rows.map { ($0.label, $0.value) }, reason: card.reason,
                         destructive: card.destructive, sample: true, finish: { _ in })
    }

    /// A card computed in VaultCore from a plan: everything the approval writes, already made safe to show.
    @MainActor
    static func confirm(symbol: String, card: TouchCard) -> Bool {
        confirm(symbol: symbol, title: card.title, subtitle: card.subtitle, rows: card.rows.map { ($0.label, $0.value) }, action: card.action,
                reason: card.reason, destructive: card.destructive)
    }
}

/// The passphrase and the kit code are typed by the person: at a terminal with no echo, or, in a debug build only, from
/// a file descriptor the test harness names. Never argv, never the environment, never a file.
enum RecoverySecrets {
    /// One line, typed with no echo. nil when there is no terminal (a window's child process, or a pipe): the message says why.
    static func ask(_ prompt: String) -> String? {
        #if DEBUG
        if let fd = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_SECRETS_FD"].flatMap({ Int32($0) }) { return line(from: fd) }
        #endif
        var buf = [CChar](repeating: 0, count: 1024)
        guard readpassphrase(prompt, &buf, buf.count, RPP_REQUIRE_TTY) != nil else { return nil }
        let s = String(cString: buf)
        buf.withUnsafeMutableBytes { memset_s($0.baseAddress, $0.count, 0, $0.count) }
        return s
    }

    #if DEBUG
    private static func line(from fd: Int32) -> String? {
        var out = [UInt8]()
        var b: UInt8 = 0
        while read(fd, &b, 1) == 1 { if b == 10 { break }; out.append(b) }
        return out.isEmpty ? nil : String(decoding: out, as: UTF8.self)
    }
    #endif

    static let noTerminal = "this needs a Terminal: it asks for your passphrase and kit code with nothing shown on screen. Run it in Terminal.app."

    @MainActor
    static func passphraseAndKit(kitOnly: Bool = false) -> (passphrase: String, kit: String)? {
        guard let p = ask("Passphrase: ") else { return nil }
        guard let k = ask("Kit code (H1-...): ") else { return nil }
        return (p, k)
    }
}
