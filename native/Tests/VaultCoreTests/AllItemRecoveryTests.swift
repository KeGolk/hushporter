import Foundation
import Testing
@testable import VaultCore

/// An actual encrypted ItemStore on each side of recovery. System accounts stay in memory.
private final class StoreVault: RecoverySink {
    let store: ItemStore
    let accounts = MemoryVault()

    init(_ directory: URL, keys: MemoryKeySource) throws {
        store = try ItemStore(dir: directory, keys: keys)
    }

    func storeItems() throws -> [VaultItem] { try store.items() }
    func attachments() throws -> [Contents2.Attachment] {
        try store.items().flatMap { item in
            try item.attachments.map { ref in
                .init(item: item.id, id: ref.id, data: try store.attachment(item: item.id, ref.id))
            }
        }
    }
    func attachmentsToRestore(_ incoming: [Contents2.Attachment]) throws -> [Contents2.Attachment] {
        try store.attachmentsToRestore(incoming)
    }
    func commitStore(items: [VaultItem], attachments: [Contents2.Attachment]) throws {
        try store.commitRestoredItems(items, attachments: attachments)
    }

    func keyValues() throws -> [String: Data] { try accounts.keyValues() }
    func policy() throws -> Policy { try accounts.policy() }
    func honey() throws -> [Honey.Entry] { try accounts.honey() }
    func account(_ name: String) throws -> Data? { try accounts.account(name) }
    func auditArchive() throws -> Data? { try accounts.auditArchive() }
    func madeOn() -> Contents2.MadeOn { accounts.madeOn() }
    func putKey(_ name: String, _ value: Data) throws { try accounts.putKey(name, value) }
    func deleteKey(_ name: String) throws { try accounts.deleteKey(name) }
    func savePolicy(_ policy: Policy) throws { try accounts.savePolicy(policy) }
    func saveHoney(_ honey: [Honey.Entry]) throws { try accounts.saveHoney(honey) }
    func putAccount(_ name: String, _ data: Data) throws { try accounts.putAccount(name, data) }
    func startNewReceiptLog(oldHead: Data?) throws { try accounts.startNewReceiptLog(oldHead: oldHead) }
    func audit(_ text: String) { accounts.audit(text) }
}

struct AllItemRecoveryTests {
    private typealias Fx = RecoveryFixture

    private func fieldValue(_ field: ItemField, label: String) -> Data {
        let text: String
        switch field.kind {
        case .url: text = "https://\(label).invalid/login"
        case .email: text = "\(label)@example.invalid"
        case .date: text = "2041-06-28"
        case .monthYear: text = "06/2041"
        case .phone: text = "+1-202-555-0170"
        case .cardNumber: text = "4242424242424242"
        case .pin: text = "0492"
        case .otpURI: text = "otpauth://totp/\(label)?secret=JBSWY3DPEHPK3PXP"
        case .multiline, .markdown: text = "\(label)\nSecond line · тест"
        case .passkey: return Data([255, 128, 0]) + Data(label.utf8)
        default: text = "\(label)-\(field.id)"
        }
        return Data(text.utf8)
    }

    private func fixture(_ marker: String) -> (items: [VaultItem], attachments: [Contents2.Attachment]) {
        var attachments: [Contents2.Attachment] = []
        let items = ItemType.allCases.enumerated().map { index, type in
            let label = "\(marker)-\(type.rawValue)"
            var item = VaultItem(type: type, title: label, urls: ["https://\(label).invalid"], now: Fx.when)
            if type == .login {
                item.fields.append(ItemField(label: "Alternate site", kind: .url))
                item.fields.append(ItemField(label: "Imported passkey", kind: .passkey))
            }
            for field in item.fields {
                item.set(field.id, fieldValue(field, label: label), now: Fx.when)
            }
            // Two changes to the same field verify the history order and both timestamps.
            let first = item.fields[0].id
            for revision in 1...2 {
                item.set(first, Data("\(label)-r\(revision)".utf8), now: Fx.when.addingTimeInterval(Double(revision)))
            }
            item.tags = [marker, type.rawValue]
            item.favourite = index.isMultiple(of: 2)
            item.archived = index.isMultiple(of: 3)
            item.source = ItemSource(app: "Fixture", kind: type.rawValue, sourceId: label, importedAt: Fx.when)
            let bytes = Data(label.utf8) + Data([0, 255, UInt8(index)])
            let ref = AttachmentRef(id: StoreKeyring.newId(), name: "\(label).bin", size: bytes.count,
                                    mediaType: "application/octet-stream")
            item.attachments = [ref]
            attachments.append(.init(item: item.id, id: ref.id, data: bytes))
            return item
        }
        return (items.sorted { $0.id < $1.id }, attachments.sorted { $0.item < $1.item })
    }

    private func durableFiles(in directory: URL) throws -> [URL: Data] {
        let contents = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.isDirectoryKey])
        var files: [URL: Data] = [:]
        for url in contents {
            if try url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true {
                files.merge(try durableFiles(in: url)) { original, _ in original }
            } else {
                files[url] = try Data(contentsOf: url)
            }
        }
        return files
    }

    @Test func allItemTypesSurviveEncryptedBackupRestoreAndRetry() throws {
        let root = try RecoveryRunTests.temp("all-item-recovery")
        defer { try? FileManager.default.removeItem(at: root) }
        // A multiple of three bytes makes the base64 marker stable before any field suffix.
        let marker = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(24))
        let expected = fixture(marker)
        let kinds = Set(expected.items.flatMap(\.fields).map(\.kind))
        #expect(kinds == Set(FieldKind.allCases))

        let source = try StoreVault(root.appendingPathComponent("source"), keys: MemoryKeySource())
        let files = Dictionary(uniqueKeysWithValues: expected.attachments.map { (StoreChange.fileKey($0.item, $0.id), $0.data) })
        try source.store.commit(StoreChange(put: expected.items, addFiles: files))
        let key = Data("\(marker)-key".utf8)
        source.accounts.keys["FIXTURE"] = key
        let phrase = UUID().uuidString
        let kit = try Fx.state(phrase: phrase, rounds: Sealing.allowedRounds.lowerBound)
        try source.putAccount(VaultItems.recoveryAccount, kit.encoded())

        let place = root.appendingPathComponent("backups")
        try FileManager.default.createDirectory(at: place, withIntermediateDirectories: true)
        let settings = RecoveryRunTests.settings([place])
        let (saved, _) = try BackupJob.run(vault: source, recovery: kit, settings: settings, record: .init(),
                                           folders: [DiskPlace(settings.places[0])], mode: .now, appVersion: "1.0.0", now: Fx.when)
        try #require(saved.wroteAny)
        let encrypted = try RecoveryRunTests.onlyFile(place)
        guard case let .current(opened, _) = try BackupFile.open(encrypted, passphrase: phrase, kitCode: Fx.code(kit)) else {
            Issue.record("Expected a format 2 backup"); return
        }
        let collectedEverything = opened.storeItems == expected.items && opened.attachments == expected.attachments
        #expect(collectedEverything)

        let targetDir = root.appendingPathComponent("target")
        let targetKeys = MemoryKeySource()
        let target = try StoreVault(targetDir, keys: targetKeys)
        func restore() throws -> RestoreReport {
            let plan = RestorePlanner.plan(backup: opened, vault: try BackupCollector.snapshot(of: target), mode: .whole)
            return try RestoreRun.apply(plan: plan, backup: opened, sink: target, backupID: "fixture", fingerprint: { _ in nil })
        }
        let restored = try restore()
        #expect(restored.written.logins == expected.items.count)
        #expect(restored.written.attachments == expected.attachments.count)
        #expect(restored.written.keys == 1)
        let keyMatches = try target.keyValues()["FIXTURE"] == key
        #expect(keyMatches)

        let beforeRetry = try durableFiles(in: targetDir)
        let retry = try restore()
        #expect(retry.written == RestorePlan.Counts())
        #expect(targetKeys.counter() == 1)
        let filesUnchanged = try durableFiles(in: targetDir) == beforeRetry
        #expect(filesUnchanged)
        let reopened = try StoreVault(targetDir, keys: targetKeys)
        #expect(reopened.store.problems.isEmpty)
        let allItemsMatch = try reopened.storeItems() == expected.items
        let allFilesMatch = try reopened.attachments() == expected.attachments
        #expect(allItemsMatch)
        #expect(allFilesMatch)

        let needles = Set(BackupRunLeakTests.needles(v: marker, p: phrase, s: Fx.code(kit)) + [kit.secret])
        func matches(_ bytes: Data) -> Bool { needles.contains { bytes.range(of: $0) != nil } }
        let plaintext = try Backup2.plistEncoder.encode(opened)
        let positive = matches(plaintext) && needles.allSatisfy(matches)
        #expect(positive)
        let durable = try durableFiles(in: root)
        #expect(durable.count >= 2 * expected.items.count + 2 * expected.attachments.count + 1)
        let matchedFiles = durable.values.filter(matches).count
        #expect(matchedFiles == 0)
    }
}
