import Foundation
import Testing
@testable import VaultCore

struct RestoreAttachmentTests {
    private func makeStore() throws -> (URL, MemoryKeySource, ItemStore) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-restore-files-" + UUID().uuidString)
        let keys = MemoryKeySource()
        return (dir, keys, try ItemStore(dir: dir, keys: keys))
    }

    private func addFile(_ content: String, to item: inout VaultItem) -> Contents2.Attachment {
        let bytes = Data(content.utf8)
        let ref = AttachmentRef(id: StoreKeyring.newId(), name: "fixture", size: bytes.count, mediaType: "text/plain")
        item.attachments.append(ref)
        return .init(item: item.id, id: ref.id, data: bytes)
    }

    @Test func metadataAndNewFileRestorePreservesCiphertextAndRetryIsANoOp() throws {
        let (dir, keys, store) = try makeStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        var item = VaultItem(type: .document, title: "Before")
        let existing = addFile("original fixture", to: &item)
        try store.commitRestoredItems([item], attachments: [existing])
        let path = store.fileURL(StoreChange.fileKey(item.id, existing.id))
        let ciphertext = try Data(contentsOf: path)

        item.title = "After"
        let new = addFile("another fixture", to: &item)
        try store.commitRestoredItems([item], attachments: [new, existing, new])
        let restored = try ItemStore(dir: dir, keys: keys)
        #expect(try restored.item(item.id).title == "After")
        #expect(try Data(contentsOf: path) == ciphertext)
        #expect(try restored.attachment(item: item.id, existing.id) == existing.data)
        #expect(try restored.attachment(item: item.id, new.id) == new.data)
        #expect(keys.counter() == 2)
        try restored.commitRestoredItems([item], attachments: [existing, new])
        #expect(keys.counter() == 2)
        #expect(try Data(contentsOf: path) == ciphertext)
    }

    @Test func conflictingImmutableBytesLeaveTheEncryptedStoreUntouched() throws {
        let (dir, keys, store) = try makeStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        var item = VaultItem(type: .document, title: "Original")
        let existing = addFile("fixed original", to: &item)
        try store.commitRestoredItems([item], attachments: [existing])
        let path = store.fileURL(StoreChange.fileKey(item.id, existing.id))
        let ciphertext = try Data(contentsOf: path)
        item.title = "Uncommitted"
        let extra = addFile("new fixture", to: &item)
        var conflict = existing
        conflict.data = Data("changed fixture".utf8)
        #expect(throws: RestoreRun.Refused.self) {
            try store.commitRestoredItems([item], attachments: [extra, conflict])
        }
        var different = extra
        different.data = Data("different new fixture".utf8)
        #expect(throws: RestoreRun.Refused.self) {
            try store.commitRestoredItems([item], attachments: [extra, different])
        }
        #expect(keys.counter() == 1)
        let reopened = try ItemStore(dir: dir, keys: keys)
        #expect(reopened.problems.isEmpty)
        #expect(try reopened.item(item.id).title == "Original")
        #expect(try Data(contentsOf: path) == ciphertext)
        #expect(throws: StoreError.self) { try reopened.attachment(item: item.id, extra.id) }
    }

    @Test(arguments: ["placed", "manifest placed"])
    func interruptedRestoreCanReopenAndRetry(_ step: String) throws {
        struct Interrupted: Error {}
        let (dir, keys, store) = try makeStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        var item = VaultItem(type: .document, title: "First title")
        let original = addFile("already present", to: &item)
        try store.commitRestoredItems([item], attachments: [original])
        let path = store.fileURL(StoreChange.fileKey(item.id, original.id))
        let ciphertext = try Data(contentsOf: path)
        item.title = "Restored title"
        let added = addFile("added by restore", to: &item)
        store.afterStep = { if $0 == step { throw Interrupted() } }
        #expect(throws: Interrupted.self) { try store.commitRestoredItems([item], attachments: [original, added]) }

        let reopened = try ItemStore(dir: dir, keys: keys)
        #expect(reopened.problems.isEmpty)
        try reopened.commitRestoredItems([item], attachments: [original, added])
        #expect(try reopened.item(item.id).title == "Restored title")
        #expect(try reopened.attachment(item: item.id, added.id) == added.data)
        #expect(try Data(contentsOf: path) == ciphertext)
        #expect(keys.counter() == 2)
    }

    @Test func ordinaryRestoreRefusesAConflictBeforeAuditOrKeyWrites() throws {
        let target = MemoryVault()
        var item = VaultItem(type: .document, title: "Current title")
        let existing = addFile("current bytes", to: &item)
        target.items = [item]
        target.files = [existing]
        item.title = "Backup title"
        var conflict = existing
        conflict.data = Data("backup bytes".utf8)
        let backup = Contents2(keys: ["FIXTURE": Data("key fixture".utf8)], policy: Policy(), storeItems: [item],
                               attachments: [conflict], madeOn: target.madeOn())
        let plan = RestorePlanner.plan(backup: backup, vault: try BackupCollector.snapshot(of: target), mode: .whole, allowForeign: true)
        #expect(plan.keysToWrite.contains("FIXTURE"))
        #expect(plan.itemsToWrite.contains(item.id))
        #expect(throws: RestoreRun.Refused.self) {
            try RestoreRun.apply(plan: plan, backup: backup, sink: target, backupID: "fixture", fingerprint: { _ in nil })
        }
        #expect(target.auditLines.isEmpty)
        #expect(target.written.isEmpty)
        #expect(target.keys.isEmpty)
        #expect(target.items.first?.title == "Current title")
        #expect(target.files == [existing])
    }
}
