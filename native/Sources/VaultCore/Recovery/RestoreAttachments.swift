import Foundation

public extension ItemStore {
    /// Compare against authenticated plaintext. Keep the encrypted file in place when its contents already match.
    func attachmentsToRestore(_ incoming: [Contents2.Attachment]) throws -> [Contents2.Attachment] {
        try RestoreRun.missingAttachments(incoming) { key in
            guard manifest.files[StoreChange.fileKey(key.item, key.id)] != nil else { return nil }
            return try attachment(item: key.item, key.id)
        }
    }

    /// Commit a restored item and its new files together. Replaying the same selection needs no transaction.
    func commitRestoredItems(_ items: [VaultItem], attachments: [Contents2.Attachment]) throws {
        let missing = try attachmentsToRestore(attachments)
        var changed: [VaultItem] = []
        var ids = Set<String>()
        for var item in items {
            guard ids.insert(item.id).inserted else {
                throw RestoreRun.Refused(description: "the backup lists the same item twice")
            }
            item.attachments.sort { $0.id < $1.id }
            if manifest.items[item.id] != nil, try self.item(item.id) == item { continue }
            changed.append(item)
        }
        guard !changed.isEmpty || !missing.isEmpty else { return }
        var files: [String: Data] = [:]
        for file in missing {
            let key = StoreChange.fileKey(file.item, file.id)
            guard files.updateValue(file.data, forKey: key) == nil else {
                throw RestoreRun.Refused(description: "the backup lists an ambiguous attachment ID")
            }
        }
        try commit(StoreChange(put: changed, addFiles: files))
    }
}
