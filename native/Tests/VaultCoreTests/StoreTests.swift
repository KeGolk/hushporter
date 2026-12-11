import CryptoKit
import Foundation
import Testing
@testable import VaultCore

// P1 and P15 (store-and-items-spec.md section 12, tests 1 to 4). Each attack test also runs the untouched store first,
// so a check that passes only because the store never opens would fail here.

private func tempDir() -> URL {
    let u = FileManager.default.temporaryDirectory.appendingPathComponent("hp-store-\(StoreKeyring.newId())")
    try? FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
    return u
}

private func login(_ title: String, user: String, password: String) -> VaultItem {
    var i = VaultItem(type: .login, title: title, urls: ["https://\(title)/login"])
    i.set(i.field(.username)!.id, Data(user.utf8))
    i.set(i.field(.password)!.id, Data(password.utf8))
    i.history = []
    return i
}

private func seeded() throws -> (URL, MemoryKeySource, [VaultItem]) {
    let dir = tempDir(), keys = MemoryKeySource()
    let s = try ItemStore(dir: dir, keys: keys)
    let items = [login("a.example", user: "ann", password: "fixture-pass-a"), login("b.example", user: "bob", password: "fixture-pass-b")]
    try s.commit(StoreChange(put: items))
    return (dir, keys, items)
}

private func itemFile(_ dir: URL, _ id: String) throws -> URL {
    let names = try FileManager.default.contentsOfDirectory(atPath: dir.appendingPathComponent("items").path)
    return dir.appendingPathComponent("items").appendingPathComponent(names.first { $0.hasPrefix(id + ".") }!)
}

@Test func storeRoundTripsEveryTypeAndAFile() throws {
    let dir = tempDir(), keys = MemoryKeySource()
    var items = ItemType.allCases.map { VaultItem(type: $0, title: "t-\($0.rawValue)") }
    for i in items.indices { for f in items[i].fields where f.isHidden { items[i].set(f.id, Data("fixture-\(f.label)".utf8)) } }
    let bytes = Data((0..<(3 * ItemStore.chunkSize + 17)).map { UInt8($0 % 251) })
    let att = AttachmentRef(id: StoreKeyring.newId(), name: "scan.pdf", size: bytes.count, mediaType: "application/pdf")
    items[0].attachments = [att]
    try ItemStore(dir: dir, keys: keys).commit(StoreChange(put: items, addFiles: [StoreChange.fileKey(items[0].id, att.id): bytes]))

    let again = try ItemStore(dir: dir, keys: keys)
    #expect(again.problems.isEmpty)
    #expect(try again.items().sorted { $0.id < $1.id } == items.sorted { $0.id < $1.id })
    #expect(try again.attachment(item: items[0].id, att.id) == bytes)
    #expect(try again.index().count == items.count)
    #expect(keys.count == 1)
    // Nothing on disk holds a value or a title in the clear.
    for case let u as URL in FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil)! {
        guard let d = try? Data(contentsOf: u) else { continue }
        #expect(d.range(of: Data("fixture-".utf8)) == nil, "\(u.lastPathComponent)")
        #expect(d.range(of: Data("t-login".utf8)) == nil, "\(u.lastPathComponent)")
    }
}

@Test func invalidItemBatchLeavesTheStoreReadyForRetry() throws {
    let (dir, keys, original) = try seeded()
    let store = try ItemStore(dir: dir, keys: keys)
    var edit = original[0]
    edit.title = "edited"
    let step = store.step
    let invalid = [StoreChange(put: [edit, edit]), StoreChange(put: [edit], delete: [edit.id])]
    var durableSteps = 0
    store.afterStep = { _ in durableSteps += 1 }

    for change in invalid {
        #expect(throws: StoreError.conflictingItemChanges) { try store.commit(change) }
        #expect(durableSteps == 0)
        #expect(store.step == step)
        #expect(keys.counter() == step)
        #expect(try store.item(edit.id) == original[0])
    }

    try store.commit(StoreChange(put: [edit]))
    let reopened = try ItemStore(dir: dir, keys: keys)
    #expect(reopened.problems.isEmpty)
    #expect(reopened.step == step + 1)
    #expect(try reopened.item(edit.id) == edit)
    #expect(try reopened.item(original[1].id) == original[1])
}

@Test func untouchedStoreOpensClean() throws {
    let (dir, keys, items) = try seeded()
    let s = try ItemStore(dir: dir, keys: keys)
    #expect(s.problems.isEmpty)
    #expect(try s.item(items[0].id) == items[0])
}

@Test func flippedManifestByteIsCaught() throws {
    let (dir, keys, items) = try seeded()
    let m = dir.appendingPathComponent("manifest.hpm")
    var d = try Data(contentsOf: m)
    d[d.count / 2] ^= 0x01
    try d.write(to: m)
    let s = try ItemStore(dir: dir, keys: keys)
    #expect(s.problems == [.manifestTampered])
    #expect(throws: StoreError.self) { try s.item(items[0].id) }
}

@Test func deletedItemIsCaught() throws {
    let (dir, keys, items) = try seeded()
    try FileManager.default.removeItem(at: try itemFile(dir, items[1].id))
    #expect(try ItemStore(dir: dir, keys: keys).problems == [.missing(items[1].id)])
}

@Test func swappedItemFilesAreCaught() throws {
    let (dir, keys, items) = try seeded()
    let a = try itemFile(dir, items[0].id), b = try itemFile(dir, items[1].id)
    let da = try Data(contentsOf: a), db = try Data(contentsOf: b)
    try db.write(to: a); try da.write(to: b)
    let found = try ItemStore(dir: dir, keys: keys).problems
    #expect(Set(found.map(\.description)) == ["an item was replaced outside Hushporter"])
    #expect(found.count == 2)
}

@Test func rollbackToAnOlderCopyIsCaught() throws {
    let (dir, keys, items) = try seeded()
    let old = tempDir().appendingPathComponent("copy")
    try FileManager.default.copyItem(at: dir, to: old)
    var changed = items[0]
    changed.set(changed.field(.password)!.id, Data("fixture-pass-new".utf8))
    try ItemStore(dir: dir, keys: keys).commit(StoreChange(put: [changed]))
    try FileManager.default.removeItem(at: dir)
    try FileManager.default.copyItem(at: old, to: dir)
    #expect(try ItemStore(dir: dir, keys: keys).problems == [.rolledBack(manifest: 1, expected: 2)])
}

@Test func plantedFileIsSetAsideUnread() throws {
    let (dir, keys, _) = try seeded()
    let planted = dir.appendingPathComponent("items").appendingPathComponent("\(StoreKeyring.newId()).1.hpi")
    try Data("planted".utf8).write(to: planted)
    let s = try ItemStore(dir: dir, keys: keys)
    #expect(s.problems == [.unlisted(1)])
    #expect(!FileManager.default.fileExists(atPath: planted.path))
    try s.acknowledge()
    #expect(try ItemStore(dir: dir, keys: keys).problems.isEmpty)
}

@Test func ciphertextMovedToAnotherPlaceFailsToOpen() throws {
    let ring = StoreKeyring(root: SymmetricKey(size: .bits256), storeId: StoreKeyring.newId())
    let k = SymmetricKey(size: .bits256)
    let a = StoreKeyring.newId(), b = StoreKeyring.newId()
    let body = try StoreKeyring.seal(Data("{}".utf8), k, ring.itemBodyAD(a, 1))
    #expect((try? StoreKeyring.open(body, k, ring.itemBodyAD(a, 1))) != nil)
    #expect((try? StoreKeyring.open(body, k, ring.itemBodyAD(b, 1))) == nil, "body under another id")
    #expect((try? StoreKeyring.open(body, k, ring.itemBodyAD(a, 2))) == nil, "body under another version")
    let wrapped = try ring.wrapKey(k, ad: ring.itemKeyAD(a, 1))
    #expect((try? ring.unwrapKey(wrapped, ad: ring.itemKeyAD(b, 1))) == nil, "wrapped key in another item")
    let other = StoreKeyring(root: SymmetricKey(size: .bits256), storeId: ring.storeId)
    #expect((try? other.unwrapKey(wrapped, ad: ring.itemKeyAD(a, 1))) == nil, "another store's root")
    let chunk = try StoreKeyring.seal(Data("x".utf8), k, ring.chunkAD(a, b, 0, last: false))
    #expect((try? StoreKeyring.open(chunk, k, ring.chunkAD(a, b, 1, last: false))) == nil, "chunk out of order")
    #expect((try? StoreKeyring.open(chunk, k, ring.chunkAD(a, b, 0, last: true))) == nil, "chunk passed off as the last")
}

@Test func truncatedOrReorderedAttachmentIsCaught() throws {
    let dir = tempDir(), keys = MemoryKeySource()
    var item = VaultItem(type: .document, title: "doc")
    let bytes = Data((0..<(2 * ItemStore.chunkSize + 5)).map { UInt8($0 % 7) })
    let att = AttachmentRef(id: StoreKeyring.newId(), name: "f", size: bytes.count, mediaType: "application/octet-stream")
    item.attachments = [att]
    try ItemStore(dir: dir, keys: keys).commit(StoreChange(put: [item], addFiles: [StoreChange.fileKey(item.id, att.id): bytes]))
    let file = dir.appendingPathComponent("files/\(item.id)/\(att.id).hpa")
    let good = try Data(contentsOf: file)
    #expect(try ItemStore(dir: dir, keys: keys).attachment(item: item.id, att.id) == bytes)
    // Same size, last chunk's tag broken: the size check passes, the AEAD does not.
    var bad = good; bad[bad.count - 1] ^= 0xff
    try bad.write(to: file)
    #expect(throws: StoreError.self) { try ItemStore(dir: dir, keys: keys).attachment(item: item.id, att.id) }
    try good.prefix(good.count - 40).write(to: file)
    #expect(try ItemStore(dir: dir, keys: keys).problems == [.replaced(StoreChange.fileKey(item.id, att.id))])
}

@Test(arguments: ["staged", "placed", "manifest staged", "manifest placed", "counted"])
func crashAtAnyStepLeavesOldOrNewState(step: String) throws {
    let (dir, keys, items) = try seeded()
    var changed = items[0]
    changed.set(changed.field(.password)!.id, Data("fixture-pass-new".utf8))
    let added = login("c.example", user: "cy", password: "fixture-pass-c")
    struct Crash: Error {}
    let s = try ItemStore(dir: dir, keys: keys)
    s.afterStep = { if $0 == step { throw Crash() } }
    #expect(throws: Crash.self) { try s.commit(StoreChange(put: [changed, added], delete: [items[1].id])) }

    let after = try ItemStore(dir: dir, keys: keys)
    #expect(after.problems.isEmpty, "\(step): \(after.problems)")
    let now = try after.items().sorted { $0.title < $1.title }
    let old = items.sorted { $0.title < $1.title }
    let new = [changed, added].sorted { $0.title < $1.title }
    #expect(now == old || now == new, "\(step): mixed state")
    #expect(now == (["staged", "placed", "manifest staged"].contains(step) ? old : new), "\(step)")
    // And the store keeps working.
    try after.commit(StoreChange(put: [login("d.example", user: "di", password: "fixture-pass-d")]))
    #expect(try ItemStore(dir: dir, keys: keys).problems.isEmpty)
}

@Test func historyKeepsTheOldValueInsideTheItem() {
    var i = login("h.example", user: "h", password: "fixture-old")
    i.set(i.field(.password)!.id, Data("fixture-new".utf8))
    #expect(i.history.count == 1 && i.history[0].value == Data("fixture-old".utf8))
    #expect(i.field(.password)!.value == Data("fixture-new".utf8))
}

@Test func itemLinkIsAnOptionalFieldOldPoliciesStillDecode() throws {
    var r = KeyRule()
    r.item = ItemLink(item: "aa", field: "bb")
    let back = try JSONDecoder().decode(KeyRule.self, from: try JSONEncoder().encode(r))
    #expect(back.item == ItemLink(item: "aa", field: "bb"))
    #expect(back.source == .keychain)
    // A policy written before P1 has no `item` key.
    var old = try JSONSerialization.jsonObject(with: try JSONEncoder().encode(KeyRule())) as! [String: Any]
    old["item"] = nil
    #expect(try JSONDecoder().decode(KeyRule.self, from: try JSONSerialization.data(withJSONObject: old)).item == nil)
}

@Test func itemIndexIncludesOnlyVisibleUsernames() {
    for kind in FieldKind.allCases where kind.isHidden {
        let item = VaultItem(type: .login, title: "Example", fields: [
            ItemField(label: "Account", kind: kind, value: Data("sample".utf8), purpose: .username),
        ])
        #expect(ItemStore.entry(item).username == nil, "hidden field kind: \(kind.rawValue)")
    }
    let visible = VaultItem(type: .login, title: "Example", fields: [
        ItemField(label: "Username", kind: .text, value: Data("sample".utf8), purpose: .username),
    ])
    #expect(ItemStore.entry(visible).username == "sample")
}

@Test func anOlderSearchIndexIsRebuiltFromItemFields() throws {
    let dir = tempDir(), keys = MemoryKeySource()
    let store = try ItemStore(dir: dir, keys: keys)
    let item = VaultItem(type: .login, title: "Imported", fields: [
        ItemField(label: "Private account", kind: .hidden, value: Data("example".utf8), purpose: .username),
    ])
    try store.commit(StoreChange(put: [item]))

    // Encode the old cache and manifest shapes with this disposable store's keys.
    let ring = StoreKeyring(root: keys.root, storeId: store.manifest.storeId)
    var entry = ItemStore.entry(item)
    entry.username = "example"
    let cached = try JSONEncoder.store.encode([entry])
    try StoreKeyring.seal(cached, ring.index, ring.indexAD(store.step)).write(to: store.indexURL)
    let body = try store.manifest.body()
    var plist = try #require(PropertyListSerialization.propertyList(from: body, format: nil) as? [String: Any])
    plist.removeValue(forKey: "indexExcludesHiddenFields")
    let legacy = try PropertyListSerialization.data(fromPropertyList: plist, format: .binary, options: 0)
    let signed = SignedManifest(manifest: legacy, mac: ring.mac(legacy))
    try ItemStore.encoder.encode(signed).write(to: store.manifestURL)

    let reopened = try ItemStore(dir: dir, keys: keys)
    let oldIndexIsPrivate = try reopened.index().allSatisfy { $0.username == nil }
    #expect(oldIndexIsPrivate)
    try reopened.commit(StoreChange(put: [VaultItem(type: .note, title: "Unrelated")]))
    let final = try ItemStore(dir: dir, keys: keys)
    let entries = try final.index()
    #expect(entries.count == 2)
    #expect(entries.allSatisfy { $0.username == nil })
    #expect(try final.item(item.id) == item)
}

@Test func aCommittedManifestCanRebuildAnOlderIndexAfterInterruption() throws {
    let (dir, keys, original) = try seeded()
    let store = try ItemStore(dir: dir, keys: keys)
    let old = try store.index()
    let ring = StoreKeyring(root: keys.root, storeId: store.manifest.storeId)
    let oldCache = try StoreKeyring.seal(JSONEncoder.store.encode(old), ring.index, ring.indexAD(store.step))
    try oldCache.write(to: store.indexURL)

    var changed = original[0]
    changed.title = "Updated title"
    struct Interrupted: Error {}
    store.afterStep = { if $0 == "manifest placed" { throw Interrupted() } }
    #expect(throws: Interrupted.self) { try store.commit(StoreChange(put: [changed])) }

    let reopened = try ItemStore(dir: dir, keys: keys)
    #expect(reopened.problems.isEmpty)
    #expect(try Data(contentsOf: reopened.indexURL) == oldCache)
    let expected = [changed, original[1]].sorted { $0.id < $1.id }.map(ItemStore.entry)
    #expect(try reopened.index() == expected)
    #expect(try reopened.item(changed.id) == changed)
}
