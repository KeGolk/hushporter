import Foundation

/// Proton Pass's unencrypted JSON export (Settings, Export, JSON; the PGP-encrypted export is a different file and is
/// not read): `{"version", "userId", "encrypted": false, "vaults": {"<id>": {"name", "items": [...]}}}`. Each item has
/// `data.metadata` (name, note), `data.type` (login, note, creditCard, alias, identity, ...), `data.content`, and
/// `data.extraFields`. The layout follows Proton's published format and is [verify] against a real export on the
/// owner's Mac. Logins, notes and cards are read; aliases are email addresses, not logins, and are counted and left out.
struct ProtonPassReader: ImportReader {
    var catalogID: String { "proton-pass-json" }
    var format: ImportFormat { .protonPassJSON }

    func detects(name: String?, head: Data) -> Bool {
        // Lossy on purpose: a 4 KB cut can fall inside a multi-byte letter, and that must not hide the file.
        let s = String(decoding: head.prefix(4096), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return s.hasPrefix("{") && s.contains("\"vaults\"") && !ImportDetect.markedEncrypted(s)
    }

    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch {
        var b = ImportBatch(format: format, dated: true)
        guard JSONDepth.within(data, ctx.limits.maxJSONDepth) else { throw ImportError.unreadable("nested too deeply") }
        let root: Proton.Export
        do { root = try JSONDecoder().decode(Proton.Export.self, from: data) }
        catch { throw ImportError.unreadable("not a Proton Pass export" + JSONWhere.describe(error, in: data)) }
        if root.encrypted == true { throw ImportError.unreadable("encrypted export; export again as JSON") }
        try ImportParse.checkCount(root.vaults.values.reduce(0) { $0 + $1.items.count }, ctx.limits)
        for key in root.vaults.keys.sorted() {
            let vault = root.vaults[key]!
            for it in vault.items {
                if it.state == 2 { b.skip("in Proton Pass's trash"); continue }
                guard let d = it.data else { b.skip("Proton Pass item with no data"); continue }
                var rec = ImportRecord()
                rec.title = d.metadata?.name; rec.notes = d.metadata?.note
                rec.folder = vault.name; rec.favourite = it.pinned ?? false
                rec.sourceId = it.itemId ?? d.metadata?.itemUuid
                rec.created = it.createTime.map { Date(timeIntervalSince1970: $0) }
                rec.changed = it.modifyTime.map { Date(timeIntervalSince1970: $0) }
                for f in d.extraFields ?? [] {
                    let v = f.data?.content ?? f.data?.totpUri ?? ""
                    if v.isEmpty { continue }
                    if f.type == "totp", rec.totp == nil { rec.totp = v; continue }
                    rec.custom.append(.init(label: f.fieldName ?? "Field", value: v, concealed: f.type == "hidden" || f.type == "totp"))
                }
                let c = d.content
                switch d.type {
                case "login":
                    let user = c?.itemUsername.flatMap { $0.isEmpty ? nil : $0 }, email = c?.itemEmail.flatMap { $0.isEmpty ? nil : $0 }
                    rec.username = user ?? email
                    if let user, let email, user != email { rec.custom.insert(.init(label: "Email", value: email), at: 0) }
                    rec.password = c?.password
                    rec.urls = c?.urls ?? []
                    if let t = c?.totpUri, !t.isEmpty {
                        if rec.totp == nil { rec.totp = t } else { rec.custom.append(.init(label: "Another one-time code", value: t, concealed: true)) }
                    }
                    let (item, dropped) = rec.login(format: format, now: ctx.now)
                    // Proton keeps passkeys apart from the export's logins: they are counted, not stored.
                    if !(c?.passkeys ?? []).isEmpty { b.skip("Proton Pass passkeys (not kept)") }
                    if dropped { b.skip("one-time code we cannot read") }
                    b.items.append(item)
                case "note":
                    b.items.append(rec.note(format: format, now: ctx.now))
                case "creditCard":
                    b.items.append(card(rec, c, ctx.now))
                case "alias":
                    b.skip("Proton Pass aliases (email addresses, not logins)")
                default:
                    b.skip("Proton Pass item of another kind")
                }
            }
        }
        return b
    }

    private func card(_ rec: ImportRecord, _ c: Proton.Content?, _ now: Date) -> VaultItem {
        var item = VaultItem(type: .card, title: rec.title.flatMap { $0.isEmpty ? nil : $0 } ?? "Card", now: rec.created ?? now)
        item.changed = rec.changed ?? item.created
        item.put(.holder, c?.cardholderName); item.put(.number, c?.number); item.put(.code, c?.verificationNumber)
        item.put(.pin, c?.pin); item.put(.notes, rec.notes)
        // Proton writes the expiry as `YYYY-MM`; the store keeps `MM/YYYY`, as the Bitwarden reader does.
        if let e = c?.expirationDate, e.count == 7, e.dropFirst(4).first == "-" { item.put(.expiry, "\(e.suffix(2))/\(e.prefix(4))") }
        item.tags = [rec.folder].compactMap { $0 }.filter { !$0.isEmpty }
        item.favourite = rec.favourite
        item.source = ItemSource(app: format.app, kind: format.rawValue, sourceId: rec.sourceId, importedAt: now)
        return item
    }
}

/// Proton Pass's JSON, only the parts we read. Unknown keys are ignored.
enum Proton {
    struct Export: Decodable { var encrypted: Bool?; var vaults: [String: Vault] }
    struct Vault: Decodable { var name: String?; var items: [Item] }
    struct Item: Decodable {
        var itemId: String?; var data: ItemData?; var state: Int?; var pinned: Bool?; var createTime: Double?; var modifyTime: Double?
    }
    struct ItemData: Decodable { var metadata: Metadata?; var extraFields: [Extra]?; var type: String?; var content: Content? }
    struct Metadata: Decodable { var name: String?; var note: String?; var itemUuid: String? }
    struct Extra: Decodable { var fieldName: String?; var type: String?; var data: ExtraData? }
    struct ExtraData: Decodable { var content: String?; var totpUri: String? }
    /// Any element: a passkey is counted, never read.
    struct Anything: Decodable {}
    struct Content: Decodable {
        var itemEmail: String?; var itemUsername: String?; var password: String?; var urls: [String]?; var totpUri: String?
        var passkeys: [Anything]?
        var cardholderName: String?; var number: String?; var verificationNumber: String?
        var expirationDate: String?; var pin: String?
    }
}
