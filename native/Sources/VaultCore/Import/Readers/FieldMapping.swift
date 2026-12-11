import Foundation

/// The shared field-mapping layer: what every reader that has no item model of its own fills in, and the one place
/// that turns it into a `VaultItem` (title, url or host, username, password, one-time code, notes, custom fields, and
/// the choice of which custom fields are secrets). A reader finds the pieces in its own format; this decides how they
/// are stored, so a new format is one small reader and never a new way to store a password.
struct ImportRecord {
    var title: String?
    /// The first one is the item's main address; all of them are kept.
    var urls: [String] = []
    var username: String?
    var password: String?
    /// An `otpauth://` URI or a bare base32 secret.
    var totp: String?
    var notes: String?
    var custom: [Custom] = []
    var folder: String?
    var tags: [String] = []
    var favourite = false
    var archived = false
    var created: Date?
    var changed: Date?
    var sourceId: String?

    /// A field the format has no typed place for. `concealed` is the source's own word that it is a secret.
    struct Custom {
        var label: String
        var value: String
        var concealed = false
    }

    /// The login, and whether a one-time code was given that we could not read (the caller counts it, the item stays).
    func login(format: ImportFormat, now: Date) -> (item: VaultItem, droppedCode: Bool) {
        var item = ImportParse.login(title: title, url: urls.first, username: username, password: password, otp: totp,
                                     notes: notes, format: format, sourceId: sourceId, created: created, changed: changed, now: now)
        if urls.count > 1 { item.urls = urls.map(ImportURL.stored) }
        decorate(&item)
        let dropped = !(totp ?? "").isEmpty && item.field(.otp)?.value.isEmpty != false
        return (item, dropped)
    }

    /// A secure note: a title and its text.
    func note(format: ImportFormat, now: Date) -> VaultItem {
        var item = VaultItem(type: .note, title: title.flatMap { $0.isEmpty ? nil : $0 } ?? "Note", now: created ?? now)
        item.put(.notes, notes)
        item.history = []
        item.changed = changed ?? created ?? now
        item.source = ItemSource(app: format.app, kind: format.rawValue, sourceId: sourceId, importedAt: now)
        decorate(&item)
        return item
    }

    private func decorate(_ item: inout VaultItem) {
        item.tags = ([folder].compactMap { $0 } + tags).filter { !$0.isEmpty }
        item.favourite = favourite
        item.archived = archived
        for c in custom where !c.value.isEmpty {
            item.fields.append(ItemField(label: c.label.isEmpty ? "Field" : c.label, kind: Self.kind(label: c.label, value: c.value, concealed: c.concealed),
                                         value: Data(c.value.utf8)))
        }
    }

    // MARK: key-like fields

    /// Words in a field's name that mark it as a secret.
    private static let secretWords: Set<String> = ["password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "apikey", "api", "key",
                                                   "keys", "credential", "credentials", "pin", "private", "seed", "recovery", "cvv", "cvc",
                                                   "otp", "totp", "code", "auth", "bearer"]

    /// Hidden when the source says so, when the name says secret, or when the value has a provider's key shape (so the
    /// review can offer it to agents); long or multi-line text stays visible text, never a one-line field.
    static func kind(label: String, value: String, concealed: Bool) -> FieldKind {
        if concealed { return .hidden }
        let words = label.lowercased().split { !$0.isLetter && !$0.isNumber }.map(String.init)
        if words.contains(where: secretWords.contains) || ImportReview.provider(of: Data(value.utf8)) != nil { return .hidden }
        return value.contains("\n") ? .multiline : .text
    }

    // MARK: small parsers the readers share

    /// `true`, `1`, `yes` and `y`, in any case.
    static func truthy(_ s: String?) -> Bool { ["true", "1", "yes", "y"].contains((s ?? "").trimmingCharacters(in: .whitespaces).lowercased()) }

    static func iso(_ s: String?) -> Date? {
        guard let s = s?.trimmingCharacters(in: .whitespaces), !s.isEmpty else { return nil }
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: s)
    }

    static func split(_ s: String?, on seps: Set<Character>) -> [String] {
        (s ?? "").split(whereSeparator: seps.contains).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
}

/// A CSV with a header row we know, read by column name: the lookup the named-column readers share.
struct HeaderRow {
    let index: [String: Int]
    init(_ header: [String]) {
        var m: [String: Int] = [:]
        for (i, h) in header.enumerated() {
            let k = h.trimmingCharacters(in: .whitespaces).lowercased()
            if m[k] == nil { m[k] = i }
        }
        index = m
    }
    /// The first non-empty cell among the names.
    func get(_ row: [String], _ names: String...) -> String? {
        for n in names { if let i = index[n], i < row.count, !row[i].isEmpty { return row[i] } }
        return nil
    }
    func has(_ name: String) -> Bool { index[name] != nil }
}
