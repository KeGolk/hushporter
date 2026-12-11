import Foundation

/// 1Password's CSV (its "Export" menu offers CSV beside 1PUX). One row per item with a `Type` column when the export
/// holds more than logins. The header names below follow 1Password 8 and are [verify] against a real export on the
/// owner's Mac; the reader finds columns by name, so extra or reordered ones do not matter.
struct OnePasswordCSVReader: ImportReader {
    var catalogID: String { "onepassword-csv" }
    var format: ImportFormat { .onePasswordCSV }

    func detects(name: String?, head: Data) -> Bool {
        guard let h = ImportDetect.csvHeader(head) else { return false }
        let s = Set(h)
        guard s.isSuperset(of: ["title", "username", "password"]) else { return false }
        // `website` is 1Password's word; with `url` it takes one of its own columns, or the file's name, to say so.
        if s.contains("website") { return true }
        let named = (name ?? "").lowercased().contains("1password")
        return s.contains("url") && (named || s.contains("archived") || (s.contains("otpauth") && s.contains("favorite")))
    }

    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch {
        let rows = try csvRows(data, ctx.limits)
        var b = ImportBatch(format: format, dated: false)
        guard let first = rows.first else { return b }
        guard rows.count - 1 <= ctx.limits.maxItems else { throw ImportError.tooLarge }
        let h = HeaderRow(first)
        for row in rows.dropFirst() {
            let kind = (h.get(row, "type") ?? "login").lowercased()
            var rec = ImportRecord()
            rec.title = h.get(row, "title")
            rec.urls = ImportRecord.split(h.get(row, "website", "url", "urls"), on: ["\n"])
            rec.username = h.get(row, "username"); rec.password = h.get(row, "password")
            rec.totp = h.get(row, "otpauth", "totp", "otp"); rec.notes = h.get(row, "notes")
            rec.tags = ImportRecord.split(h.get(row, "tags"), on: [",", ";"])
            rec.folder = h.get(row, "folder", "vault")
            rec.favourite = ImportRecord.truthy(h.get(row, "favorite", "favourite"))
            rec.archived = ImportRecord.truthy(h.get(row, "archived"))
            switch kind {
            case "login", "password":
                guard rec.password != nil || rec.username != nil else { b.skip("empty row"); continue }
                let (item, dropped) = rec.login(format: format, now: ctx.now)
                if dropped { b.skip("one-time code we cannot read") }
                b.items.append(item)
            case "secure note", "note":
                b.items.append(rec.note(format: format, now: ctx.now))
            // The kind is never copied from the file into a message: a column's text can be anything.
            default: b.skip("1Password item of another kind (use the 1PUX export)")
            }
        }
        return b
    }
}

/// KeePassXC's CSV (Database, Export to CSV): `Group, Title, Username, Password, URL, Notes, TOTP, Icon, Last
/// Modified, Created`. It has change dates, so a dated source in the merger. The recycle bin is left out.
struct KeePassXCCSVReader: ImportReader {
    var catalogID: String { "keepassxc-csv" }
    var format: ImportFormat { .keepassxcCSV }

    func detects(name: String?, head: Data) -> Bool {
        guard let h = ImportDetect.csvHeader(head) else { return false }
        return Set(h).isSuperset(of: ["group", "title", "username", "password", "url", "notes"])
    }

    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch {
        let rows = try csvRows(data, ctx.limits)
        var b = ImportBatch(format: format, dated: true)
        guard let first = rows.first else { return b }
        guard rows.count - 1 <= ctx.limits.maxItems else { throw ImportError.tooLarge }
        let h = HeaderRow(first)
        for row in rows.dropFirst() {
            let group = h.get(row, "group") ?? ""
            let path = group.split(separator: "/").map(String.init)
            if path.prefix(2).contains("Recycle Bin") { b.skip("in KeePassXC's recycle bin"); continue }
            guard h.get(row, "password") != nil || h.get(row, "username") != nil else { b.skip("empty row"); continue }
            var rec = ImportRecord()
            rec.title = h.get(row, "title"); rec.urls = h.get(row, "url").map { [$0] } ?? []
            rec.username = h.get(row, "username"); rec.password = h.get(row, "password")
            rec.notes = h.get(row, "notes"); rec.totp = h.get(row, "totp")
            // The group path is the folder; the database's own top level ("Root") is not worth a tag.
            rec.folder = path.first == "Root" && path.count > 1 ? path.dropFirst().joined(separator: "/") : (path == ["Root"] ? nil : group)
            rec.created = ImportRecord.iso(h.get(row, "created"))
            rec.changed = ImportRecord.iso(h.get(row, "last modified"))
            let (item, dropped) = rec.login(format: format, now: ctx.now)
            if dropped { b.skip("one-time code we cannot read") }
            b.items.append(item)
        }
        return b
    }
}
