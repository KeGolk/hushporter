import Foundation

// The four readers that were the I1 parsers, moved here with their bodies unchanged: what each reads and what it
// leaves out is what it was. The registry in `ImportReader.swift` is the only way in.

struct AppleCSVReader: ImportReader {
    var catalogID: String { "apple-csv" }
    var format: ImportFormat { .appleCSV }
    func detects(name: String?, head: Data) -> Bool {
        // Apple's export has been seen with and without the OTPAuth column.
        let sig = ["title", "url", "username", "password", "notes", "otpauth"]
        guard let names = ImportDetect.csvHeader(head) else { return false }
        return names == sig || names == Array(sig.dropLast())
    }
    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch { try Self.parse(data, ctx.limits, ctx.now) }

    // MARK: Apple Passwords and Safari: Title,URL,Username,Password,Notes,OTPAuth (no dates)

    static func parse(_ d: Data, _ l: ImportLimits, _ now: Date) throws -> ImportBatch {
        var b = ImportBatch(format: .appleCSV, dated: false)
        for r in try CSV.records(d, limits: l) {
            guard r["password"] != nil || r["username"] != nil else { b.skip("empty row"); continue }
            b.items.append(ImportParse.login(title: r["title"], url: r["url"], username: r["username"], password: r["password"],
                                             otp: r["otpauth"], notes: r["notes"], format: .appleCSV, now: now))
        }
        return b
    }
}

struct ChromeCSVReader: ImportReader {
    var catalogID: String { "chrome-csv" }
    var format: ImportFormat { .chromeCSV }
    func detects(name: String?, head: Data) -> Bool {
        // Chrome's export has been seen with and without `note`.
        let sig = ["name", "url", "username", "password", "note"]
        guard let names = ImportDetect.csvHeader(head) else { return false }
        return names == sig || names == Array(sig.dropLast())
    }
    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch { try Self.parse(data, ctx.limits, ctx.now) }

    // MARK: Chrome and other Chromium browsers: name,url,username,password[,note] (no dates)

    static func parse(_ d: Data, _ l: ImportLimits, _ now: Date) throws -> ImportBatch {
        var b = ImportBatch(format: .chromeCSV, dated: false)
        for r in try CSV.records(d, limits: l) {
            guard r["password"] != nil else { b.skip("no password"); continue }
            // Chrome writes the host as `name`; the merger and the list use the host either way.
            b.items.append(ImportParse.login(title: nil, url: r["url"], username: r["username"], password: r["password"], otp: nil,
                                             notes: r["note"], format: .chromeCSV, now: now))
        }
        return b
    }
}

struct FirefoxCSVReader: ImportReader {
    var catalogID: String { "firefox-csv" }
    var format: ImportFormat { .firefoxCSV }
    func detects(name: String?, head: Data) -> Bool {
        ImportDetect.csvHeader(head) == ["url", "username", "password", "httprealm", "formactionorigin", "guid", "timecreated", "timelastused", "timepasswordchanged"]
    }
    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch { try Self.parse(data, ctx.limits, ctx.now) }

    // MARK: Firefox: url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged

    static func parse(_ d: Data, _ l: ImportLimits, _ now: Date) throws -> ImportBatch {
        var b = ImportBatch(format: .firefoxCSV, dated: true)
        func ms(_ s: String?) -> Date? { s.flatMap(Double.init).map { Date(timeIntervalSince1970: $0 / 1000) } }
        for r in try CSV.records(d, limits: l) {
            guard let url = r["url"], r["password"] != nil else { b.skip("no password"); continue }
            if url.hasPrefix("chrome://") { b.skip("Firefox's own logins"); continue }
            b.items.append(ImportParse.login(title: nil, url: url, username: r["username"], password: r["password"], otp: nil, notes: nil,
                                             format: .firefoxCSV, sourceId: r["guid"], created: ms(r["timecreated"]),
                                             changed: ms(r["timepasswordchanged"]), now: now))
        }
        return b
    }
}

struct BitwardenCSVReader: ImportReader {
    var catalogID: String { "bitwarden-csv" }
    var format: ImportFormat { .bitwardenCSV }
    func detects(name: String?, head: Data) -> Bool {
        ImportDetect.csvHeader(head) == ["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"]
    }
    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch { try Self.parse(data, ctx.limits, ctx.now) }

    // MARK: Bitwarden CSV: folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp

    static func parse(_ d: Data, _ l: ImportLimits, _ now: Date) throws -> ImportBatch {
        var b = ImportBatch(format: .bitwardenCSV, dated: false)
        for r in try CSV.records(d, limits: l) {
            switch r["type"] ?? "" {
            case "login":
                var item = ImportParse.login(title: r["name"], url: r["login_uri"]?.split(separator: ",").first.map(String.init),
                                             username: r["login_username"], password: r["login_password"], otp: r["login_totp"],
                                             notes: r["notes"], format: .bitwardenCSV, now: now)
                item.urls = (r["login_uri"] ?? "").split(separator: ",").map { ImportURL.stored(String($0)) }
                ImportParse.finish(&item, folder: r["folder"], favourite: r["favorite"] == "1")
                b.items.append(item)
            case "note":
                var item = VaultItem(type: .note, title: r["name"] ?? "Note", now: now)
                if let n = r["notes"], let f = item.field(.notes) { item.set(f.id, Data(n.utf8), now: now) }
                item.history = []
                item.source = ItemSource(app: "Bitwarden", kind: ImportFormat.bitwardenCSV.rawValue, importedAt: now)
                ImportParse.finish(&item, folder: r["folder"], favourite: r["favorite"] == "1")
                b.items.append(item)
            // The kind is written from a closed list, never from the file: a column's text can be anything.
            default: b.skip("Bitwarden \(["card", "identity"].contains(r["type"] ?? "") ? r["type"]! : "other") item (only in its JSON export)")
            }
        }
        try ImportParse.checkCount(b.items.count, l)
        return b
    }
}
