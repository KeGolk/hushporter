import Foundation

/// The way into the readers (`Readers/`, one per format, found through `ImportReaders`) and the pieces they share.
/// Field values pass through `String` here because CSV and JSON decoding produce strings; the helper process this runs
/// in exits after one file, which is what keeps those copies short-lived (spec section 6).
public enum ImportParse {
    public static func parse(_ data: Data, as format: ImportFormat, mapping: [String: ImportColumn]? = nil,
                             limits: ImportLimits = ImportLimits(), now: Date = Date()) throws -> ImportBatch {
        guard data.count <= limits.maxBytes else { throw ImportError.tooLarge }
        guard let reader = ImportReaders.reader(for: format) else {
            throw ImportError.unreadable("browser databases are read with Chromium.rows and Chromium.batch")
        }
        do { return try reader.read(data, ReadContext(limits: limits, now: now, mapping: mapping)) }
        // Whatever went wrong inside a reader, the message names the source and, where it knows, a line and column.
        catch ImportError.unreadable(let why) { throw ImportError.unreadable("\(format.app) file: \(why)") }
    }

    // MARK: building items

    /// A login from the common pieces; empty parts are left empty, and a row with nothing usable is skipped by the caller.
    static func login(title: String?, url: String?, username: String?, password: String?, otp: String?, notes: String?,
                      format: ImportFormat, sourceId: String? = nil, created: Date? = nil, changed: Date? = nil, now: Date) -> VaultItem {
        let host = url.flatMap(ImportURL.key)
        let name = title.flatMap { $0.isEmpty ? nil : $0 } ?? host ?? "Login"
        var item = VaultItem(type: .login, title: name, urls: url.map { [ImportURL.stored($0)] } ?? [], now: created ?? now)
        func put(_ p: FieldPurpose, _ v: String?) { if let v, !v.isEmpty, let f = item.field(p) { item.set(f.id, Data(v.utf8), now: created ?? now) } }
        put(.username, username); put(.password, password); put(.notes, notes)
        put(.otp, otp.flatMap { OTP.uri($0, label: name) })
        item.history = []
        item.changed = changed ?? created ?? now
        item.source = ItemSource(app: format.app, kind: format.rawValue, sourceId: sourceId, importedAt: now)
        return item
    }

    static func checkCount(_ n: Int, _ limits: ImportLimits) throws { if n > limits.maxItems { throw ImportError.tooLarge } }

    static func finish(_ item: inout VaultItem, folder: String?, favourite: Bool) {
        if let folder, !folder.isEmpty { item.tags = [folder] }
        item.favourite = favourite
    }
}

extension ImportDetect {
    /// A JSON head that says `"encrypted": true`.
    static func markedEncrypted(_ head: String) -> Bool {
        head.range(of: #""encrypted"\s*:\s*true"#, options: .regularExpression) != nil
    }
}

/// Targets for a generic CSV column, with guesses from header names in the languages we meet first.
public enum ImportColumn: String, Codable, Sendable, CaseIterable {
    case title, url, username, password, otp, notes, folder, tags, skip

    static let names: [ImportColumn: [String]] = [
        .title: ["title", "name", "naziv", "ime", "titel", "titre", "nom", "título", "nombre", "item", "entry", "account name",
                 "label", "site name", "service"],
        .url: ["url", "uri", "website", "site", "web site", "login_uri", "adresa", "sajt", "webseite", "site web", "sitio web",
               "login url", "web address", "address", "link", "domain", "hostname", "host", "origin", "start url"],
        .username: ["username", "user", "login", "email", "e-mail", "korisnik", "korisničko ime", "benutzername", "benutzer",
                    "identifiant", "nom d'utilisateur", "usuario", "nombre de usuario", "user name", "login name", "login_username",
                    "user id", "userid", "email address", "e-mail address", "login email"],
        .password: ["password", "pass", "lozinka", "šifra", "passwort", "kennwort", "mot de passe", "contraseña", "clave",
                    "login_password", "passwd", "pwd", "passphrase", "secret", "login password", "sifra"],
        .otp: ["otp", "totp", "otpauth", "2fa", "one-time code", "authenticator", "login_totp", "one-time password", "totp secret",
               "totp seed", "2fa secret", "mfa", "otp secret", "totp uri", "otpauth uri"],
        .notes: ["notes", "note", "comments", "beleške", "napomena", "notizen", "bemerkung", "remarques", "notas", "comment",
                 "memo", "description", "extra", "additional info", "details", "remarks"],
        .folder: ["folder", "group", "fascikla", "grupa", "ordner", "gruppe", "dossier", "carpeta", "category", "vault",
                  "collection", "grouping"],
        .tags: ["tags", "labels", "oznake", "schlagwörter", "étiquettes", "etiquetas", "tag", "keywords"],
    ]

    /// A header name with nothing but letters and digits left, so `User Name`, `user_name` and `USER-NAME` are one word.
    static func canon(_ s: String) -> String {
        String(s.lowercased().unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) }.map(Character.init))
    }

    private static let canonNames: [(ImportColumn, Set<String>)] = ImportColumn.allCases.compactMap { c in
        names[c].map { (c, Set($0.map(canon))) }
    }

    /// A mapping from the header row alone, or nil when no column looks like passwords. Reads only the first line.
    public static func autoMap(_ data: Data) -> [String: ImportColumn]? {
        let line = data.prefix(8192).split(separator: 0x0A, maxSplits: 1, omittingEmptySubsequences: false).first ?? Data()
        guard let header = try? CSV.parse(Data(line), maxRows: 1).first else { return nil }
        let m = Dictionary(header.map { ($0, guess($0)) }.filter { $0.1 != .skip }, uniquingKeysWith: { a, _ in a })
        return m.values.contains(.password) ? m : nil
    }

    public static func guess(_ header: String) -> ImportColumn {
        let h = header.trimmingCharacters(in: .whitespaces).lowercased()
        if let exact = names.first(where: { $0.value.contains(h) })?.key { return exact }
        let c = canon(h)
        guard !c.isEmpty else { return .skip }
        return canonNames.first { $0.1.contains(c) }?.0 ?? .skip
    }

    /// What the review panel calls a target.
    public var label: String {
        switch self {
        case .title: "title"
        case .url: "website"
        case .username: "username"
        case .password: "password"
        case .otp: "one-time code"
        case .notes: "notes"
        case .folder: "folder"
        case .tags: "tags"
        case .skip: "left out"
        }
    }
}

extension VaultItem {
    mutating func put(_ p: FieldPurpose, _ v: String?) {
        guard let v, !v.isEmpty, let i = fields.firstIndex(where: { $0.purpose == p }) else { return }
        fields[i].value = Data(v.utf8)
    }
}

/// Refuses JSON nested deeper than the limit before any decoder sees it (a cheap scan, strings skipped).
enum JSONDepth {
    static func within(_ d: Data, _ max: Int) -> Bool {
        var depth = 0, inString = false, escaped = false
        for b in d {
            if inString {
                if escaped { escaped = false } else if b == 0x5C { escaped = true } else if b == 0x22 { inString = false }
                continue
            }
            switch b {
            case 0x22: inString = true
            case 0x7B, 0x5B: depth += 1; if depth > max { return false }
            case 0x7D, 0x5D: depth -= 1
            default: break
            }
        }
        return true
    }
}
