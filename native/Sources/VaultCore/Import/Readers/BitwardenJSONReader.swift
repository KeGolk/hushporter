import Foundation

/// Bitwarden's unencrypted JSON export, moved here with its body unchanged. The encrypted "password protected" form
/// is opened by `BitwardenEncrypted` first and arrives here as this same JSON.
struct BitwardenJSONReader: ImportReader {
    var catalogID: String { "bitwarden-json" }
    var format: ImportFormat { .bitwardenJSON }
    /// The catalog's rule (import spec 15.2): `"encrypted": false` is written, and the first item's `type` is a number.
    /// Enpass and Psono hold "items" as well, with a text `type` or none, and are not Bitwarden.
    func detects(name: String?, head: Data) -> Bool {
        guard let s = String(data: head.prefix(4096), encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) else { return false }
        guard s.hasPrefix("{"), s.contains("\"items\""), !ImportDetect.markedEncrypted(s),
              s.range(of: #""encrypted"\s*:\s*false"#, options: .regularExpression) != nil,
              let items = s.range(of: "\"items\"") else { return false }
        var rest = s[items.upperBound...].drop { $0.isWhitespace || $0 == ":" }
        guard rest.first == "[" else { return false }
        rest = rest.dropFirst().drop { $0.isWhitespace }
        if rest.first == "]" { return true }
        guard rest.first == "{", let t = rest.range(of: "\"type\"") else { return false }
        return rest[t.upperBound...].drop(while: { $0.isWhitespace || $0 == ":" }).first?.isNumber == true
    }
    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch { try Self.parse(data, ctx.limits, ctx.now) }

    // MARK: Bitwarden JSON (not encrypted): folders[], items[] with type 1 login, 2 note, 3 card, 4 identity, 5 SSH key

    static func parse(_ d: Data, _ l: ImportLimits, _ now: Date) throws -> ImportBatch {
        var b = ImportBatch(format: .bitwardenJSON, dated: true)
        guard JSONDepth.within(d, l.maxJSONDepth) else { throw ImportError.unreadable("nested too deeply") }
        let root: BW.Export
        do { root = try JSONDecoder.bitwarden.decode(BW.Export.self, from: d) } catch { throw ImportError.unreadable("not a Bitwarden export" + JSONWhere.describe(error, in: d)) }
        if root.encrypted == true { throw ImportError.unreadable("encrypted export; open it with its password") }
        try ImportParse.checkCount(root.items.count, l)
        let folders = Dictionary((root.folders ?? []).map { ($0.id, $0.name) }, uniquingKeysWith: { a, _ in a })
        for it in root.items {
            if it.deletedDate != nil { b.skip("in Bitwarden's trash"); continue }
            var item: VaultItem
            switch it.type {
            case 1:
                let lg = it.login
                item = ImportParse.login(title: it.name, url: lg?.uris?.first?.uri, username: lg?.username, password: lg?.password,
                                         otp: lg?.totp, notes: it.notes, format: .bitwardenJSON, sourceId: it.id,
                                         created: it.creationDate, changed: it.revisionDate, now: now)
                item.urls = (lg?.uris ?? []).compactMap(\.uri).map(ImportURL.stored)
                for p in lg?.fido2Credentials ?? [] {
                    // Stored as the source gave it, not usable until P3 (spec section 3).
                    let raw = (try? JSONEncoder().encode(p)) ?? Data()
                    item.fields.append(ItemField(label: "Passkey (stored, not usable yet)", kind: .passkey, value: raw))
                }
                for h in it.passwordHistory ?? [] {
                    guard let pw = h.password, let f = item.field(.password) else { continue }
                    item.history.append(FieldVersion(field: f.id, value: Data(pw.utf8), until: h.lastUsedDate ?? item.changed))
                }
            case 2:
                item = typed(.note, it, now)
                if let n = it.notes, let f = item.field(.notes) { item.fields[item.fields.firstIndex(where: { $0.id == f.id })!].value = Data(n.utf8) }
            case 3:
                item = typed(.card, it, now)
                let c = it.card
                item.put(.holder, c?.cardholderName); item.put(.number, c?.number); item.put(.code, c?.code)
                if let m = c?.expMonth, let y = c?.expYear { item.put(.expiry, "\(m.count == 1 ? "0" + m : m)/\(y)") }
                if let brand = c?.brand, let i = item.fields.firstIndex(where: { $0.label == "Brand" }) { item.fields[i].value = Data(brand.utf8) }
            case 4:
                item = typed(.identity, it, now)
                let id = it.identity
                for (label, v) in [("First name", id?.firstName), ("Last name", id?.lastName), ("Email", id?.email),
                                   ("Phone", id?.phone), ("Company", id?.company),
                                   ("Address", [id?.address1, id?.address2, id?.city, id?.postalCode, id?.country].compactMap { $0 }.joined(separator: "\n"))] {
                    if let v, !v.isEmpty, let i = item.fields.firstIndex(where: { $0.label == label }) { item.fields[i].value = Data(v.utf8) }
                }
                for (label, v) in [("Passport", id?.passportNumber), ("Licence", id?.licenseNumber), ("National ID", id?.ssn)] {
                    if let v, !v.isEmpty { item.fields.append(ItemField(label: label, kind: .hidden, value: Data(v.utf8), purpose: .documentNumber)) }
                }
            case 5:
                item = typed(.sshKey, it, now)
                item.put(.privateKey, it.sshKey?.privateKey); item.put(.publicKey, it.sshKey?.publicKey)
                if let fp = it.sshKey?.keyFingerprint, let i = item.fields.firstIndex(where: { $0.label == "Fingerprint" }) { item.fields[i].value = Data(fp.utf8) }
            default: b.skip("Bitwarden item of type \(it.type)"); continue
            }
            if it.type != 2, let n = it.notes, it.type != 1, let i = item.fields.firstIndex(where: { $0.purpose == .notes }) { item.fields[i].value = Data(n.utf8) }
            for f in it.fields ?? [] {
                switch f.type {
                case 0, 1, 2:
                    item.fields.append(ItemField(label: f.name ?? "Field", kind: f.type == 1 ? .hidden : .text, value: Data((f.value ?? "").utf8)))
                default: b.skip("linked custom field")
                }
            }
            ImportParse.finish(&item, folder: it.folderId.flatMap { folders[$0] }, favourite: it.favorite ?? false)
            b.items.append(item)
        }
        return b
    }

    static func typed(_ type: ItemType, _ it: BW.Item, _ now: Date) -> VaultItem {
        var item = VaultItem(type: type, title: it.name ?? type.rawValue, now: it.creationDate ?? now)
        item.changed = it.revisionDate ?? item.created
        item.source = ItemSource(app: "Bitwarden", kind: ImportFormat.bitwardenJSON.rawValue, sourceId: it.id, importedAt: now)
        return item
    }
}

/// Bitwarden's JSON export, only the parts we read. Unknown keys are ignored.
enum BW {
    struct Export: Decodable { var encrypted: Bool?; var folders: [Folder]?; var items: [Item] }
    struct Folder: Decodable { var id: String; var name: String }
    struct Item: Decodable {
        var id: String?; var type: Int; var name: String?; var notes: String?; var favorite: Bool?; var folderId: String?
        var fields: [Field]?; var passwordHistory: [History]?; var creationDate: Date?; var revisionDate: Date?; var deletedDate: Date?
        var login: Login?; var card: Card?; var identity: Identity?; var sshKey: SSH?
    }
    struct Field: Decodable { var name: String?; var value: String?; var type: Int }
    struct History: Decodable { var password: String?; var lastUsedDate: Date? }
    struct Login: Decodable { var uris: [URI]?; var username: String?; var password: String?; var totp: String?; var fido2Credentials: [Passkey]? }
    struct URI: Decodable { var uri: String? }
    struct Passkey: Codable { var credentialId: String?; var rpId: String?; var userName: String?; var keyValue: String?; var counter: String?; var creationDate: String? }
    struct Card: Decodable { var cardholderName: String?; var brand: String?; var number: String?; var expMonth: String?; var expYear: String?; var code: String? }
    struct Identity: Decodable {
        var firstName: String?; var lastName: String?; var email: String?; var phone: String?; var company: String?
        var address1: String?; var address2: String?; var city: String?; var postalCode: String?; var country: String?
        var passportNumber: String?; var licenseNumber: String?; var ssn: String?
    }
    struct SSH: Decodable { var privateKey: String?; var publicKey: String?; var keyFingerprint: String? }
}

extension JSONDecoder {
    /// Bitwarden writes ISO 8601 with fractional seconds.
    static var bitwarden: JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { dec in
            let s = try dec.singleValueContainer().decode(String.self)
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = f.date(from: s) { return date }
            f.formatOptions = [.withInternetDateTime]
            if let date = f.date(from: s) { return date }
            throw DecodingError.dataCorrupted(.init(codingPath: dec.codingPath, debugDescription: "date"))
        }
        return d
    }
}

/// Where a JSON decode failed, as a line and a column. A decoder's own message can quote the value, so this reads only
/// the byte offset of a syntax error and turns it into a position; type errors name no position.
enum JSONWhere {
    static func describe(_ error: Error, in data: Data) -> String {
        guard case DecodingError.dataCorrupted(let ctx) = error,
              let offset = (ctx.underlyingError as NSError?)?.userInfo["NSJSONSerializationErrorIndex"] as? Int,
              offset >= 0, offset <= data.count else { return "" }
        var line = 1, start = 0
        for (i, b) in data.prefix(offset).enumerated() where b == 0x0A { line += 1; start = i + 1 }
        return ", line \(line), column \(offset - start + 1)"
    }
}
