import Foundation

/// 1Password's 1PUX export (import spec section 2.4): a ZIP holding `export.data` (JSON: accounts, vaults, items)
/// and `files/` (attachments named `<documentId>__<name>` or `<documentId>___<name>`). The field layout below follows
/// 1Password's format page; the category numbers and per-category field ids are [verify] against a test export on
/// Ivan's Mac, so anything not recognised is kept as a custom field of its kind, never dropped silently.
struct OnePUXReader: ImportReader {
    var catalogID: String { "onepux" }
    var format: ImportFormat { .onePUX }
    func detects(name: String?, head: Data) -> Bool {
        head.starts(with: [0x50, 0x4B, 0x03, 0x04]) && (try? ZipArchive(head))?.entry("export.data") != nil
    }
    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch { try OnePUX.parse(data, ctx.limits, ctx.now) }
}

enum OnePUX {
    static func parse(_ data: Data, _ limits: ImportLimits, _ now: Date) throws -> ImportBatch {
        let zip = try ZipArchive(data)
        guard let e = zip.entry("export.data") else { throw ImportError.unreadable("no export.data in the 1PUX file") }
        let json = try zip.read(e)
        guard JSONDepth.within(json, limits.maxJSONDepth) else { throw ImportError.unreadable("nested too deeply") }
        let root: Export
        do { root = try JSONDecoder().decode(Export.self, from: json) } catch { throw ImportError.unreadable("not a 1PUX export" + JSONWhere.describe(error, in: json)) }
        var files: [String: ZipArchive.Entry] = [:]
        for f in zip.entries where f.name.hasPrefix("files/") {
            let base = String(f.name.dropFirst(6))
            if let r = base.range(of: "__") { files[String(base[..<r.lowerBound])] = f }
        }
        var b = ImportBatch(format: .onePUX, dated: true)
        for account in root.accounts {
            for vault in account.vaults {
                for it in vault.items {
                    try ParsersCheck.count(b.items.count + 1, limits)
                    if it.state == "deleted" || it.trashed == true { b.skip("in 1Password's trash"); continue }
                    guard let type = category[it.categoryUuid ?? ""] else { b.skip("1Password category \(Self.categoryName(it.categoryUuid))"); continue }
                    var item = VaultItem(type: type, title: it.overview?.title ?? type.rawValue,
                                         urls: urls(it.overview), now: it.createdAt.map { Date(timeIntervalSince1970: $0) } ?? now)
                    item.changed = it.updatedAt.map { Date(timeIntervalSince1970: $0) } ?? item.created
                    item.tags = (it.overview?.tags ?? []) + (vault.attrs?.name.map { [$0] } ?? [])
                    item.favourite = (it.favIndex ?? 0) > 0
                    item.archived = it.state == "archived"
                    item.source = ItemSource(app: "1Password", kind: ImportFormat.onePUX.rawValue, sourceId: it.uuid, importedAt: now)
                    for lf in it.details?.loginFields ?? [] {
                        switch lf.designation {
                        case "username": fill(&item, .username, lf.value)
                        case "password": fill(&item, .password, lf.value)
                        default: if let v = lf.value, !v.isEmpty { item.fields.append(ItemField(label: lf.name ?? "Field", kind: lf.fieldType == "P" ? .hidden : .text, value: Data(v.utf8))) }
                        }
                    }
                    if let n = it.details?.notesPlain, !n.isEmpty { fill(&item, .notes, n) }
                    if let pw = it.details?.password, !pw.isEmpty { fill(&item, .password, pw) }
                    for section in it.details?.sections ?? [] {
                        for f in section.fields ?? [] {
                            guard let (kind, value) = f.value?.decoded() else { if f.value?.file != nil { attach(&item, f.value!.file!, files, zip, &b) }; continue }
                            if kind == .otpURI {
                                if let uri = OTP.uri(value, label: item.title) { fill(&item, .otp, uri, kind: .otpURI) } else { b.skip("one-time code we cannot read") }
                                continue
                            }
                            if let p = purposes[f.id ?? ""], item.field(p)?.value.isEmpty == true { fill(&item, p, value); continue }
                            item.fields.append(ItemField(label: f.title.flatMap { $0.isEmpty ? nil : $0 } ?? f.id ?? "Field", kind: kind, value: Data(value.utf8)))
                        }
                    }
                    if let pf = item.field(.password) {
                        for h in it.details?.passwordHistory ?? [] where !(h.value ?? "").isEmpty {
                            item.history.append(FieldVersion(field: pf.id, value: Data(h.value!.utf8), until: h.time.map { Date(timeIntervalSince1970: $0) } ?? item.changed))
                        }
                    }
                    if let doc = it.details?.documentAttributes { attach(&item, doc, files, zip, &b) }
                    b.items.append(item)
                }
            }
        }
        return b
    }

    static func fill(_ item: inout VaultItem, _ p: FieldPurpose, _ v: String?, kind: FieldKind? = nil) {
        guard let v, !v.isEmpty else { return }
        if let i = item.fields.firstIndex(where: { $0.purpose == p }) { item.fields[i].value = Data(v.utf8) }
        else { item.fields.append(ItemField(label: p.rawValue.capitalized, kind: kind ?? .hidden, value: Data(v.utf8), purpose: p)) }
    }

    static func attach(_ item: inout VaultItem, _ doc: DocumentAttributes, _ files: [String: ZipArchive.Entry], _ zip: ZipArchive, _ b: inout ImportBatch) {
        guard let id = doc.documentId, let entry = files[id] else { b.skip("attachment missing from the 1PUX file"); return }
        guard entry.size <= ItemStore.maxFile else { b.skip("attachment over 100 MB"); return }
        guard let bytes = try? zip.read(entry) else { b.skip("attachment we cannot read"); return }
        let ref = AttachmentRef(id: StoreKeyring.newId(), name: doc.fileName ?? "file", size: bytes.count, mediaType: "application/octet-stream")
        item.attachments.append(ref)
        b.files[StoreChange.fileKey(item.id, ref.id)] = bytes
    }

    static func urls(_ o: Overview?) -> [String] {
        var out = (o?.urls ?? []).compactMap(\.url)
        if let u = o?.url, !u.isEmpty, !out.contains(u) { out.insert(u, at: 0) }
        return out.map(ImportURL.stored)
    }

    /// The category id for the review's "left out" line: three digits as 1Password writes them, never other text from the file.
    static func categoryName(_ id: String?) -> String {
        guard let id else { return "none" }
        return id.count <= 3 && !id.isEmpty && id.allSatisfy({ $0.isASCII && $0.isNumber }) ? id : "unknown"
    }

    static let category: [String: ItemType] = [
        "001": .login, "002": .card, "003": .note, "004": .identity, "005": .password, "006": .document,
        "100": .softwareLicence, "101": .bankAccount, "102": .database, "103": .identityDocument, "104": .identityDocument,
        "105": .note, "106": .identityDocument, "107": .note, "108": .identityDocument, "109": .wifi, "110": .server,
        "111": .emailAccount, "112": .apiCredential, "113": .note, "114": .sshKey,
    ]

    /// Section field ids that land in a typed field rather than a custom one [verify].
    static let purposes: [String: FieldPurpose] = [
        "ccnum": .number, "cvv": .code, "expiry": .expiry, "cardholder": .holder, "pin": .pin,
        "wireless_password": .password, "network_name": .network, "accountNo": .accountNumber, "iban": .iban, "swift": .bic,
        "reg_code": .licenceKey, "number": .documentNumber, "expiry_date": .expires, "issue_date": .issued,
        "hostname": .host, "port": .port, "database": .database, "username": .username, "password": .password,
        "credential": .key, "private_key": .privateKey, "public_key": .publicKey,
    ]

    struct Export: Decodable { var accounts: [Account] }
    struct Account: Decodable { var vaults: [Vault] }
    struct Vault: Decodable { var attrs: VaultAttrs?; var items: [Item] }
    struct VaultAttrs: Decodable { var name: String? }
    struct Item: Decodable {
        var uuid: String?; var favIndex: Int?; var createdAt: Double?; var updatedAt: Double?; var state: String?
        var categoryUuid: String?; var trashed: Bool?; var overview: Overview?; var details: Details?
    }
    struct Overview: Decodable { var title: String?; var url: String?; var urls: [LabeledURL]?; var tags: [String]? }
    struct LabeledURL: Decodable { var url: String? }
    struct Details: Decodable {
        var loginFields: [LoginField]?; var notesPlain: String?; var password: String?; var sections: [Section]?
        var passwordHistory: [History]?; var documentAttributes: DocumentAttributes?
    }
    struct LoginField: Decodable { var value: String?; var name: String?; var fieldType: String?; var designation: String? }
    struct Section: Decodable { var title: String?; var fields: [Field]? }
    struct Field: Decodable { var title: String?; var id: String?; var value: Value? }
    struct History: Decodable { var value: String?; var time: Double? }
    struct DocumentAttributes: Decodable { var fileName: String?; var documentId: String?; var decryptedSize: Int? }

    /// A section field's value: one key naming its kind.
    struct Value: Decodable {
        var concealed: String?; var string: String?; var totp: String?; var url: String?; var phone: String?
        var creditCardNumber: String?; var creditCardType: String?; var date: Double?; var monthYear: Int?
        var email: Email?; var file: DocumentAttributes?; var sshKey: SSHKey?
        struct Email: Decodable { var email_address: String? }
        struct SSHKey: Decodable { var privateKey: String? }

        func decoded() -> (FieldKind, String)? {
            if let v = concealed { return (.hidden, v) }
            if let v = totp { return (.otpURI, v) }
            if let v = creditCardNumber { return (.cardNumber, v) }
            if let v = sshKey?.privateKey { return (.sshPrivateKey, v) }
            if let v = url { return (.url, v) }
            if let v = email?.email_address { return (.email, v) }
            if let v = phone { return (.phone, v) }
            if let v = date { return (.date, ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: v))) }
            if let v = monthYear { return (.monthYear, String(format: "%02d/%04d", v % 100, v / 100)) }
            if let v = string ?? creditCardType { return (.text, v) }
            return nil
        }
    }
}

enum ParsersCheck {
    static func count(_ n: Int, _ limits: ImportLimits) throws { if n > limits.maxItems { throw ImportError.tooLarge } }
}
