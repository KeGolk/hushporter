import Foundation
import Testing
@testable import VaultCore

// Import I1 parsers and merger (import spec sections 2 to 4). Every fixture here is synthetic: made-up sites, users
// and "fixture-" passwords, never a real export.

private func d(_ s: String) -> Data { Data(s.utf8) }
private func str(_ f: ItemField?) -> String? { f.map { String(decoding: $0.value, as: UTF8.self) } }
private let secret32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

@Test func csvHandlesBomCrlfQuotedNewlinesAndDoubledQuotes() throws {
    let rows = try CSV.parse(Data([0xEF, 0xBB, 0xBF]) + d("a,b\r\n\"x, \"\"q\"\"\",\"line1\nline2\"\r\n\r\nlast,"))
    #expect(rows == [["a", "b"], ["x, \"q\"", "line1\nline2"], ["last", ""]])
    #expect(throws: ImportError.self) { try CSV.parse(d("a,\"never closed\n")) }
}

@Test func formatsAreRecognisedByHeaderOnly() {
    #expect(ImportDetect.format(of: d("Title,URL,Username,Password,Notes,OTPAuth\n")) == .appleCSV)
    #expect(ImportDetect.format(of: d("name,url,username,password,note\n")) == .chromeCSV)
    #expect(ImportDetect.format(of: d("name,url,username,password\n")) == .chromeCSV)
    #expect(ImportDetect.format(of: d("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n")) == .firefoxCSV)
    #expect(ImportDetect.format(of: d("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n")) == .bitwardenCSV)
    #expect(ImportDetect.format(of: d("{\"encrypted\": false, \"folders\": [], \"items\": []}")) == .bitwardenJSON)
    #expect(ImportDetect.format(of: d("{\"encrypted\": true, \"data\": \"x\", \"items\": []}")) == nil)
    #expect(ImportDetect.format(of: d("site,login,secret\n")) == nil)
}

@Test func appleCsvKeepsTheOneTimeCode() throws {
    let csv = "Title,URL,Username,Password,Notes,OTPAuth\n" +
        "Example,https://www.example.test/login,ann@example.test,fixture-a,\"two\nlines\",otpauth://totp/Ex:ann?secret=\(secret32)&issuer=Ex\n" +
        ",,,,,\n"
    let b = try ImportParse.parse(d(csv), as: .appleCSV)
    #expect(b.items.count == 1 && b.skipped == ["empty row": 1] && !b.dated)
    let i = b.items[0]
    #expect(i.title == "Example" && i.urls == ["https://www.example.test/login"])
    #expect(str(i.field(.username)) == "ann@example.test" && str(i.field(.password)) == "fixture-a")
    #expect(str(i.field(.notes)) == "two\nlines")
    #expect(str(i.field(.otp))?.hasPrefix("otpauth://totp/") == true)
    #expect(i.history.isEmpty && i.source?.app == "Apple Passwords")
}

@Test func chromeCsvTitlesByHost() throws {
    let b = try ImportParse.parse(d("name,url,username,password,note\nexample.test,https://www.example.test/,bob,fixture-b,\n"), as: .chromeCSV)
    #expect(b.items.map(\.title) == ["example.test"])
}

@Test func firefoxCsvReadsDatesAndSkipsItsOwnLogins() throws {
    let csv = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n" +
        "\"https://example.test\",\"cy\",\"fixture-c\",,\"https://example.test\",\"{g1}\",\"1700000000000\",\"1700000500000\",\"1700000900000\"\n" +
        "\"chrome://FirefoxAccounts\",\"x\",\"fixture-x\",,,\"{g2}\",\"1\",\"1\",\"1\"\n"
    let b = try ImportParse.parse(d(csv), as: .firefoxCSV)
    #expect(b.items.count == 1 && b.dated && b.skipped == ["Firefox's own logins": 1])
    #expect(b.items[0].created == Date(timeIntervalSince1970: 1_700_000_000))
    #expect(b.items[0].changed == Date(timeIntervalSince1970: 1_700_000_900))
    #expect(b.items[0].source?.sourceId == "{g1}")
}

@Test func bitwardenCsvLoginsAndNotes() throws {
    let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" +
        "Work,1,login,Example,,,0,\"https://a.example.test,https://b.example.test\",dee,fixture-d,\(secret32)\n" +
        ",,note,Plan,\"# Heading\",,0,,,,\n" +
        ",,card,Visa,,,0,,,,\n"
    let b = try ImportParse.parse(d(csv), as: .bitwardenCSV)
    #expect(b.items.count == 2 && b.skipped.values.reduce(0, +) == 1)
    let login = b.items[0]
    #expect(login.urls == ["https://a.example.test", "https://b.example.test"] && login.tags == ["Work"] && login.favourite)
    #expect(str(login.field(.otp))?.contains("secret=\(secret32)") == true)
    #expect(b.items[1].type == .note && str(b.items[1].field(.notes)) == "# Heading")
}

private let bitwardenJSON = """
{"encrypted": false,
 "folders": [{"id": "f1", "name": "Personal"}],
 "items": [
  {"id": "i1", "type": 1, "name": "Example", "folderId": "f1", "favorite": true, "notes": "n1",
   "creationDate": "2024-01-02T03:04:05.123Z", "revisionDate": "2025-06-07T08:09:10.000Z",
   "fields": [{"name": "PIN hint", "value": "fixture-hint", "type": 1}, {"name": "x", "value": null, "type": 3}],
   "passwordHistory": [{"password": "fixture-old", "lastUsedDate": "2025-01-01T00:00:00.000Z"}],
   "login": {"uris": [{"uri": "https://example.test", "match": null}], "username": "eve", "password": "fixture-e",
             "totp": "otpauth://totp/E?secret=\(secret32)",
             "fido2Credentials": [{"credentialId": "c1", "rpId": "example.test", "userName": "eve", "keyValue": "fixture-key"}]}},
  {"id": "i2", "type": 3, "name": "Card", "card": {"cardholderName": "Eve E", "brand": "Visa", "number": "4111111111111111",
   "expMonth": "3", "expYear": "2030", "code": "123"}},
  {"id": "i3", "type": 4, "name": "Me", "identity": {"firstName": "Eve", "lastName": "E", "city": "Novi Sad", "passportNumber": "fixture-pp"}},
  {"id": "i4", "type": 5, "name": "Key", "sshKey": {"privateKey": "fixture-private", "publicKey": "ssh-ed25519 AAAA", "keyFingerprint": "SHA256:x"}},
  {"id": "i5", "type": 2, "name": "Gone", "notes": "x", "deletedDate": "2025-02-02T00:00:00.000Z"},
  {"id": "i6", "type": 9, "name": "Future"}
 ]}
"""

@Test func bitwardenJsonEveryType() throws {
    let b = try ImportParse.parse(d(bitwardenJSON), as: .bitwardenJSON)
    #expect(b.items.map(\.type) == [.login, .card, .identity, .sshKey])
    #expect(b.skipped == ["in Bitwarden's trash": 1, "Bitwarden item of type 9": 1, "linked custom field": 1])
    let l = b.items[0]
    #expect(l.tags == ["Personal"] && l.favourite && l.source?.sourceId == "i1")
    #expect(l.history.count == 1 && l.history[0].value == d("fixture-old"))
    #expect(l.fields.contains { $0.kind == .passkey })
    #expect(l.fields.contains { $0.label == "PIN hint" && $0.kind == .hidden })
    #expect(str(b.items[1].field(.number)) == "4111111111111111" && str(b.items[1].field(.expiry)) == "03/2030")
    #expect(b.items[2].fields.contains { $0.label == "Passport" && $0.isHidden })
    #expect(str(b.items[3].field(.privateKey)) == "fixture-private")
}

@Test func bitwardenJsonRefusesEncryptedAndDeepNesting() {
    #expect(throws: ImportError.self) { try ImportParse.parse(d("{\"encrypted\": true, \"items\": []}"), as: .bitwardenJSON) }
    let deep = String(repeating: "[", count: 100) + String(repeating: "]", count: 100)
    #expect(throws: ImportError.self) { try ImportParse.parse(d("{\"items\": \(deep)}"), as: .bitwardenJSON) }
}

@Test func genericCsvGuessesColumnsInSerbianAndGerman() throws {
    let header = ["Naziv", "Sajt", "Korisnik", "Lozinka", "Notizen", "Ordner", "Nepoznato"]
    #expect(header.map(ImportColumn.guess) == [.title, .url, .username, .password, .notes, .folder, .skip])
    let mapping = Dictionary(uniqueKeysWithValues: zip(header, header.map(ImportColumn.guess)))
    let b = try ImportParse.parse(d(header.joined(separator: ",") + "\nBanka,banka.test,ivo,fixture-f,napomena,Novac,zzz\n"),
                                  as: .genericCSV, mapping: mapping)
    #expect(b.items.count == 1 && b.items[0].title == "Banka" && b.items[0].tags == ["Novac"])
    #expect(b.items[0].urls == ["https://banka.test"])
}

@Test func otpAndUrlHelpers() {
    #expect(OTP.uri(secret32.lowercased(), label: "x")?.hasPrefix("otpauth://totp/x?secret=") == true)
    #expect(OTP.uri("123456", label: "x") == nil)
    #expect(OTP.uri("otpauth://totp/x?secret=notbase32!", label: "x") == nil)
    #expect(ImportURL.key("https://WWW.Example.test:8443/path") == "example.test:8443")
    #expect(ImportURL.key("example.test/login") == "example.test")
    #expect(ImportURL.key("androidapp://com.example") == "com.example")
}

private func lg(_ site: String, _ user: String, _ pw: String, changed: Date = Date(timeIntervalSince1970: 0), app: String = "X") -> VaultItem {
    var i = ImportParse.login(title: nil, url: "https://\(site)", username: user, password: pw, otp: nil, notes: nil,
                              format: .chromeCSV, changed: changed, now: Date(timeIntervalSince1970: 0))
    i.source?.app = app
    return i
}

private func batch(_ items: [VaultItem], dated: Bool) -> ImportBatch {
    var b = ImportBatch(format: .chromeCSV, dated: dated); b.items = items; return b
}

@Test func mergeJoinsTheSameAccountAndKeepsTheLosingPassword() {
    let undated = batch([lg("www.example.test", "Ann@Example.test", "fixture-1"), lg("other.test", "z", "fixture-z")], dated: false)
    let dated = batch([lg("example.test", "ann@example.test", "fixture-2", changed: Date(timeIntervalSince1970: 100))], dated: true)
    let r = ImportMerge.merge([undated, dated], into: [])
    #expect(r.put.count == 2 && r.duplicatesMerged == 1 && r.hadAnotherPassword == 1)
    let ann = r.put.first { $0.urls.contains("https://example.test") }!
    #expect(ann.field(.password)?.value == d("fixture-2"), "dated source wins over undated")
    #expect(ann.history.map(\.value) == [d("fixture-1")])
    #expect(Set(ann.urls) == ["https://www.example.test", "https://example.test"])
}

@Test func mergeNeverReplacesAVaultPasswordUnlessAsked() {
    var mine = lg("example.test", "ann", "fixture-mine"); mine.source = nil
    let incoming = batch([lg("example.test", "ann", "fixture-new")], dated: false)
    let kept = ImportMerge.merge([incoming], into: [mine])
    #expect(kept.wouldChangeExisting == 1 && kept.put.count == 1 && kept.put[0].id == mine.id)
    #expect(kept.put[0].field(.password)?.value == d("fixture-mine") && kept.put[0].history.map(\.value) == [d("fixture-new")])
    let replaced = ImportMerge.merge([incoming], into: [mine], replaceExisting: true)
    #expect(replaced.put[0].field(.password)?.value == d("fixture-new") && replaced.put[0].history.map(\.value) == [d("fixture-mine")])
}

@Test func reimportOfTheSameSourceUpdatesInsteadOfDuplicating() throws {
    let first = try ImportParse.parse(d(bitwardenJSON), as: .bitwardenJSON)
    let again = try ImportParse.parse(d(bitwardenJSON), as: .bitwardenJSON)
    let r = ImportMerge.merge([again], into: first.items)
    #expect(Set(r.put.map(\.id)) == Set(first.items.map(\.id)))
    #expect(r.wouldChangeExisting == 0)
}

@Test func importedItemsRoundTripThroughTheStore() throws {
    let b = try ImportParse.parse(d(bitwardenJSON), as: .bitwardenJSON)
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-import-\(StoreKeyring.newId())")
    let keys = MemoryKeySource()
    try ItemStore(dir: dir, keys: keys).commit(StoreChange(put: ImportMerge.merge([b], into: []).put))
    let s = try ItemStore(dir: dir, keys: keys)
    #expect(s.problems.isEmpty && s.itemIds.count == 4)
    #expect(try s.index().allSatisfy { $0.title != "" })
}

@Test func randomBytesNeverCrashAParser() {
    var rng = SystemRandomNumberGenerator()
    let pieces = ["\"", ",", "\n", "\r", "{", "}", "[", "]", ":", "\"items\"", "otpauth://totp/x?secret=", "\u{FEFF}", "é", "\\"]
    for _ in 0..<400 {
        var s = ""
        for _ in 0..<Int.random(in: 0...60, using: &rng) {
            s += Bool.random(using: &rng) ? pieces.randomElement(using: &rng)! : String(UnicodeScalar(UInt8.random(in: 32...126, using: &rng)))
        }
        var bytes = Data(s.utf8)
        if Bool.random(using: &rng) { bytes.append(UInt8.random(in: 0x80...0xFF, using: &rng)) }
        for f in ImportFormat.allCases {
            _ = try? ImportParse.parse(bytes, as: f, mapping: ["a": .password])
            _ = ImportDetect.format(of: bytes)
        }
    }
}

// MARK: ZIP and 1PUX (synthetic archives built here)

import Compression

private func zip(_ entries: [(String, Data, Bool)]) -> Data {
    var out = Data(), dir = Data()
    func le16(_ v: Int) -> Data { var x = UInt16(v).littleEndian; return Data(bytes: &x, count: 2) }
    func le32(_ v: UInt32) -> Data { var x = v.littleEndian; return Data(bytes: &x, count: 4) }
    for (name, body, deflate) in entries {
        var payload = body
        if deflate {
            var buf = [UInt8](repeating: 0, count: body.count + 1024)
            let n = body.withUnsafeBytes { compression_encode_buffer(&buf, buf.count, $0.bindMemory(to: UInt8.self).baseAddress!, body.count, nil, COMPRESSION_ZLIB) }
            payload = Data(buf.prefix(n))
        }
        let crc = CRC32.of(body), offset = out.count, n = Data(name.utf8)
        let common = le16(20) + le16(0) + le16(deflate ? 8 : 0) + le16(0) + le16(0) + le32(crc) + le32(UInt32(payload.count)) + le32(UInt32(body.count)) + le16(n.count) + le16(0)
        out += le32(0x0403_4B50) + common + n + payload
        dir += le32(0x0201_4B50) + le16(20) + common + le16(0) + le16(0) + le16(0) + le32(0) + le32(UInt32(offset)) + n
    }
    let start = out.count
    out += dir + le32(0x0605_4B50) + le16(0) + le16(0) + le16(entries.count) + le16(entries.count) + le32(UInt32(dir.count)) + le32(UInt32(start)) + le16(0)
    return out
}

private let exportData = """
{"accounts": [{"attrs": {"name": "Me"}, "vaults": [{"attrs": {"name": "Private"}, "items": [
 {"uuid": "u1", "favIndex": 1, "createdAt": 1700000000, "updatedAt": 1700000500, "state": "active", "categoryUuid": "001",
  "overview": {"title": "Example", "url": "https://example.test", "urls": [{"label": "", "url": "https://example.test"}, {"url": "https://alt.example.test"}], "tags": ["work"]},
  "details": {"loginFields": [{"value": "fay", "name": "username", "fieldType": "T", "designation": "username"},
                               {"value": "fixture-g", "name": "password", "fieldType": "P", "designation": "password"}],
              "notesPlain": "note",
              "sections": [{"title": "", "fields": [{"title": "one-time password", "id": "TOTP_x", "value": {"totp": "otpauth://totp/E?secret=\(secret32)"}},
                                                     {"title": "Recovery", "id": "rc", "value": {"concealed": "fixture-recovery"}}]}],
              "passwordHistory": [{"value": "fixture-g-old", "time": 1690000000}]}},
 {"uuid": "u2", "createdAt": 1700000000, "updatedAt": 1700000000, "state": "archived", "categoryUuid": "002",
  "overview": {"title": "Card"},
  "details": {"sections": [{"title": "", "fields": [{"title": "number", "id": "ccnum", "value": {"creditCardNumber": "4111111111111111"}},
                                                     {"title": "verification number", "id": "cvv", "value": {"concealed": "123"}},
                                                     {"title": "expiry date", "id": "expiry", "value": {"monthYear": 203004}}]}]}},
 {"uuid": "u3", "createdAt": 1700000000, "updatedAt": 1700000000, "state": "active", "categoryUuid": "006",
  "overview": {"title": "Scan"}, "details": {"documentAttributes": {"fileName": "scan.txt", "documentId": "d1", "decryptedSize": 11}}},
 {"uuid": "u4", "categoryUuid": "999", "overview": {"title": "Unknown"}}
]}]}]}
"""

@Test func zipReadsStoredAndDeflatedEntriesAndRefusesBadOnes() throws {
    let big = Data(String(repeating: "hushporter ", count: 500).utf8)
    let z = try ZipArchive(zip([("a.txt", Data("plain".utf8), false), ("b.txt", big, true), ("dir/", Data(), false)]))
    #expect(z.entries.map(\.name) == ["a.txt", "b.txt"])
    #expect(try z.read(z.entry("a.txt")!) == Data("plain".utf8))
    #expect(try z.read(z.entry("b.txt")!) == big)
    var broken = zip([("a.txt", Data("plain".utf8), false)])
    broken[36] ^= 0xFF  // a byte of the stored data (after the 30-byte header and the 5-byte name): the CRC fails
    #expect(throws: ImportError.self) { try ZipArchive(broken).read(ZipArchive(broken).entry("a.txt")!) }
    #expect(throws: ImportError.self) { try ZipArchive(Data("not a zip at all, just text".utf8)) }
    let bomb = Data(count: 1_000_000)
    #expect(throws: ImportError.tooLarge) { try ZipArchive(zip([("z", bomb, true)])) }
}

@Test func onePuxLoginsCardsDocumentsAndUnknowns() throws {
    let file = zip([("export.attributes", Data("{\"version\":3}".utf8), false), ("export.data", Data(exportData.utf8), true),
                    ("files/d1___scan.txt", Data("scan bytes!".utf8), false)])
    #expect(ImportDetect.format(of: file) == .onePUX)
    let b = try ImportParse.parse(file, as: .onePUX)
    #expect(b.items.map(\.type) == [.login, .card, .document])
    #expect(b.skipped == ["1Password category 999": 1])
    let l = b.items[0]
    #expect(str(l.field(.username)) == "fay" && str(l.field(.password)) == "fixture-g" && str(l.field(.notes)) == "note")
    #expect(str(l.field(.otp))?.hasPrefix("otpauth://totp/") == true)
    #expect(l.fields.contains { $0.label == "Recovery" && $0.kind == .hidden })
    #expect(l.urls == ["https://example.test", "https://alt.example.test"] && l.tags == ["work", "Private"] && l.favourite)
    #expect(l.history.map(\.value) == [Data("fixture-g-old".utf8)])
    let card = b.items[1]
    #expect(card.archived && str(card.field(.number)) == "4111111111111111" && str(card.field(.code)) == "123" && str(card.field(.expiry)) == "04/2030")
    let doc = b.items[2]
    #expect(doc.attachments.count == 1 && b.files[StoreChange.fileKey(doc.id, doc.attachments[0].id)] == Data("scan bytes!".utf8))

    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-1pux-\(StoreKeyring.newId())")
    let keys = MemoryKeySource()
    try ItemStore(dir: dir, keys: keys).commit(StoreChange(put: ImportMerge.merge([b], into: []).put, addFiles: b.files))
    #expect(try ItemStore(dir: dir, keys: keys).attachment(item: doc.id, doc.attachments[0].id) == Data("scan bytes!".utf8))
}

// MARK: Chromium direct read (a synthetic Login Data built with SQLite here)

import CommonCrypto
import SQLite3

private func loginData(_ key: Data, rows: [(String, String, String, Data, Int64, Int32)], note: (Int, String)? = nil) -> Data {
    var h: OpaquePointer?
    sqlite3_open(":memory:", &h)
    sqlite3_exec(h, "CREATE TABLE logins (id INTEGER PRIMARY KEY, origin_url TEXT, action_url TEXT, username_value TEXT, password_value BLOB, signon_realm TEXT, date_created INTEGER, date_password_modified INTEGER, blacklisted_by_user INTEGER); CREATE TABLE password_notes (id INTEGER PRIMARY KEY, parent_id INTEGER, value BLOB);", nil, nil, nil)
    for (i, r) in rows.enumerated() {
        var st: OpaquePointer?
        sqlite3_prepare_v2(h, "INSERT INTO logins VALUES (?, ?, '', ?, ?, ?, ?, ?, ?)", -1, &st, nil)
        let T = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        sqlite3_bind_int(st, 1, Int32(i + 1)); sqlite3_bind_text(st, 2, r.0, -1, T); sqlite3_bind_text(st, 3, r.1, -1, T)
        _ = r.3.withUnsafeBytes { sqlite3_bind_blob(st, 4, $0.baseAddress, Int32(r.3.count), T) }
        sqlite3_bind_text(st, 5, r.2, -1, T); sqlite3_bind_int64(st, 6, r.4); sqlite3_bind_int64(st, 7, r.4); sqlite3_bind_int(st, 8, r.5)
        sqlite3_step(st); sqlite3_finalize(st)
    }
    if let (parent, text) = note {
        var st: OpaquePointer?
        sqlite3_prepare_v2(h, "INSERT INTO password_notes (parent_id, value) VALUES (?, ?)", -1, &st, nil)
        let v = Data("v10".utf8) + Chromium.cbc(Data(text.utf8), key: key, op: CCOperation(kCCEncrypt))!
        sqlite3_bind_int(st, 1, Int32(parent))
        _ = v.withUnsafeBytes { sqlite3_bind_blob(st, 2, $0.baseAddress, Int32(v.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
        sqlite3_step(st); sqlite3_finalize(st)
    }
    var size: sqlite3_int64 = 0
    let p = sqlite3_serialize(h, "main", &size, 0)!
    let out = Data(bytes: p, count: Int(size))
    sqlite3_free(p); sqlite3_close(h)
    return out
}

@Test func chromiumDirectReadDecryptsAndCountsWhatItSkips() throws {
    let key = Chromium.key(safeStorage: Data("fixture-safe-storage".utf8))
    func enc(_ s: String) -> Data { Data("v10".utf8) + Chromium.cbc(Data(s.utf8), key: key, op: CCOperation(kCCEncrypt))! }
    // 13,350,000,000,000,000 µs after 1601 is 2024-01-17.
    let t: Int64 = 13_350_000_000_000_000
    let db = loginData(key, rows: [
        ("https://www.example.test/login", "gus", "https://www.example.test/", enc("fixture-h"), t, 0),
        ("https://never.example.test/", "", "https://never.example.test/", Data(), 0, 1),
        ("https://fed.example.test/", "gus", "https://fed.example.test/", Data(), t, 0),
        ("https://new.example.test/", "gus", "https://new.example.test/", Data("v20".utf8) + Data(count: 32), t, 0),
        ("", "gus@example.test", "android://hash@com.example.app/", enc("fixture-app"), t, 0),
    ], note: (1, "a note"))
    let rows = try Chromium.rows(db: db)
    #expect(rows.count == 5)
    #expect(rows.allSatisfy { $0.password.range(of: Data("fixture-".utf8)) == nil }, "the helper side never holds plain passwords")
    let b = Chromium.batch(rows, key: key, browser: "Brave")
    #expect(b.items.count == 2 && b.skipped.values.reduce(0, +) == 3)
    let site = b.items[0]
    #expect(str(site.field(.password)) == "fixture-h" && str(site.field(.notes)) == "a note" && site.source?.app == "Brave")
    #expect(abs(site.changed.timeIntervalSince1970 - (Double(t) / 1_000_000 - 11_644_473_600)) < 1)
    #expect(b.items[1].urls.isEmpty && b.items[1].title == "com.example.app")
    #expect(Chromium.decrypt(enc("x"), key: Chromium.key(safeStorage: Data("wrong".utf8))) != Data("x".utf8))
    #expect(throws: ImportError.self) { try Chromium.rows(db: db, walBytes: 4096) }
    #expect(throws: ImportError.self) { try Chromium.rows(db: Data("not sqlite".utf8)) }
}

@Test func reviewCountsAndOffersApiKeysByShapeOnly() throws {
    let gh = "ghp_" + String(repeating: "A1b2", count: 9)
    let csv = "Title,URL,Username,Password,Notes,OTPAuth\n" +
        "Example App,https://a.example.test,u1,\(gh),,\n" +
        "Shop,https://b.example.test,u2,fixture-same,,\n" +
        "Forum,https://c.example.test,u3,fixture-same,,\n" +
        "Hex,https://d.example.test,u4,\(String(repeating: "ab", count: 20)),,\n"
    let r = ImportMerge.merge([try ImportParse.parse(d(csv), as: .appleCSV)], into: [])
    let review = ImportReview(r, existingKeyNames: ["EXAMPLE_APP_TOKEN"])
    #expect(review.byType == [.login: 4] && review.reused == 2)
    #expect(review.apiKeys.map(\.provider) == ["a GitHub token"], "40 hex characters alone is not offered")
    #expect(review.apiKeys.first?.suggestedName == "EXAMPLE_APP_TOKEN_2")
    #expect(ImportReview.keyName("2nd  café!!", provider: "an OpenAI key", taken: []) == "KEY_2ND_CAF_KEY")
}

// MARK: Bitwarden password-protected export (built here with the same algorithm: proves the plumbing, not
// compatibility; that is the [verify] live step with a test export)

import CryptoKit

private func bwEncString(_ plain: Data, _ enc: SymmetricKey, _ mac: SymmetricKey) -> String {
    let iv = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
    var out = [UInt8](repeating: 0, count: plain.count + 16); var moved = 0
    _ = plain.withUnsafeBytes { p in iv.withUnsafeBytes { v in enc.withUnsafeBytes { k in
        CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), k.baseAddress, 32, v.baseAddress, p.baseAddress, plain.count, &out, out.count, &moved)
    } } }
    let ct = Data(out.prefix(moved))
    let tag = Data(HMAC<SHA256>.authenticationCode(for: iv + ct, using: mac))
    return "2.\(iv.base64EncodedString())|\(ct.base64EncodedString())|\(tag.base64EncodedString())"
}

@Test func bitwardenPasswordProtectedExportOpensWithItsPasswordOnly() throws {
    let (enc, mac) = BitwardenEncrypted.keys(password: d("fixture passphrase"), salt: d("fixture-salt"), rounds: 5000)
    let file = """
    {"encrypted": true, "passwordProtected": true, "salt": "fixture-salt", "kdfType": 0, "kdfIterations": 5000,
     "encKeyValidation_DO_NOT_EDIT": "\(bwEncString(d(StoreKeyring.newId()), enc, mac))",
     "data": "\(bwEncString(d(bitwardenJSON), enc, mac))"}
    """
    #expect(BitwardenEncrypted.isPasswordProtected(d(file)))
    let plain = try BitwardenEncrypted.open(d(file), password: d("fixture passphrase"))
    #expect(try ImportParse.parse(plain, as: .bitwardenJSON).items.count == 4)
    #expect(throws: ImportError.unreadable("wrong password")) { try BitwardenEncrypted.open(d(file), password: d("wrong")) }
    let argon = file.replacingOccurrences(of: "\"kdfType\": 0", with: "\"kdfType\": 1")
    #expect(throws: ImportError.self) { try BitwardenEncrypted.open(d(argon), password: d("fixture passphrase")) }
    let lowRounds = file.replacingOccurrences(of: "\"kdfIterations\": 5000", with: "\"kdfIterations\": 1")
    #expect(throws: ImportError.self) { try BitwardenEncrypted.open(d(lowRounds), password: d("fixture passphrase")) }
}

// MARK: the sandboxed helper (the debug build next to the test bundle)

private var helperURL: URL? {
    let dir = Bundle(for: HelperLocator.self).bundleURL.deletingLastPathComponent()
    let u = dir.appendingPathComponent("hushporter-import-helper")
    return FileManager.default.isExecutableFile(atPath: u.path) ? u : nil
}
private final class HelperLocator {}

@Test func helperParsesInItsOwnProcess() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    let reply = try ImportHelper.run(.parse(format: .chromeCSV, bytes: d("name,url,username,password\nx.test,https://x.test,u,fixture-i\n"), mapping: nil), helper: helper)
    #expect(reply.batch?.items.count == 1)
    #expect(throws: ImportError.self) { try ImportHelper.run(.parse(format: .bitwardenJSON, bytes: d("{ not json"), mapping: nil), helper: helper) }
    guard case .format(.firefoxCSV)? = try? ImportHelper.run(.detect(head: d("url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n")), helper: helper) else {
        Issue.record("detect"); return
    }
}

@Test func helperCannotReadFilesOrReachTheNetwork() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    // Positive control: this process can read the file and reach the listener; the helper, sandboxed, can do neither.
    let file = FileManager.default.temporaryDirectory.appendingPathComponent("hp-probe-\(StoreKeyring.newId())")
    try d("probe").write(to: file)
    #expect(FileManager.default.contents(atPath: file.path) != nil)
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    var addr = sockaddr_in(); addr.sin_family = sa_family_t(AF_INET); addr.sin_addr.s_addr = inet_addr("127.0.0.1"); addr.sin_port = 0
    _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    listen(fd, 1)
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    let port = UInt16(bigEndian: addr.sin_port)
    defer { close(fd); try? FileManager.default.removeItem(at: file) }
    let p = Process(); p.executableURL = helper; p.arguments = ["--probe", file.path, String(port)]
    let out = Pipe(); p.standardOutput = out
    try p.run()
    let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    p.waitUntilExit()
    #expect(text.contains("read=false connected=false"), "\(text)")
}

@Test func sourcesFindBrowserProfilesFromLocalStateOrFolders() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("hp-support-\(StoreKeyring.newId())")
    let fm = FileManager.default
    func touch(_ p: String, _ body: String = "") throws {
        let u = root.appendingPathComponent(p)
        try fm.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true)
        try d(body).write(to: u)
    }
    try touch("BraveSoftware/Brave-Browser/Local State", "{\"profile\": {\"info_cache\": {\"Default\": {}, \"Profile 3\": {}}}}")
    try touch("BraveSoftware/Brave-Browser/Default/Login Data")
    try touch("BraveSoftware/Brave-Browser/Profile 3/Login Data For Account")
    try touch("BraveSoftware/Brave-Browser/Profile 9/Login Data")  // not in Local State: a deleted profile
    try touch("Vivaldi/Default/Login Data")
    try touch("Microsoft Edge/Default/Preferences")
    let s = ImportSources.detect(support: root, bitwardenCLI: true, bitwardenLinked: true, onePasswordCLI: false)
    #expect(s.map(\.app) == ["Brave", "Vivaldi", "Bitwarden", "Apple Passwords"])
    #expect(s[0].loginData.map(\.lastPathComponent) == ["Login Data", "Login Data For Account"] && s[0].safeStorageService == "Brave Safe Storage")
    #expect(s[2].method == .cli)
}

// MARK: import folder cleanup and the engine end to end (helper process, store, shred)

@Test func shredOverwritesThroughTheInodeThenUnlinks() throws {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("hp-import-\(StoreKeyring.newId())")
    try ImportFolder.prepare(folder)
    #expect((try FileManager.default.attributesOfItem(atPath: folder.path)[.posixPermissions] as? Int) == 0o700)
    let file = folder.appendingPathComponent("export.csv"), link = folder.appendingPathComponent("second-name")
    try d("name,url,username,password\nx,https://x.test,u,fixture-shred\n").write(to: file)
    try FileManager.default.linkItem(at: file, to: link)  // another name for the same inode sees what shred did to it
    let c = ImportFolder.shred(file, folder: folder)
    #expect(c.deleted && !c.wasOutsideFolder && !FileManager.default.fileExists(atPath: file.path))
    let left = try Data(contentsOf: link)
    #expect(left.isEmpty, "truncated through the inode")
    #expect(ImportFolder.shred(FileManager.default.temporaryDirectory.appendingPathComponent("nope-\(StoreKeyring.newId())"), folder: folder).wasOutsideFolder)
}

@Test func engineImportsCancelsAndFailsAndAlwaysShreds() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    let folder = try ImportFolder.prepare(FileManager.default.temporaryDirectory.appendingPathComponent("hp-import-\(StoreKeyring.newId())"))
    let store = try ItemStore(dir: FileManager.default.temporaryDirectory.appendingPathComponent("hp-store-\(StoreKeyring.newId())"), keys: MemoryKeySource())
    func file(_ name: String, _ body: String) throws -> URL { let u = folder.appendingPathComponent(name); try d(body).write(to: u); return u }
    let gh = "ghp_" + String(repeating: "Z9y8", count: 9)
    let chrome = try file("Chrome Passwords.csv", "name,url,username,password,note\na.test,https://a.test,u1,fixture-j,\nb.test,https://b.test,u2,\(gh),\n")
    let apple = try file("Passwords.csv", "Title,URL,Username,Password,Notes,OTPAuth\nA,https://www.a.test,u1,fixture-j,from apple,\n")
    var seen: ImportReview?
    let out = try ImportEngine.run(files: [chrome, apple], store: store, helper: helper, folder: folder) { r in
        seen = r
        return ImportEngine.Choices(agentKeys: r.apiKeys)
    }
    #expect(seen?.duplicatesMerged == 1 && seen?.apiKeys.count == 1)
    #expect(out.imported == 2 && out.byType == [.login: 2] && out.agentKeys.count == 1)
    #expect(out.cleanup.allSatisfy(\.deleted) && !FileManager.default.fileExists(atPath: chrome.path))
    #expect(try store.items().count == 2)
    #expect(out.summary == "imported 2 items (2 login); 2 export files deleted")

    let again = try file("Passwords.csv", "Title,URL,Username,Password,Notes,OTPAuth\nC,https://c.test,u3,fixture-k,,\n")
    let cancelled = try ImportEngine.run(files: [again], store: store, helper: helper, folder: folder) { _ in nil }
    let countAfterCancel = try store.items().count
    #expect(cancelled.cancelled && cancelled.cleanup.allSatisfy(\.deleted) && countAfterCancel == 2)

    let junk = try file("Passwords.csv", "this is not an export\n")
    #expect(throws: ImportError.self) { try ImportEngine.run(files: [junk], store: store, helper: helper, folder: folder) { _ in ImportEngine.Choices() } }
    #expect(!FileManager.default.fileExists(atPath: junk.path), "a failed import still shreds its file")
}

// MARK: direct sources: counted sealed before the touch, read with the real key after it

@Test func chromiumPreviewCountsRowsButNeverHoldsAPlainPassword() throws {
    let key = Chromium.key(safeStorage: Data("fixture-safe-storage".utf8))
    func enc(_ s: String) -> Data { Data("v10".utf8) + Chromium.cbc(Data(s.utf8), key: key, op: CCOperation(kCCEncrypt))! }
    let t: Int64 = 13_350_000_000_000_000
    let rows = try Chromium.rows(db: loginData(key, rows: [
        ("https://a.example.test/", "gus", "https://a.example.test/", enc("fixture-same"), t, 0),
        ("https://b.example.test/", "gus", "https://b.example.test/", enc("fixture-same"), t, 0),
        ("https://never.example.test/", "", "https://never.example.test/", Data(), 0, 1),
        ("https://new.example.test/", "gus", "https://new.example.test/", Data("v20".utf8) + Data(count: 32), t, 0),
    ]))
    let p = Chromium.preview(rows, browser: "Chrome")
    let b = Chromium.batch(rows, key: key, browser: "Chrome")
    #expect(p.items.count == b.items.count && p.skipped == b.skipped, "the review counts what the write will hold")
    #expect(p.items.allSatisfy { Chromium.isSealed($0.field(.password)!.value) })
    #expect(p.items.allSatisfy { $0.field(.password)!.value.range(of: Data("fixture-".utf8)) == nil })
    let r = ImportReview(ImportMerge.merge([p], into: []), weak: { _ in true })
    #expect(r.sealed == 2 && r.reused == 0 && r.weak == 0, "sealed values are left out of health")
    let real = ImportReview(ImportMerge.merge([b], into: []), weak: { _ in true })
    #expect(real.sealed == 0 && real.reused == 2 && real.weak == 2)
}

@Test func engineReadsDirectSourcesOnlyAfterTheReviewAndCountsADeny() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    let folder = try ImportFolder.prepare(FileManager.default.temporaryDirectory.appendingPathComponent("hp-import-\(StoreKeyring.newId())"))
    let store = try ItemStore(dir: FileManager.default.temporaryDirectory.appendingPathComponent("hp-store-\(StoreKeyring.newId())"), keys: MemoryKeySource())
    let key = Chromium.key(safeStorage: Data("fixture-safe-storage".utf8))
    func enc(_ s: String) -> Data { Data("v10".utf8) + Chromium.cbc(Data(s.utf8), key: key, op: CCOperation(kCCEncrypt))! }
    let rows = try Chromium.rows(db: loginData(key, rows: [("https://a.example.test/", "gus", "https://a.example.test/", enc("fixture-a"), 13_350_000_000_000_000, 0)]))
    // Built from parts, so this file never carries an export header the agent guard would refuse.
    let header = ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"].joined(separator: ",")
    let apple = folder.appendingPathComponent("apple-export.csv")
    try d(header + "\nA,https://a.example.test,gus,fixture-b,,\(OTP.uri(secret32, label: "a") ?? "")\n").write(to: apple)
    var order: [String] = []
    var seen: ImportReview?
    let out = try ImportEngine.run(inputs: [
        .direct(app: "Chrome", preview: Chromium.preview(rows, browser: "Chrome"), read: { order.append("chrome read"); return Chromium.batch(rows, key: key, browser: "Chrome") }),
        .direct(app: "Brave", preview: nil, read: { order.append("brave denied"); return nil }),
        .file(apple),
    ], store: store, helper: helper, folder: folder, weak: { _ in false }) { r in
        order.append("review"); seen = r; return ImportEngine.Choices()
    }
    #expect(order == ["review", "chrome read", "brave denied"])
    #expect(seen?.sources == [.init(app: "Chrome", items: 1), .init(app: "Apple Passwords", items: 1)] && seen?.pending == ["Brave"])
    #expect(seen?.hadAnotherPassword == 0, "a sealed password is unknown, never different")
    #expect(out.notRead == ["Brave"] && out.imported == 1)
    #expect(out.written?.hadAnotherPassword == 1)
    #expect(out.written?.withOTP == 1, "the code from the file survives the browser row winning")
    let item = try store.items()[0]
    #expect(item.history.count == 1, "both real passwords kept: one current, one in history")
    #expect(item.fields.allSatisfy { !Chromium.isSealed($0.value) } && item.history.allSatisfy { !Chromium.isSealed($0.value) })
    #expect(out.cleanup.count == 1 && out.cleanup[0].deleted)
    #expect(out.summary == "imported 1 items (1 login); 1 export file deleted; not read: Brave")
}

@Test func helperSandboxKeepsFoundationParsing() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    // Each of these uses a Foundation part that needs data files (URL parsing, regular expressions, dates): the
    // helper's deny-all sandbox once made them fail quietly, so codes and titles were lost only in the real path.
    let chrome = ["name", "url", "username", "password"].joined(separator: ",") + "\n,https://www.titled.example.test:8443/x,u,fixture-t\n"
    let b = try ImportHelper.run(.parse(format: .chromeCSV, bytes: d(chrome), mapping: nil), helper: helper).batch!
    #expect(b.items.first?.title == "titled.example.test:8443")
    let bw = try ImportHelper.run(.parse(format: .bitwardenCSV, bytes: d(["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"].joined(separator: ",") + "\n,,login,X,,,0,https://x.test,u,fixture-x,\(secret32)\n"), mapping: nil), helper: helper).batch!
    #expect(str(bw.items.first?.field(.otp))?.hasPrefix("otpauth://totp/") == true)
    guard case .format(let f) = try ImportHelper.run(.detect(head: d("{\"encrypted\": true, \"data\": \"x\", \"items\": []}")), helper: helper) else { Issue.record("no reply"); return }
    #expect(f == nil, "an encrypted Bitwarden export is not taken for a plain one")
}

// MARK: what the panels lean on: header mapping, whole-ZIP detection, files from elsewhere

@Test func autoMapReadsOnlyTheHeaderAndNeedsAPasswordColumn() {
    let m = ImportColumn.autoMap(d(["Naziv", "Sajt", "Korisnik", "Lozinka"].joined(separator: ",") + "\nx,https://x.test,u,fixture-m\n"))
    #expect(m == ["Naziv": .title, "Sajt": .url, "Korisnik": .username, "Lozinka": .password])
    #expect(ImportColumn.autoMap(d("site,login\nx,y\n")) == nil, "no password column, no guess")
}

@Test func detectionSeesAWholeZipButOnlyTheStartOfAnythingElse() {
    let zip = Data([0x50, 0x4B, 0x03, 0x04]) + Data(count: 2 << 20)
    #expect(ImportDetect.head(zip).count == zip.count, "a 1PUX keeps its directory at the end")
    #expect(ImportDetect.head(Data(count: 3 << 20)).count == 1 << 20)
}

@Test func aFileFromElsewhereStaysWhenNothingIsImported() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    let folder = try ImportFolder.prepare(FileManager.default.temporaryDirectory.appendingPathComponent("hp-import-\(StoreKeyring.newId())"))
    let store = try ItemStore(dir: FileManager.default.temporaryDirectory.appendingPathComponent("hp-store-\(StoreKeyring.newId())"), keys: MemoryKeySource())
    let elsewhere = FileManager.default.temporaryDirectory.appendingPathComponent("hp-own-backup-\(StoreKeyring.newId()).csv")
    try d(["name", "url", "username", "password"].joined(separator: ",") + "\nx,https://x.test,u,fixture-own\n").write(to: elsewhere)
    #expect(!ImportFolder.isInside(elsewhere, folder) && ImportFolder.isInside(folder.appendingPathComponent("a.csv"), folder))
    let cancelled = try ImportEngine.run(files: [elsewhere], store: store, helper: helper, folder: folder) { _ in nil }
    #expect(cancelled.cancelled && !cancelled.cleanup[0].deleted && FileManager.default.fileExists(atPath: elsewhere.path))
    let landed = try ImportEngine.run(files: [elsewhere], store: store, helper: helper, folder: folder) { _ in ImportEngine.Choices() }
    #expect(landed.imported == 1 && landed.cleanup[0].deleted && landed.cleanup[0].wasOutsideFolder)
    #expect(!FileManager.default.fileExists(atPath: elsewhere.path), "imported, so the plaintext copy goes")
}
