import Foundation
import Testing
@testable import VaultCore

// The import readers (one per format, behind `ImportReaders`): what each one reads, how a CSV with no known header is
// mapped, a seeded fuzz case per reader, and the leak check. Every fixture is made up and lives under
// Fixtures/Import/<reader>/: sites at example.test, users and "fixture-" passwords, never a real export.

private func d(_ s: String) -> Data { Data(s.utf8) }
private func str(_ f: ItemField?) -> String? { f.map { String(decoding: $0.value, as: UTF8.self) } }
private let secret32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
private let fixtureRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures/Import")
private func fixture(_ rel: String) throws -> Data { try Data(contentsOf: fixtureRoot.appendingPathComponent(rel)) }

private struct Fix: Sendable, CustomTestStringConvertible {
    var path: String
    /// What detection must say; nil for the generic CSVs, which are never detected.
    var detects: ImportFormat?
    var parseAs: ImportFormat
    var testDescription: String { path }
    var data: Data { get throws { try fixture(path) } }
    /// The same call the engine makes: a header mapping from the caller where there is one, else the reader's own guess.
    func parse(_ bytes: Data) throws -> ImportBatch {
        try ImportParse.parse(bytes, as: parseAs, mapping: parseAs == .genericCSV ? ImportColumn.autoMap(bytes) : nil)
    }
}

private let fixtures: [Fix] = [
    Fix(path: "apple/apple-edge.csv", detects: .appleCSV, parseAs: .appleCSV),
    Fix(path: "chrome/chrome-edge.csv", detects: .chromeCSV, parseAs: .chromeCSV),
    Fix(path: "firefox/firefox-edge.csv", detects: .firefoxCSV, parseAs: .firefoxCSV),
    Fix(path: "bitwarden-csv/bitwarden-csv-edge.csv", detects: .bitwardenCSV, parseAs: .bitwardenCSV),
    Fix(path: "bitwarden-json/bitwarden-json-edge.json", detects: .bitwardenJSON, parseAs: .bitwardenJSON),
    Fix(path: "onepux/onepux-edge.zip", detects: .onePUX, parseAs: .onePUX),
    Fix(path: "onepassword-csv/onepassword-csv-edge.csv", detects: .onePasswordCSV, parseAs: .onePasswordCSV),
    Fix(path: "keepassxc-csv/keepassxc-csv-edge.csv", detects: .keepassxcCSV, parseAs: .keepassxcCSV),
    Fix(path: "pp-json/pp-edge.json", detects: .protonPassJSON, parseAs: .protonPassJSON),
    Fix(path: "generic-csv/headered-synonyms.csv", detects: nil, parseAs: .genericCSV),
    Fix(path: "generic-csv/headerless.csv", detects: nil, parseAs: .genericCSV),
    Fix(path: "generic-csv/unknown-header-names.csv", detects: nil, parseAs: .genericCSV),
]

/// Every value an item holds that a log must never show: field values and old passwords, six bytes or more.
private func values(_ b: ImportBatch) -> [String] {
    var out = Set<String>()
    for i in b.items {
        for f in i.fields { out.insert(String(decoding: f.value, as: UTF8.self)) }
        for h in i.history { out.insert(String(decoding: h.value, as: UTF8.self)) }
    }
    return out.filter { $0.utf8.count >= 6 }.sorted()
}

private func leaks(_ text: String, _ needles: [String]) -> [String] { needles.filter { text.contains($0) } }

/// Everything an error can print itself as.
private func words(_ e: Error) -> [String] {
    [String(describing: e), String(reflecting: e), "\(e)", (e as NSError).localizedDescription, (e as? ImportError)?.description ?? ""]
}

// MARK: the table

@Test func everyFormatButTheBrowserDatabaseHasExactlyOneReader() {
    for f in ImportFormat.allCases where f != .chromiumDirect {
        #expect(ImportReaders.all.filter { $0.format == f }.count == 1, "one reader for \(f)")
        #expect(ImportReaders.reader(for: f)?.format == f)
    }
    #expect(ImportReaders.reader(for: .chromiumDirect) == nil)
    #expect(ImportReaders.all.count == ImportFormat.allCases.count - 1)
}

@Test(arguments: fixtures) private func eachFixtureIsDetectedAsItsOwnFormat(_ f: Fix) throws {
    let bytes = try f.data
    #expect(ImportDetect.format(of: ImportDetect.head(bytes)) == f.detects)
    #expect(ImportDetect.format(of: ImportDetect.head(bytes), name: "whatever.csv") == f.detects, "a name never changes what the bytes say")
}

@Test func detectionKeepsItsOldAnswersAndTheNewFormatsDoNotStealThem() {
    // The old table, unchanged.
    #expect(ImportDetect.format(of: d("Title,URL,Username,Password,Notes\n")) == .appleCSV)
    #expect(ImportDetect.format(of: d("{\"encrypted\": false, \"folders\": [], \"items\": []}")) == .bitwardenJSON)
    #expect(ImportDetect.format(of: d("{\"encrypted\": true, \"data\": \"x\", \"items\": []}")) == nil)
    #expect(ImportDetect.format(of: d("site,login,secret\n")) == nil)
    // A Proton Pass file holds "items" within its first 4 KB too; it must not read as Bitwarden.
    #expect(ImportDetect.format(of: d("{\"version\":\"1\",\"encrypted\":false,\"vaults\":{\"a\":{\"name\":\"v\",\"items\":[]}}}")) == .protonPassJSON)
    #expect(ImportDetect.format(of: d("{\"version\":\"1\",\"encrypted\":true,\"vaults\":{\"a\":{\"items\":[]}}}")) == nil)
    // 1Password's own words, with and without help from the name.
    #expect(ImportDetect.format(of: d("Title,Website,Username,Password\n")) == .onePasswordCSV)
    #expect(ImportDetect.format(of: d("Title,Url,Username,Password,Archived\n")) == .onePasswordCSV)
    #expect(ImportDetect.format(of: d("Title,Url,Username,Password,Tags\n")) == nil)
    #expect(ImportDetect.format(of: d("Title,Url,Username,Password,Tags\n"), name: "1Password Export.csv") == .onePasswordCSV)
    #expect(ImportDetect.format(of: d("Group,Title,Username,Password,URL,Notes\n")) == .keepassxcCSV)
    // A ZIP that is not a 1PUX is nothing, and is never read as text.
    #expect(ImportDetect.format(of: Data([0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0])) == nil)
}

// MARK: what each reader reads

@Test func appleReaderKeepsBomCrlfQuotedNewlinesDuplicatesAndCyrillic() throws {
    let b = try ImportParse.parse(try fixture("apple/apple-edge.csv"), as: .appleCSV)
    #expect(b.items.count == 5 && b.skipped == ["empty row": 1])
    #expect(b.items[0].title == "Пример банка" && str(b.items[0].field(.notes)) == "beleška, sa zarezom\r\nu drugom redu")
    #expect(str(b.items[3].field(.notes)) == "say \"hi\" to fixture-apple-note-1" && str(b.items[3].field(.otp))?.hasPrefix("otpauth://totp/") == true)
    #expect(b.items[1].field(.password)?.value == d("fixture-apple-pw-2") && b.items[2].field(.password)?.value == d("fixture-apple-pw-3"), "duplicates are kept for the merger")
}

@Test func chromeAndFirefoxReadersLeaveOutWhatTheyAlwaysDid() throws {
    let c = try ImportParse.parse(try fixture("chrome/chrome-edge.csv"), as: .chromeCSV)
    #expect(c.items.count == 4 && c.skipped == ["no password": 1] && c.items[1].title == "cyr.example.test")
    #expect(str(c.items[0].field(.notes)) == "line one\nline two, with a comma")
    let f = try ImportParse.parse(try fixture("firefox/firefox-edge.csv"), as: .firefoxCSV)
    #expect(f.items.count == 3 && f.dated && f.skipped == ["Firefox's own logins": 1, "no password": 1])
    #expect(f.items[0].changed == Date(timeIntervalSince1970: 1_700_000_900) && f.items[1].changed == Date(timeIntervalSince1970: 1_700_001_900))
}

@Test func bitwardenReadersKeepFoldersFieldsAndNeverPutTheTypeColumnInAMessage() throws {
    let c = try ImportParse.parse(try fixture("bitwarden-csv/bitwarden-csv-edge.csv"), as: .bitwardenCSV)
    #expect(c.items.count == 5 && c.skipped == ["Bitwarden card item (only in its JSON export)": 1])
    #expect(c.items[0].tags == ["Work"] && c.items[0].urls == ["https://a.example.test", "https://b.example.test"] && c.items[0].favourite)
    let odd = try ImportParse.parse(d("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,0,fixture-secret-in-type,x,,,0,,,,\n"), as: .bitwardenCSV)
    #expect(odd.skipped == ["Bitwarden other item (only in its JSON export)": 1], "the file's own text is not copied into a message")
    let j = try ImportParse.parse(try fixture("bitwarden-json/bitwarden-json-edge.json"), as: .bitwardenJSON)
    #expect(j.items.count == 5 && j.skipped == ["in Bitwarden's trash": 1])
    #expect(j.items[0].title == "Пример" && j.items[0].tags == ["Радно"] && j.items[0].history.map(\.value) == [d("fixture-bwjson-old-1")])
    #expect(j.items[0].fields.first { $0.label == "api token" }?.isHidden == true)
}

@Test func onePuxReaderReadsTheZipAndKeepsItsUnknownCategoryOutOfTheMessage() throws {
    let b = try ImportParse.parse(try fixture("onepux/onepux-edge.zip"), as: .onePUX)
    #expect(b.items.count == 3 && b.dated)
    #expect(b.skipped == ["in 1Password's trash": 1, "1Password category 999": 1])
    #expect(b.items[0].title == "Пример" && b.items[0].tags.contains("Лично") && b.items[0].history.map(\.value) == [d("fixture-1pux-old-1")])
    #expect(OnePUX.categoryName("fixture-pw") == "unknown" && OnePUX.categoryName("004") == "004" && OnePUX.categoryName(nil) == "none")
}

@Test func onePasswordCsvReadsLoginsAndNotesAndLeavesTheRest() throws {
    let b = try ImportParse.parse(try fixture("onepassword-csv/onepassword-csv-edge.csv"), as: .onePasswordCSV)
    #expect(b.items.count == 4 && !b.dated)
    #expect(b.skipped == ["1Password item of another kind (use the 1PUX export)": 1, "empty row": 1])
    let l = b.items[0]
    #expect(l.title == "Пример" && l.urls == ["https://op.example.test"] && l.favourite && !l.archived && l.tags == ["home", "fixture-tag"])
    #expect(str(l.field(.otp))?.hasPrefix("otpauth://totp/") == true && str(l.field(.password)) == "fixture-opcsv-pw-1")
    #expect(b.items[1].type == .note && str(b.items[1].field(.notes)) == "fixture-opcsv-note-1\r\nsecond line, with comma")
    #expect(b.items[2].archived && b.items[3].archived)
}

@Test func keePassXCReaderKeepsGroupsDatesAndTheOneTimeCodeAndSkipsTheRecycleBin() throws {
    let b = try ImportParse.parse(try fixture("keepassxc-csv/keepassxc-csv-edge.csv"), as: .keepassxcCSV)
    #expect(b.items.count == 4 && b.dated)
    #expect(b.skipped == ["in KeePassXC's recycle bin": 1, "empty row": 1])
    #expect(b.items[0].title == "Пример" && b.items[0].tags == ["Internet"] && b.items[1].tags.isEmpty)
    #expect(b.items[0].created == Date(timeIntervalSince1970: 1_704_103_200) && b.items[0].changed == Date(timeIntervalSince1970: 1_706_781_600))
    #expect(str(b.items[0].field(.otp))?.contains("secret=\(secret32)") == true, "a bare secret becomes an otpauth URI")
    #expect(str(b.items[1].field(.otp))?.hasPrefix("otpauth://totp/") == true)
}

@Test func protonPassReaderReadsLoginsNotesAndCardsAndCountsAliasesAndTheTrash() throws {
    let b = try ImportParse.parse(try fixture("pp-json/pp-edge.json"), as: .protonPassJSON)
    #expect(b.items.map(\.type) == [.login, .login, .login, .login, .note, .card] && b.dated)
    #expect(b.skipped == ["in Proton Pass's trash": 1, "Proton Pass aliases (email addresses, not logins)": 1])
    let l = b.items[0]
    #expect(l.title == "Пример" && str(l.field(.username)) == "pp" && l.urls == ["https://pp.example.test", "https://pp2.example.test"] && l.tags == ["Лично"])
    #expect(l.fields.first { $0.label == "Email" }.map { str($0) } == "pp@example.test", "email and username both kept")
    #expect(l.fields.first { $0.label == "api key" }?.isHidden == true && l.fields.first { $0.label == "Security answer" }?.isHidden == false)
    #expect(str(l.field(.otp))?.contains(secret32) == true && str(l.field(.notes)) == "fixture-proton-note-1\nsecond, line")
    let card = b.items[5]
    #expect(str(card.field(.expiry)) == "12/2030" && str(card.field(.code)) == "fixture-cvv-123")
    // The key-shaped field is offered to agents by shape alone, like Bitwarden's.
    let review = ImportReview(ImportMerge.merge([b], into: []))
    #expect(review.apiKeys.count == 1 && review.apiKeys[0].provider.contains("GitHub"))
}

@Test func protonPassReaderRefusesAnEncryptedExportAndNamesAPlace() {
    #expect(throws: ImportError.self) { try ImportParse.parse(d("{\"encrypted\": true, \"vaults\": {}}"), as: .protonPassJSON) }
    do { _ = try ImportParse.parse(d("{\n\"vaults\": {\n  oops fixture-p }}"), as: .protonPassJSON) } catch {
        let m = (error as? ImportError)?.description ?? ""
        #expect(m.contains("Proton Pass file") && m.contains("line 3"), "the source and the line, nothing else")
        #expect(!m.contains("fixture"))
    }
}

// MARK: generic CSV: mapping by header name, then by content

@Test func genericCsvMapsHeaderSynonymsAndSaysSo() throws {
    let bytes = try fixture("generic-csv/headered-synonyms.csv")
    let b = try ImportParse.parse(bytes, as: .genericCSV, mapping: ImportColumn.autoMap(bytes))
    #expect(b.items.count == 3 && b.skipped == ["empty row": 1])
    let r = try #require(b.columns)
    #expect(r.basis == .header && r.hasHeader)
    #expect(r.columns.map(\.target) == [.title, .url, .username, .password, .notes] && r.columns.map(\.number) == [1, 2, 3, 4, 5])
    #expect(b.items[0].urls == ["https://example.test"] && str(b.items[0].field(.notes)) == "fixture-gen-note-1, with comma")
    #expect(r.summary == "columns from the header: 1 title, 2 website, 3 username, 4 password, 5 notes")
}

@Test func headerSynonymsCoverEnglishVariantsIgnoringCaseSpacesAndPunctuation() {
    let cases: [(String, ImportColumn)] = [
        ("User Name", .username), ("user_name", .username), ("E-Mail Address", .username), ("Login Name", .username),
        ("Login URL", .url), ("Web Address", .url), ("WEBSITE", .url), ("Hostname", .url),
        ("Passwd", .password), ("PWD", .password), ("Login Password", .password), ("Passphrase", .password),
        ("TOTP Secret", .otp), ("One-Time Password", .otp), ("2FA", .otp),
        ("Comments", .notes), ("Memo", .notes), ("Item", .title), ("Account Name", .title), ("Category", .folder), ("Tag", .tags),
        ("Whatever", .skip), ("", .skip), ("   ", .skip),
    ]
    for (h, want) in cases { #expect(ImportColumn.guess(h) == want, "\(h)") }
}

@Test func genericCsvWithNoHeaderGuessesColumnsFromWhatTheCellsLookLike() throws {
    let b = try ImportParse.parse(try fixture("generic-csv/headerless.csv"), as: .genericCSV)
    let r = try #require(b.columns)
    #expect(r.basis == .content && !r.hasHeader)
    #expect(r.columns.map(\.target) == [.title, .url, .username, .password])
    #expect(r.columns.allSatisfy { $0.name == nil }, "the first row is data: none of it is echoed")
    #expect(r.columns.first { $0.target == .password }?.confidence == 100)
    #expect(b.items.count == 5 && b.items[0].title == "Пример" && str(b.items[0].field(.username)) == "gen@example.test")
    #expect(b.items[0].urls == ["https://a.example.test"] && str(b.items[2].field(.password)) == "fixture-gen-pw-5" && b.items[2].title == "Quoted, title")
    #expect(r.summary == "columns guessed from content, no header row: 1 title, 2 website, 3 username, 4 password")
}

@Test func genericCsvWithAHeaderWeDoNotKnowGuessesFromContentAndNeverEchoesTheNames() throws {
    let b = try ImportParse.parse(try fixture("generic-csv/unknown-header-names.csv"), as: .genericCSV)
    let r = try #require(b.columns)
    #expect(r.basis == .content && r.hasHeader && b.items.count == 3)
    #expect(r.columns.map(\.target) == [.url, .username, .password, .title] && r.columns.allSatisfy { $0.name == nil })
}

@Test func genericCsvWithNoPasswordLikeColumnIsNotAnExport() throws {
    #expect(throws: ImportError.self) { try ImportParse.parse(try fixture("generic-csv/not-logins.csv"), as: .genericCSV) }
    #expect(throws: ImportError.self) { try ImportParse.parse(d("site,user\nhttps://a.example.test,ann@example.test\nhttps://b.example.test,bob@example.test\n"), as: .genericCSV) }
    #expect(throws: ImportError.self) { try ImportParse.parse(Data(), as: .genericCSV) }
}

@Test func genericCsvAcceptsAColumnNumberMappingFromTheCaller() throws {
    let bytes = try fixture("generic-csv/headerless.csv")
    let b = try ImportParse.parse(bytes, as: .genericCSV, mapping: ["#2": .url, "#3": .username, "#4": .password])
    #expect(b.items.count == 5 && b.items[0].title == "a.example.test" && b.columns?.hasHeader == false && b.columns?.basis == .header)
}

@Test func theCellShapesTellAnAddressFromASecret() {
    #expect(Shape.looksLikeURL("https://a.example.test/x?y=1") && Shape.looksLikeURL("www.example.test") && Shape.looksLikeURL("android://hash@com.example.app/"))
    #expect(!Shape.looksLikeURL("ann@example.test") && !Shape.looksLikeURL("two words.test") && !Shape.looksLikeURL("fixture-pw-1") && !Shape.looksLikeURL("1.2"))
    #expect(Shape.looksLikeEmail("ann@example.test") && !Shape.looksLikeEmail("ann@example") && !Shape.looksLikeEmail("a b@example.test") && !Shape.looksLikeEmail("@example.test"))
    #expect(Shape.looksRandom("fixture-pw-1") && Shape.looksRandom("Xk9#mQ2$vL") && !Shape.looksRandom("Password") && !Shape.looksRandom("short1!") && !Shape.looksRandom("has space 123"))
    #expect(Shape.looksLikeCode(secret32) && Shape.looksLikeCode("otpauth://totp/x?secret=\(secret32)") && !Shape.looksLikeCode("fixture-pw-1"))
}

// MARK: the engine: a guess is shown, and stored only when accepted

private var helperURL: URL? {
    let dir = Bundle(for: ReadersHelperLocator.self).bundleURL.deletingLastPathComponent()
    let u = dir.appendingPathComponent("hushporter-import-helper")
    return FileManager.default.isExecutableFile(atPath: u.path) ? u : nil
}
private final class ReadersHelperLocator {}

private func workspace() throws -> (folder: URL, store: ItemStore) {
    let t = FileManager.default.temporaryDirectory
    let folder = try ImportFolder.prepare(t.appendingPathComponent("hp-readers-\(StoreKeyring.newId())"))
    let store = try ItemStore(dir: t.appendingPathComponent("hp-readers-store-\(StoreKeyring.newId())"), keys: MemoryKeySource())
    return (folder, store)
}

@Test func theEngineShowsAContentGuessAndStoresNothingUntilItIsAccepted() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    let (folder, store) = try workspace()
    func place(_ name: String) throws -> URL { let u = folder.appendingPathComponent(name); try (try fixture("generic-csv/headerless.csv")).write(to: u); return u }

    var shown: ImportReview?
    let refused = try ImportEngine.run(files: [try place("Passwords.csv")], store: store, helper: helper, folder: folder,
                                       mapping: { ImportColumn.autoMap($0) }) { r in shown = r; return ImportEngine.Choices() }
    #expect(shown?.hasGuessedColumns == true && shown?.columnMaps.first?.report.basis == .content)
    #expect(shown?.columnMaps.first?.app == "CSV file" && shown?.byType == [.login: 4], "the review counts what it would write, before it writes")
    #expect(refused.cancelled && refused.guessNotAccepted && refused.imported == 0)
    #expect(try store.items().isEmpty, "a guess is not stored")
    #expect(refused.cleanup.map(\.deleted) == [true], "the file is shredded either way")

    let landed = try ImportEngine.run(files: [try place("Passwords.csv")], store: store, helper: helper, folder: folder,
                                      mapping: { ImportColumn.autoMap($0) }) { _ in ImportEngine.Choices(acceptGuessedColumns: true) }
    #expect(!landed.cancelled && landed.imported == 4 && landed.written?.columnMaps.first?.report.columns.count == 4)
    #expect(try store.items().count == 4, "the duplicate pair merged")
}

@Test func aHeaderMappingNeedsNoAcceptanceButIsStillShown() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    let (folder, store) = try workspace()
    let u = folder.appendingPathComponent("Passwords.csv")
    try (try fixture("generic-csv/headered-synonyms.csv")).write(to: u)
    var shown: ImportReview?
    let out = try ImportEngine.run(files: [u], store: store, helper: helper, folder: folder, mapping: { ImportColumn.autoMap($0) }) { r in
        shown = r; return ImportEngine.Choices()
    }
    #expect(shown?.hasGuessedColumns == false && shown?.columnMaps.first?.report.basis == .header)
    #expect(!out.cancelled && out.imported == 2)
}

@Test func theEngineStillRefusesAFileNoReaderKnowsWhenGenericCsvIsNotAllowed() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    let (folder, store) = try workspace()
    let u = folder.appendingPathComponent("Passwords.csv")
    try (try fixture("generic-csv/headerless.csv")).write(to: u)
    #expect(throws: ImportError.self) { try ImportEngine.run(files: [u], store: store, helper: helper, folder: folder) { _ in ImportEngine.Choices(acceptGuessedColumns: true) } }
    #expect(try store.items().isEmpty)
}

@Test func theEngineImportsEveryNewFormatThroughTheHelper() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    for (path, app, count) in [("onepassword-csv/onepassword-csv-edge.csv", "1Password", 3), ("keepassxc-csv/keepassxc-csv-edge.csv", "KeePassXC", 3),
                               ("pp-json/pp-edge.json", "Proton Pass", 5), ("onepux/onepux-edge.zip", "1Password", 2)] {
        let (folder, store) = try workspace()
        let u = folder.appendingPathComponent(URL(fileURLWithPath: path).lastPathComponent)
        try (try fixture(path)).write(to: u)
        var shown: ImportReview?
        let out = try ImportEngine.run(files: [u], store: store, helper: helper, folder: folder) { r in shown = r; return ImportEngine.Choices() }
        #expect(shown?.sources.first?.app == app && !out.cancelled, "\(path)")
        #expect(out.imported == count, "\(path): same site and username merge")
        #expect(shown?.columnMaps.isEmpty == true)
    }
}

// MARK: a huge field

@Test func aHugeFieldIsReadInBoundedTimeByTheCsvAndJsonReaders() throws {
    let big = String(repeating: "fixture-huge-0123456789 ", count: 250_000)   // 6 MB
    let t0 = Date()
    let csv = try ImportParse.parse(d("Title,URL,Username,Password,Notes\nHuge,https://h.example.test,u,fixture-huge-pw,\"\(big)\"\n"), as: .appleCSV)
    #expect(csv.items.count == 1 && csv.items[0].field(.notes)?.value.count == big.utf8.count)
    let json = try ImportParse.parse(d("{\"vaults\":{\"a\":{\"name\":\"v\",\"items\":[{\"itemId\":\"1\",\"state\":1,\"data\":{\"metadata\":{\"name\":\"Huge\",\"note\":\"\(big)\"},\"type\":\"note\",\"content\":{}}}]}}}"), as: .protonPassJSON)
    #expect(json.items.count == 1 && json.items[0].field(.notes)?.value.count == big.utf8.count)
    #expect(Date().timeIntervalSince(t0) < 20, "bounded")
    #expect(throws: ImportError.self) { try ImportParse.parse(d("a,b\n\"" + big), as: .genericCSV) }
}

@Test func errorsNameALineAndAColumnAndNeverAValue() {
    do { _ = try ImportParse.parse(d("Title,URL,Username,Password,Notes\nok,https://a.example.test,u,fixture-q1,\nx,y,z,\"fixture-q2 never closed\n"), as: .appleCSV); Issue.record("should throw") } catch {
        let m = (error as? ImportError)?.description ?? ""
        #expect(m.contains("Apple Passwords file: a quoted field never ends, opened at line 3, column 7"), "\(m.contains("fixture") ? "leak" : m)")
        #expect(!m.contains("fixture"))
    }
    do { _ = try CSV.parse(Data([0x61, 0x2C, 0xFF, 0x0A])); Issue.record("should throw") } catch {
        #expect("\(error)".contains("not UTF-8, line 1, column 3"))
    }
}

// MARK: a fuzz case per reader

private struct SplitMix64: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// One to four seeded changes: cut short, flip bytes, insert a quote, NUL, comma, newline or brace, delete a stretch,
/// repeat a stretch. The same seed always gives the same bytes.
private func mutate(_ data: Data, seed: UInt64) -> Data {
    var rng = SplitMix64(state: seed)
    var b = [UInt8](data)
    for _ in 0..<Int.random(in: 1...4, using: &rng) where !b.isEmpty {
        switch Int.random(in: 0..<6, using: &rng) {
        case 0: b.removeSubrange(Int.random(in: 0..<b.count, using: &rng)...)
        case 1: for _ in 0..<Int.random(in: 1...8, using: &rng) { b[Int.random(in: 0..<b.count, using: &rng)] ^= UInt8.random(in: 1...255, using: &rng) }
        case 2: b.insert([0x22, 0x00, 0x2C, 0x0A, 0x0D, 0x7B, 0x5D, 0xFF].randomElement(using: &rng)!, at: Int.random(in: 0...b.count, using: &rng))
        case 3:
            let lo = Int.random(in: 0..<b.count, using: &rng)
            b.removeSubrange(lo..<min(b.count, lo + Int.random(in: 1...64, using: &rng)))
        case 4:
            let lo = Int.random(in: 0..<b.count, using: &rng)
            b.insert(contentsOf: b[lo..<min(b.count, lo + Int.random(in: 1...64, using: &rng))], at: lo)
        default: for _ in 0..<Int.random(in: 1...6, using: &rng) { b.insert(0x22, at: Int.random(in: 0...b.count, using: &rng)) }
        }
    }
    return Data(b)
}

@Test(arguments: fixtures) private func seededMutationsNeverCrashStallOrLeakAValueIntoAnError(_ f: Fix) throws {
    let original = try f.data
    let needles = values(try f.parse(original))
    #expect(needles.count >= 3, "positive control: the fixture holds values the check can look for")
    var seed: UInt64 = 0xC0FFEE
    for u in f.path.utf8 { seed = seed &* 31 &+ UInt64(u) }
    var failed = 0, parsed = 0
    var slowest = 0.0
    for i in 0..<150 {
        let bytes = mutate(original, seed: seed &+ UInt64(i))
        let t0 = Date()
        do { _ = try f.parse(bytes); parsed += 1 } catch {
            failed += 1
            for w in words(error) { #expect(leaks(w, needles).isEmpty, "\(f.path) #\(i): an error carries a fixture value") }
        }
        _ = ImportDetect.format(of: ImportDetect.head(bytes))
        slowest = max(slowest, Date().timeIntervalSince(t0))
    }
    #expect(slowest < 2, "\(f.path): slowest mutation \(slowest)s")
    #expect(failed + parsed == 150 && failed > 0, "\(f.path): the mutations reach the error paths")
    // The mutation is deterministic: the same seed twice gives the same bytes.
    #expect(mutate(original, seed: seed) == mutate(original, seed: seed))
}

// MARK: the leak check

@Test func noFixtureValueSurfacesInAnyErrorOrStringTheEngineProduces() throws {
    guard let helper = helperURL else { Issue.record("build the helper first: swift build"); return }
    var strings: [String] = []
    var allNeedles = Set<String>()
    var found = 0
    for f in fixtures {
        let original = try f.data
        let needles = values(try f.parse(original))
        allNeedles.formUnion(needles)
        // Whole, then cut short at 60% (a half-written file), through the real helper process.
        for (variant, bytes) in [("whole", original), ("cut", original.prefix(original.count * 6 / 10))] {
            let (folder, store) = try workspace()
            let ext = URL(fileURLWithPath: f.path).pathExtension
            let u = folder.appendingPathComponent("Passwords-\(variant).\(ext)")
            try Data(bytes).write(to: u)
            do {
                let out = try ImportEngine.run(files: [u], store: store, helper: helper, folder: folder, mapping: { ImportColumn.autoMap($0) }) { r in
                    strings.append(String(describing: r)); strings.append(String(describing: r.columnMaps)); strings.append(r.columnMaps.map { $0.report.summary }.joined())
                    return ImportEngine.Choices(agentKeys: r.apiKeys, acceptGuessedColumns: true)
                }
                strings.append(out.summary); strings.append(String(describing: out.written)); strings.append(String(describing: out.byType))
                found += out.imported
            } catch { strings += words(error) }
        }
        // The batch's own report strings: what was left out and why.
        if let b = try? f.parse(original) { strings += b.skipped.keys; strings.append(String(describing: b.columns)) }
    }
    #expect(found > 0 && !allNeedles.isEmpty)
    for s in strings { #expect(leaks(s, Array(allNeedles)).isEmpty, "a fixture value reached a string the engine produced") }
    // Positive control: the same search finds a value where one is, in a planted string and in the parsed items.
    let any = try #require(allNeedles.sorted().first)
    #expect(leaks("boom: \(any) ends", Array(allNeedles)) == [any])
    let held = try fixtures.flatMap { try values($0.parse($0.data)) }
    #expect(Set(held).isSuperset(of: allNeedles) && !held.isEmpty, "the search sees the values in the parsed items")
}

// MARK: sniffing JSON by the catalog's rule (import spec 15.2)

@Test func onlyABitwardenShapedJsonIsReadAsBitwarden() {
    // Enpass and Psono hold "items" too, and used to be called Bitwarden and then fail as "not a Bitwarden export".
    #expect(ImportDetect.format(of: d("{\"folders\":[],\"items\":[{\"category\":\"login\",\"fields\":[{\"type\":\"username\",\"value\":\"x\"}]}]}")) == nil)
    #expect(ImportDetect.format(of: d("{\"items\":[{\"type\":\"website\",\"name\":\"x\"}]}")) == nil, "no \"encrypted\": false")
    #expect(ImportDetect.format(of: d("{\"encrypted\":false,\"items\":[{\"type\":\"login\",\"name\":\"x\"}]}")) == nil, "the first item's type is text, not a number")
    #expect(ImportDetect.format(of: d("{\"encrypted\":false,\"folders\":[],\"items\":[{\"id\":\"a\",\"type\":1,\"name\":\"x\"}]}")) == .bitwardenJSON)
    #expect(ImportDetect.format(of: d("{\"encrypted\": false, \"folders\": [], \"items\": []}")) == .bitwardenJSON, "an empty vault has no first item to check")
}
