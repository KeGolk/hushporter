import Foundation
import Testing
@testable import VaultCore

// The import corpus (importer/, import spec 19.2) run through the Swift readers, built like FindCorpusTests:
// `importer/tools/check.py --fill DIR` writes the fixtures filled with made-up values and DIR.values.json (mode 0600) with
// the values by fixture and token. For every fixture a Swift reader reads, `ImportDetect.format(of:)` must equal the
// catalog's `detect`, the parsed items must equal `items` in any order, and the left-out count must equal
// `skippedCount`. Messages name fixtures, tokens and fields, never a value. The corpus comes from the importer/ folder of
// the catalog PR; where that folder is not in the tree these tests are reported as skipped by their trait.

private struct ImportCorpus {
    struct Fixture {
        var id: String, format: String, path: String
        var detect: [String]
        var items: [[String: Any]]?
        var skippedCount: Int
    }

    let base: URL
    let fixtures: [Fixture]
    let values: [String: [String: String]]

    static var repoRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }
    static var checker: URL { repoRoot.appendingPathComponent("importer/tools/check.py") }
    static var available: Bool { FileManager.default.fileExists(atPath: checker.path) }

    static func fill() throws -> ImportCorpus {
        let base = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("hp-import-corpus-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        p.arguments = ["python3", "-I", checker.path, "--fill", base.appendingPathComponent("files").path]
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw CocoaError(.fileReadUnknown) }
        let expected = try JSONSerialization.jsonObject(with: Data(contentsOf: repoRoot.appendingPathComponent("importer/fixtures/expected.json"))) as! [String: Any]
        let fixtures = (expected["fixtures"] as! [[String: Any]]).map {
            Fixture(id: $0["id"] as! String, format: $0["format"] as! String, path: $0["path"] as! String, detect: $0["detect"] as! [String],
                    items: $0["items"] as? [[String: Any]], skippedCount: $0["skippedCount"] as! Int)
        }
        let vals = try JSONSerialization.jsonObject(with: Data(contentsOf: base.appendingPathComponent("files.values.json"))) as! [String: [String: String]]
        return ImportCorpus(base: base, fixtures: fixtures, values: vals)
    }

    func remove() { try? FileManager.default.removeItem(at: base) }
    func data(_ f: Fixture) throws -> Data { try Data(contentsOf: base.appendingPathComponent("files").appendingPathComponent(f.path)) }

    /// `$t1` and `$n2` inside text become the fixture's made-up values.
    func fill(_ s: String, _ f: Fixture) -> String {
        var out = s
        for (token, v) in values[f.id] ?? [:] { out = out.replacingOccurrences(of: "$" + token, with: v) }
        return out
    }
}

/// An item in the corpus's neutral shape: type, title, URLs, typed fields by purpose (a one-time code as its base32 secret),
/// custom fields by label, tags. Comparing these says nothing of ids, dates or history.
private struct Neutral: Hashable {
    var type: String, title: String, urls: [String]
    var fields: [String: String], custom: [String: String], tags: Set<String>

    init(_ i: VaultItem) {
        type = i.type.rawValue; title = i.title; urls = i.urls; tags = Set(i.tags)
        fields = [:]; custom = [:]
        for f in i.fields where !f.value.isEmpty && f.kind != .passkey {
            let v = String(decoding: f.value, as: UTF8.self)
            if let p = f.purpose { fields[p.rawValue] = p == .otp ? Self.secret(v) : v } else { custom[f.label] = v }
        }
    }

    init(_ w: [String: Any], _ fill: (String) -> String) {
        type = w["type"] as! String; title = fill(w["title"] as! String); urls = (w["urls"] as? [String] ?? []).map(fill)
        fields = (w["fields"] as? [String: String] ?? [:]).mapValues(fill)
        custom = (w["custom"] as? [String: String] ?? [:]).mapValues(fill)
        tags = Set(w["tags"] as? [String] ?? [])
    }

    static func secret(_ uri: String) -> String {
        uri.components(separatedBy: "secret=").dropFirst().first?.components(separatedBy: "&").first ?? uri
    }

    /// Which parts differ, by name only.
    func differences(from o: Neutral) -> [String] {
        var out: [String] = []
        if type != o.type { out.append("type") }
        if title != o.title { out.append("title") }
        if urls != o.urls { out.append("urls") }
        if tags != o.tags { out.append("tags") }
        for k in Set(fields.keys).union(o.fields.keys) where fields[k] != o.fields[k] { out.append("field \(k)") }
        for k in Set(custom.keys).union(o.custom.keys) where custom[k] != o.custom[k] { out.append("custom \(k)") }
        return out
    }
}

/// The catalog formats a Swift reader reads today. A fixture for any other format is checked for its sniff only.
private let readCatalogIDs: Set<String> = ["apple-csv", "chrome-csv", "firefox-csv", "bitwarden-csv", "bitwarden-json", "onepux",
                                          "onepassword-csv", "keepassxc-csv", "proton-pass-json", "generic-csv"]

@Test(.enabled(if: ImportCorpus.available, "needs importer/ from the catalog PR"))
func everyCorpusFixtureIsSniffedAsTheCatalogSaysAndParsedToTheCatalogsItems() throws {
    let c = try ImportCorpus.fill()
    defer { c.remove() }
    var checked: Set<String> = [], problems: [String] = []
    for f in c.fixtures {
        let bytes = try c.data(f)
        let reader = f.detect.first.flatMap { id in ImportReaders.all.first { $0.catalogID == id } }
        let sniffed = ImportDetect.format(of: ImportDetect.head(bytes))
        // A format with no Swift reader yet must not be sniffed as another one (the Enpass and Psono finding).
        if sniffed != reader?.format { problems.append("\(f.id): sniffed \(sniffed?.rawValue ?? "nothing"), the catalog says \(f.detect)") }
        guard let want = f.items else { continue }
        let rd = ImportReaders.all.first { $0.catalogID == f.format }
        guard let rd else { continue }
        checked.insert(f.format)
        do {
            let b = try ImportParse.parse(bytes, as: rd.format, mapping: rd.format == .genericCSV ? ImportColumn.autoMap(bytes) : nil)
            let got = b.items.map(Neutral.init), expected = want.map { Neutral($0, { c.fill($0, f) }) }
            if got.count != expected.count { problems.append("\(f.id): \(got.count) items, expected \(expected.count)") }
            else if Set(got) != Set(expected) {
                let unmatched = expected.filter { !Set(got).contains($0) }
                for e in unmatched {
                    let near = got.min { $0.differences(from: e).count < $1.differences(from: e).count }
                    problems.append("\(f.id): an item differs in \(near.map { $0.differences(from: e) } ?? ["everything"])")
                }
            }
            let left = b.skipped.values.reduce(0, +)
            if left != f.skippedCount { problems.append("\(f.id): \(left) left out, expected \(f.skippedCount)") }
        } catch { problems.append("\(f.id): the reader threw: \((error as? ImportError)?.description ?? "an error")") }
    }
    #expect(problems.isEmpty, "\(problems.joined(separator: "; "))")
    #expect(checked == readCatalogIDs, "every format a reader claims is covered by a fixture: \(readCatalogIDs.subtracting(checked)) missing")
}

@Test(.enabled(if: ImportCorpus.available, "needs importer/ from the catalog PR"))
func noCorpusValueReachesAnErrorOrAReportStringAndTheSearchCanSeeThem() throws {
    let c = try ImportCorpus.fill()
    defer { c.remove() }
    var strings: [String] = [], needles = Set<String>()
    for f in c.fixtures {
        let bytes = try c.data(f)
        needles.formUnion((c.values[f.id] ?? [:]).values.filter { $0.utf8.count >= 8 })
        guard let rd = ImportReaders.all.first(where: { $0.catalogID == f.format }), f.items != nil else { continue }
        let mapping = rd.format == .genericCSV ? ImportColumn.autoMap(bytes) : nil
        if let b = try? ImportParse.parse(bytes, as: rd.format, mapping: mapping) { strings += b.skipped.keys; strings.append(String(describing: b.columns)) }
        // The same file cut short and with a byte changed: whatever error comes back, it carries no value.
        for cut in [bytes.prefix(bytes.count / 2), bytes.prefix(bytes.count - 1) + Data([0x22, 0x00])] {
            do { _ = try ImportParse.parse(Data(cut), as: rd.format, mapping: mapping) } catch {
                strings += [String(describing: error), String(reflecting: error), (error as? ImportError)?.description ?? ""]
            }
        }
    }
    #expect(!needles.isEmpty && !strings.isEmpty)
    for s in strings { #expect(!needles.contains { s.contains($0) }, "a corpus value reached a string the readers produced") }
    // Positive control: the same search finds a value in the values file.
    let file = try String(contentsOf: c.base.appendingPathComponent("files.values.json"), encoding: .utf8)
    #expect(needles.contains { file.contains($0) }, "the search can see the values")
}

@Test func theCatalogAndTheReaderTableAgree() throws {
    let catalog = ImportCatalog.shared
    #expect(catalog.rows.count >= 60, "the catalog is compiled in")
    for r in ImportReaders.all {
        let row = try #require(catalog.row(r.catalogID), "\(r.catalogID) has a catalog row")
        if let s = row.swift { #expect(s == r.format.rawValue, "\(r.catalogID): the row names \(s)") }
    }
    // Rows Swift already reads and has no file reader for: the browser database, the encrypted Bitwarden file, .env files.
    let unread = Set(catalog.rows.filter { $0.status == "built" }.map(\.id)).subtracting(ImportReaders.all.map(\.catalogID))
    #expect(unread == ["chromium-direct", "bitwarden-encrypted", "dotenv"])
    // Each header the catalog lists is sniffed as that row's reader, and by nothing else.
    for r in ImportReaders.all {
        guard let row = catalog.row(r.catalogID) else { continue }
        for header in row.csvHeaders + (row.csvHeaderAll.map { [$0] } ?? []) {
            let line = header.map { $0.contains(",") ? "\"\($0)\"" : $0 }.joined(separator: ",") + "\n"
            #expect(ImportDetect.format(of: Data(line.utf8)) == r.format, "\(r.catalogID): \(header.joined(separator: ","))")
        }
    }
}
