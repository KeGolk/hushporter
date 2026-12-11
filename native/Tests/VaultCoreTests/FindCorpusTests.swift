import Foundation
import Testing
@testable import VaultCore

// The scanner's fixture corpus (scanner/fixtures) run through the Swift finder. `scanner/tools/check.py --fill DIR` writes a
// fake HOME of 48 files filled with fake values, and DIR.values.json (mode 0600) with the values by file and token id.
// These tests read that fake HOME and never any real file. Output carries file names, token ids, kinds and names: never a
// value. The leak check at the end has a positive control: the values file itself must match.

/// A filled fake HOME and what each of its files is expected to give.
struct FindCorpus {
    struct Want: Equatable {
        var token: String, kind: String, provider: String?, name: String, confidence: String, status: String
    }
    struct Entry {
        var path: String
        var zshMeta: Bool
        var want: [Want]
    }

    let base: URL
    var home: URL { base.appendingPathComponent("home") }
    var valuesFile: URL { base.appendingPathComponent("home.values.json") }
    let entries: [Entry]
    let values: [String: [String: String]]

    static var repoRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    /// Runs check.py --fill into a new temp folder. The fake values exist only there.
    static func fill() throws -> FindCorpus {
        let base = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("hp-find-corpus-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        p.arguments = ["python3", "-I", repoRoot.appendingPathComponent("scanner/tools/check.py").path, "--fill", base.appendingPathComponent("home").path]
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw CocoaError(.fileReadUnknown) }
        let expectedData = try Data(contentsOf: repoRoot.appendingPathComponent("scanner/fixtures/expected.json"))
        let expected = try JSONSerialization.jsonObject(with: expectedData) as! [String: Any]
        let entries = (expected["files"] as! [[String: Any]]).map { f -> Entry in
            Entry(path: f["path"] as! String, zshMeta: (f["fileEncoding"] as? String) == "zsh-meta",
                  want: (f["findings"] as! [[String: Any]]).map {
                      Want(token: $0["token"] as! String, kind: $0["kind"] as! String, provider: $0["provider"] as? String,
                           name: $0["name"] as! String, confidence: $0["confidence"] as! String, status: $0["status"] as! String)
                  })
        }
        let vals = try JSONSerialization.jsonObject(with: Data(contentsOf: base.appendingPathComponent("home.values.json"))) as! [String: [String: String]]
        return FindCorpus(base: base, entries: entries, values: vals)
    }

    func remove() { try? FileManager.default.removeItem(at: base) }

    var expectedCount: Int { entries.reduce(0) { $0 + $1.want.count } }

    /// The token whose value a finding's byte range gives back, read from the file as written: the range is decoded the
    /// ways the corpus encodes values (zsh meta bytes, base64, docker `user:value`, percent, JSON and TOML escapes).
    func token(of f: SecretFinding) -> String? {
        guard let entry = entries.first(where: { $0.path == f.path }), let vals = values[f.path],
              let file = try? Data(contentsOf: home.appendingPathComponent(f.path)), f.end <= file.count else { return nil }
        var raw = [UInt8](file[f.start..<f.end])
        if entry.zshMeta { raw = Self.unmetafy(raw) }
        var forms: [[UInt8]] = [raw]
        if let d = Data(base64Encoded: Data(raw)) {
            forms.append([UInt8](d))
            if let c = d.firstIndex(of: 0x3A) { forms.append([UInt8](d[(c + 1)...])) }
        }
        let s = String(decoding: raw, as: UTF8.self)
        if let pct = s.removingPercentEncoding { forms.append(Array(pct.utf8)) }
        if let j = try? JSONSerialization.jsonObject(with: Data(("\"" + s + "\"").utf8), options: .fragmentsAllowed) as? String { forms.append(Array(j.utf8)) }
        forms.append(Array(s.replacingOccurrences(of: "\\\"", with: "\"").replacingOccurrences(of: "\\\\", with: "\\").utf8))
        return vals.first { kv in forms.contains(Array(kv.value.utf8)) }?.key
    }

    static func unmetafy(_ b: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        var i = 0
        while i < b.count {
            if b[i] == 0x83, i + 1 < b.count { out.append(b[i + 1] ^ 0x20); i += 2 } else { out.append(b[i]); i += 1 }
        }
        return out
    }

    /// Findings against expected.json, as a list of problems (empty when they match). Names, kinds and token ids only.
    func problems(_ findings: [SecretFinding]) -> [String] {
        var out: [String] = []
        var got: [String: [Want]] = [:]
        for f in findings {
            guard let t = token(of: f) else { out.append("\(f.path): a \(f.kind) finding named \(f.name ?? "-") matches no planted value"); continue }
            if t.hasPrefix("n") { out.append("\(f.path): the negative \(t) was found as \(f.kind)"); continue }
            got[f.path, default: []].append(Want(token: t, kind: f.kind, provider: f.provider, name: f.name ?? "", confidence: f.confidence.rawValue, status: f.status.rawValue))
        }
        for e in entries {
            let a = (got[e.path] ?? []).sorted { $0.token < $1.token }, b = e.want.sorted { $0.token < $1.token }
            if a != b {
                for w in b where !a.contains(w) { out.append("\(e.path): wanted \(w.token) as \(w.kind) \(w.name) \(w.confidence) \(w.status); got " + (a.first { $0.token == w.token }.map { "\($0.kind) \($0.name) \($0.provider ?? "-") \($0.confidence) \($0.status)" } ?? "nothing")) }
                for g in a where !b.contains(g) && !b.contains(where: { $0.token == g.token }) { out.append("\(e.path): extra \(g.token) as \(g.kind) \(g.name)") }
            }
        }
        return out
    }

    /// The ways a value could sit in a JSON or plain output: as it is, JSON-escaped (also with `\/`), and escaped the way
    /// Python writes the values file (every non-ASCII character as \uXXXX).
    static func forms(of value: String) -> [Data] {
        func body(_ options: JSONEncoder.OutputFormatting) -> String {
            let enc = JSONEncoder()
            enc.outputFormatting = options
            return (try? enc.encode(value)).map { String(decoding: $0.dropFirst().dropLast(), as: UTF8.self) } ?? value
        }
        let plain = body([.withoutEscapingSlashes])
        var py = ""
        for u in plain.unicodeScalars { if u.value > 0x7F { py += String(format: "\\u%04x", u.value) } else { py.unicodeScalars.append(u) } }
        return [value, body([]), plain, py].map { Data($0.utf8) }
    }

    /// Token ids of the values found in `data` in any of those forms: what a leak check looks for.
    func leaked(in data: Data) -> [String] {
        values.flatMap { path, v in v.compactMap { (tid, value) in Self.forms(of: value).contains { data.range(of: $0) != nil } ? "\(path):\(tid)" : nil } }
    }
}

private final class FindHelperLocator {}

/// The debug helper next to the test bundle, as the import tests find it.
var findHelperURL: URL? {
    let u = Bundle(for: FindHelperLocator.self).bundleURL.deletingLastPathComponent().appendingPathComponent("hushporter-import-helper")
    return FileManager.default.isExecutableFile(atPath: u.path) ? u : nil
}

let findTestKey = Data((0..<32).map { UInt8($0 &* 7 &+ 3) })

@Test func corpusIsFoundInProcess() throws {
    let corpus = try FindCorpus.fill()
    defer { corpus.remove() }
    #expect(corpus.expectedCount == 74)
    let r = try FindScan.run(home: corpus.home.path, scope: .everything, key: findTestKey) { try FindCore.run(files: $0, key: findTestKey) }
    let problems = corpus.problems(r.findings)
    #expect(problems.isEmpty, "\(problems.joined(separator: "\n"))")
    #expect(r.findings.count == 74, "found \(r.findings.count) of 74")
    #expect(r.stats.files == corpus.entries.count && !r.stats.budgetReached, "read \(r.stats.files) of \(corpus.entries.count) files")
}

@Test func quickScopeReadsTheKnownPlacesOnly() throws {
    let corpus = try FindCorpus.fill()
    defer { corpus.remove() }
    let r = try FindScan.run(home: corpus.home.path, scope: .quick, key: findTestKey) { try FindCore.run(files: $0, key: findTestKey) }
    let projects = r.findings.filter { $0.path.hasPrefix("Projects/") }
    #expect(projects.isEmpty)
    // History files and project files are not known places; every other fixture file is.
    let known = corpus.entries.filter { !$0.path.hasPrefix("Projects/") && !$0.path.hasSuffix("_history") }
    #expect(r.findings.count == known.reduce(0) { $0 + $1.want.count })
    #expect(r.stats.files <= known.count + 1)
}

@Test func foldersScopeWalksOnlyThoseFolders() throws {
    let corpus = try FindCorpus.fill()
    defer { corpus.remove() }
    let r = try FindScan.run(home: corpus.home.path, scope: .folders([corpus.home.appendingPathComponent("Projects/site").path]), key: findTestKey) {
        try FindCore.run(files: $0, key: findTestKey)
    }
    #expect(Set(r.findings.map(\.path)) == ["Projects/site/.env", "Projects/site/.dev.vars"])
    #expect(r.findings.count == 7)
}

@Test func corpusThroughTheSandboxedHelperGivesTheSameFindings() throws {
    guard let helper = findHelperURL else { Issue.record("build the helper first: swift build"); return }
    let corpus = try FindCorpus.fill()
    defer { corpus.remove() }
    let viaHelper = try FindScan.run(home: corpus.home.path, scope: .everything, key: findTestKey) { files in
        guard case .found(let r) = try ImportHelper.run(.find(files: files, key: findTestKey, decoys: []), helper: helper) else { throw ImportError.reader("no reply") }
        return r
    }
    let inProcess = try FindScan.run(home: corpus.home.path, scope: .everything, key: findTestKey) { try FindCore.run(files: $0, key: findTestKey) }
    #expect(corpus.problems(viaHelper.findings).isEmpty)
    #expect(viaHelper.findings == inProcess.findings)
}

@Test func noFindingAndNoOutputHoldsAValue() throws {
    guard let helper = findHelperURL else { Issue.record("build the helper first: swift build"); return }
    let corpus = try FindCorpus.fill()
    defer { corpus.remove() }
    #expect(corpus.values.values.reduce(0) { $0 + $1.count } > 80)
    // Positive control: the values file holds every value, so the check is able to see one.
    let valuesBytes = try Data(contentsOf: corpus.valuesFile)
    let planted = corpus.leaked(in: valuesBytes)
    #expect(planted.count == corpus.values.values.reduce(0) { $0 + $1.count }, "the control sees \(planted.count) values")
    // A file of the fake HOME also matches, and so does a finding's output once a value is put into it.
    let sample = try Data(contentsOf: corpus.home.appendingPathComponent(".zshrc"))
    #expect(!corpus.leaked(in: sample).isEmpty)

    var replies: [Data] = []
    let r = try FindScan.run(home: corpus.home.path, scope: .everything, key: findTestKey) { files in
        guard case .found(let results) = try ImportHelper.run(.find(files: files, key: findTestKey, decoys: []), helper: helper) else { throw ImportError.reader("no reply") }
        let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys]
        replies.append(try enc.encode(results))
        return results
    }
    let json = JSONEncoder(); json.outputFormatting = [.sortedKeys, .prettyPrinted]
    var outputs: [Data] = replies
    outputs.append(try json.encode(r.findings))
    outputs.append(Data(String(describing: r.findings).utf8))
    outputs.append(Data(String(describing: r.stats).utf8))
    outputs.append(Data(String(describing: FindGroup.group(r.findings)).utf8))
    for o in outputs { #expect(corpus.leaked(in: o).isEmpty, "a value is in the output: \(corpus.leaked(in: o).prefix(3))") }
    // The control again, on the output side: the same check on an output with one value added must trip.
    let aValue = corpus.values.values.first { !$0.isEmpty }!.values.first!
    #expect(!corpus.leaked(in: outputs[0] + Data(aValue.utf8)).isEmpty)
}
