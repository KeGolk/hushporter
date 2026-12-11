import Foundation
import Testing
@testable import VaultCore

// `hushporter find` as a process: the debug build next to the test bundle, run on the fake HOME of the corpus only. The test
// sets HUSHPORTER_TEST_HOME (honoured in debug builds only) and HOME to the fake folder, so no real file is in reach.

private final class CommandLocator {}

/// The debug `hushporter` next to the test bundle.
private var findCommandURL: URL? {
    let u = Bundle(for: CommandLocator.self).bundleURL.deletingLastPathComponent().appendingPathComponent("hushporter")
    return FileManager.default.isExecutableFile(atPath: u.path) ? u : nil
}

private func runFind(_ home: URL, _ args: [String]) throws -> (status: Int32, out: Data, err: Data) {
    guard let cmd = findCommandURL else { throw CocoaError(.fileNoSuchFile) }
    let p = Process()
    p.executableURL = cmd
    p.arguments = ["find"] + args
    p.environment = ["HUSHPORTER_TEST_HOME": home.path, "HOME": home.path, "PATH": "/usr/bin:/bin"]
    let o = Pipe(), e = Pipe()
    p.standardOutput = o; p.standardError = e
    try p.run()
    let out = o.fileHandleForReading.readDataToEndOfFile(), err = e.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, out, err)
}

private struct Shown: Decodable {
    var findings: [SecretFinding]
    var summary: [String: Int]
    var scanned: FindStats
}

@Test func findCommandOnTheFakeHomeGivesTheExpectedFindingsAndNoValue() throws {
    guard findCommandURL != nil, findHelperURL != nil else { Issue.record("build the products first: swift build"); return }
    let corpus = try FindCorpus.fill()
    defer { corpus.remove() }
    // --json: the findings decode and match expected.json
    let j = try runFind(corpus.home, ["--json"])
    #expect(j.status == 1, "exit \(j.status)")
    let shown = try JSONDecoder().decode(Shown.self, from: j.out)
    var findings = shown.findings
    for i in findings.indices { findings[i].path = String(findings[i].path.dropFirst(2)) }
    let problems = corpus.problems(findings)
    #expect(problems.isEmpty, "\(problems.joined(separator: "\n"))")
    #expect(findings.count == 74 && shown.summary["new"] == findings.filter { $0.status == .new }.count)
    // text: one line per finding, a summary, the scan counts
    let t = try runFind(corpus.home, [])
    let lines = String(decoding: t.out, as: UTF8.self).split(separator: "\n").map(String.init)
    #expect(t.status == 1 && lines.count == 74 + 2, "\(lines.count) lines")
    #expect(lines.dropLast(2).allSatisfy { $0.hasPrefix("~/") && $0.contains("  ") })
    #expect(lines[lines.count - 2].hasPrefix("\(findings.filter { $0.status == .new }.count) new") && lines.last!.hasPrefix("scanned 48 files"))
    // the leak check, with its control: no value in stdout, stderr or the json; the values file matches
    for o in [j.out, j.err, t.out, t.err] { #expect(corpus.leaked(in: o).isEmpty, "a value is in the command's output") }
    #expect(!corpus.leaked(in: try Data(contentsOf: corpus.valuesFile)).isEmpty)
    // --quick leaves out the project folders and the history files
    let q = try runFind(corpus.home, ["--quick"])
    let quick = String(decoding: q.out, as: UTF8.self)
    #expect(q.status == 1 && !quick.contains("~/Projects/") && !quick.contains("_history"))
    #expect(corpus.leaked(in: q.out).isEmpty)
}

@Test func findCommandOnACleanFolderExitsZeroAndBadFlagsAreUsageErrors() throws {
    guard findCommandURL != nil, findHelperURL != nil else { Issue.record("build the products first: swift build"); return }
    let home = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("hp-find-clean-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: home.appendingPathComponent("p"), withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: home) }
    try Data("DEBUG=1\nPATH=/usr/bin\n".utf8).write(to: home.appendingPathComponent("p/.env"))
    let ok = try runFind(home, ["--folders", home.appendingPathComponent("p").path])
    #expect(ok.status == 0 && String(decoding: ok.out, as: UTF8.self).hasPrefix("0 new\nscanned 1 files"))
    for bad in [["--folders"], ["--quick", "--folders", "x"], ["--nope"], ["stray"]] {
        let r = try runFind(home, bad)
        #expect(r.status == 64 && String(decoding: r.err, as: UTF8.self).contains("usage: hushporter find"), "\(bad)")
    }
}

@Test func theReportNamesPlacesAndKindsAndSummarisesWhatIsThere() {
    func finding(_ status: SecretFinding.Status, fp: String? = nil) -> SecretFinding {
        SecretFinding(path: ".npmrc", start: 5, end: 40, line: 3, kind: "npm token", name: "NPM_TOKEN", provider: "npm", confidence: .structured, status: status, fingerprint: fp)
    }
    #expect(FindReport.line(finding(.new, fp: "f3a9c21e5555")) == "~/.npmrc:3  npm token  NPM_TOKEN  new  f3a9c21e")
    #expect(FindReport.line(finding(.testKey)).hasSuffix("test key  -"))
    #expect(FindReport.summary([]) == "0 new")
    #expect(FindReport.summary([finding(.new), finding(.new), finding(.protected), finding(.shortLived)]) == "2 new, 1 short lived, 1 protected")
    #expect(FindReport.exitCode([finding(.testKey)]) == 0 && FindReport.exitCode([finding(.testKey), finding(.new)]) == 1)
    #expect(FindReport.display("/tmp/x/.env") == "/tmp/x/.env")
    var s = FindStats()
    s.files = 5; s.tooLarge = 1; s.budgetReached = true
    #expect(FindReport.scanned(s).hasPrefix("scanned 5 files (1 over 2 MB left out)") && FindReport.scanned(s).contains("stopped at the scan budget"))
}
