import Foundation
import Testing
@testable import VaultCore

/// Text written so that Swift and the program that reads it disagree about where a character ends (2026-12-22). Swift
/// compares whole visible characters: `=` with a combining mark after it is one character, and so is a carriage return
/// with a line feed, so `contains`, `split`, `hasPrefix` and a regular expression that ends on the sign all miss it.
@Suite struct OddTextTests {
    static let m = "\u{301}"

    static let refusedRuns: [(String, [String])] = [
        ("psql", ["-c", "\\!\(m)x; id"]),
        ("psql", ["-c", "\\!\u{200d}x; id"]),
        ("psql", ["-c", "\\set x `\(m);id`\(m)"]),
        ("psql", ["-c", "select 1 \\g |\(m);id"]),
        ("psql", ["-c", "select 1", "-d", "postgresql://\(m)@other.example/db"]),
        ("psql", ["-c", "select 1", "postgresql://\(m)@other.example/db"]),
        ("mysql", ["-e", "select 1", "-e\(m);system id"]),
        ("mysql", ["-e", "select 1\r\nx"]),
        ("mysql", ["-e", "select 1", "--ssl-mode=\(m)DISABLED"]),
        ("mysql", ["-e", "select 1", "--pager=\(m)"]),
        ("sqlite3", ["app.db", "select readfile(\(m)) from (select '/x' as \(m))"]),
        ("sqlite3", ["app.db", "select edit(\(m),'sh') from (select 'x' as \(m))"]),
        ("sqlite3", ["app.db", "select 1;\r\n.shell id"]),
        ("git", ["clone", "--template=\(m)dir", "https://example.com/x"]),
        ("git", ["clone", "--upload-pack=\(m)x", "https://example.com/x"]),
        ("git", ["clone", "-c\(m)x.y=z", "https://example.com/x"]),
        ("gh", ["api", "/user", "--hostname=\(m).example.com"]),
        ("aws", ["s3", "ls", "--ca-bundle=\(m)x"]),
        ("aws", ["s3", "ls", "--endpoint-url=\(m)x"]),
    ]

    @Test func theRunChecksReadItAsTheProgramDoes() {
        for (name, args) in Self.refusedRuns {
            #expect(ListedProgram.refusal(name, args) != nil, "not refused: \(name) \(args.map(\.debugDescription))")
        }
    }

    @Test func aFileForPsqlIsReadTheSameWay() throws {
        let f = FileManager.default.temporaryDirectory.appendingPathComponent("hp-odd-\(UUID().uuidString.prefix(8)).sql").path
        try "\\!\(Self.m)x; id\n".write(toFile: f, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(atPath: f) }
        guard case .refused = ListedProgram.pinnedInput("psql", ["-f", f]) else { Issue.record("not refused"); return }
    }

    @Test func ordinaryRunsWithOtherLettersStillPass() {
        for (name, args) in [("psql", ["-c", "select 'žuta kuća', 'e\(Self.m)'"]), ("psql", ["-c", "select 1\r\n", "-d", "baza_ž"]),
                             ("mysql", ["-e", "select 'čaj'"]), ("sqlite3", ["app.db", "select 'e\(Self.m)' as x"]),
                             ("git", ["push", "origin", "grana-č"]), ("gh", ["api", "/repos/a/b/issues", "-f", "title=Žuta kuća"]),
                             ("aws", ["s3", "ls", "s3://b/č"])] {
            #expect(ListedProgram.refusal(name, args) == nil, "refused: \(name) \(args) \(ListedProgram.refusal(name, args) ?? "")")
        }
    }

    /// Firefox writes its password export with carriage returns, so the first line has to end there too.
    @Test func anExportWithWindowsLineEndsIsAnExport() {
        for header in ["\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"",
                       "name,url,username,password,note"] {
            for end in ["\n", "\r\n", "\r"] {
                #expect(AgentGuard.exportSignature(Data((header + end + "a,b,c,d,e" + end).utf8)) != nil, "\(end.debugDescription)")
            }
        }
    }

    @Test func aCommandOverWindowsLinesIsReadLineByLine() {
        guard case .deny = AgentGuard.shell("echo a\r\npb\"\"paste") else { Issue.record("allowed"); return }
        guard case .deny = AgentGuard.shell("cat x=\(Self.m)/Users/a/.ssh/id_test; cat \"\(Self.m)/../.ssh/id_test\"") else { Issue.record("allowed"); return }
    }

    /// After FlatText every scalar is its own character, whatever stood next to it.
    @Test func flatTextHasOneCharacterForEachScalar() {
        var rng = SystemRandomNumberGenerator()
        let odd: [Unicode.Scalar] = ["\r", "\n", "\u{301}", "\u{200d}", "\u{fe0f}", "\u{0d4e}", "\u{600}", "\u{1F1E6}", "\u{1100}", "\u{1161}", "\u{a0}", "\u{2028}", "\u{37e}", "\u{e000}"]
        for _ in 0..<20_000 {
            var s = String.UnicodeScalarView()
            for _ in 0..<Int.random(in: 0...12, using: &rng) {
                s.append(Bool.random(using: &rng) ? odd.randomElement(using: &rng)! : Unicode.Scalar(UInt8.random(in: 0...127, using: &rng)))
            }
            let flat = FlatText.of(String(s))
            #expect(flat.count == flat.unicodeScalars.count, "\(String(s).debugDescription)")
            // Every ASCII character is still there, in order, but for a carriage return before a line feed.
            #expect(flat.unicodeScalars.filter { $0.isASCII && $0 != "\r" }.elementsEqual(s.filter { $0.isASCII && $0 != "\r" }))
        }
    }
}
