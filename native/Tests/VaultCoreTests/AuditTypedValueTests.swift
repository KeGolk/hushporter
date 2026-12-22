import Foundation
import Testing
@testable import VaultCore

/// 1.0.3: `hushporter run NAME -- curl -H "Authorization: Bearer <a token the agent typed>"` stood in audit.jsonl as typed.
struct AuditTypedValueTests {
    static let typed = "gh" + "p_" + String(repeating: "Zq7", count: 12)

    func line(_ e: Audit.Entry) throws -> String {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-typed-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let f = dir.appendingPathComponent("audit.jsonl")
        Audit.log(e, file: f, headFile: dir.appendingPathComponent("audit.head"))
        return try String(contentsOf: f, encoding: .utf8)
    }

    @Test func aTypedTokenIsNotInTheLine() throws {
        let t = Self.typed
        let l = try line(.init(kind: "run", key: "GH_TOKEN", program: "/tmp/\(t)/curl", command: "curl -H 'Authorization: Bearer \(t)' https://api.github.com/žurka",
                               outcome: "refused", reason: "agent says: with \(t)"))
        #expect(!l.contains(t) && !l.contains("Zq7Zq7"), "\(l.count) characters")
        #expect(l.contains("curl -H 'Authorization: Bearer [") && l.contains("žurka") && l.contains("GH_TOKEN"), "the rest of the line stays")
    }

    @Test func aTokenAtTheCutLeavesNoPart() throws {
        let l = try line(.init(kind: "run", key: "GH_TOKEN", command: String(repeating: "x ", count: 195) + Self.typed, outcome: "allowed"))
        #expect(!l.contains("Zq7"), "the cut at 400 characters left the start of a token")
    }

    /// The run's own key, typed by the agent, has no known shape; plain, percent-encoded, and across the cut.
    @Test(arguments: ["pw/ann+Lee=4471x", "pw%2Fann%2BLee%3D4471x", "pw%2fann%2blee%3d4471x"]) func aValueOfTheRunIsNotInTheLine(_ typed: String) throws {
        for pad in [0, 195] {
            let e = Audit.Entry(kind: "run", key: "DB", program: "/usr/bin/curl", command: String(repeating: "x ", count: pad) + "curl -d p=\(typed)", outcome: "allowed",
                                reason: "agent says: \(typed)", values: [("DB", "pw/ann+Lee=4471x")])
            let l = try line(e).lowercased()
            #expect(!l.contains("lee") && !l.contains("4471") && !l.contains("p=pw"), "\(pad)")
            #expect(e.program == "/usr/bin/curl" && e.key == "DB")
        }
    }

    /// The agent's reason is cut to 200 characters for the log: masked first, whatever stands across the cut.
    @Test func aReasonCutInAValueLeavesNoPart() {
        let pad = String(repeating: "word ", count: 38)   // what follows starts at character 190
        #expect(!Audit.typed(pad + Self.typed, limit: 200).contains("Zq7"))
        #expect(!Audit.typed(pad + "pw/ann+Lee=4471x", values: [("DB", "pw/ann+Lee=4471x")], limit: 200).contains("pw/"))
        #expect(Audit.typed(pad + "plain words here", limit: 200) == pad + "plain word")
    }

    @Test func aPlainCommandStaysAsItWas() throws {
        let c = "psql -c 'select 1' --host db.example.com [secret DB]"
        #expect(Audit.Entry(kind: "run", command: c, outcome: "allowed").command == c)
    }
}
