import Foundation
import Testing
import VaultCore
@testable import GateCore

/// Stand-in 9: the broker's receipts line (VaultCore) read by the gate (GateCore), next to the grant lines.
struct ReceiptIntakeTests {
    let key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    let grant = #"{"name":"K","value":"sk-test-aaaaaaaaaaaaaaaaaaaa","hosts":["api.example.test"]}"#

    @Test func theBrokersLineIsReadNextToTheGrants() throws {
        let last = String(repeating: "0f", count: 32)
        let (grants, log) = try Intake.split(grant + "\n" + ReceiptHeadLine.intake(key: key, head: (5, last)) + "\n")
        #expect(grants.map(\.name) == ["K"] && log?.key == key && log?.head == .init(count: 5, last: last))
        let (_, fresh) = try Intake.split(ReceiptHeadLine.intake(key: key, head: nil) + "\n" + grant)
        #expect(fresh?.key == key && fresh?.head == nil)
        let (_, none) = try Intake.split(grant)
        #expect(none == nil)
    }

    @Test func aSecondOrABadReceiptsLineStopsTheGate() {
        let line = ReceiptHeadLine.intake(key: key, head: nil)
        for bad in [line + "\n" + line, ReceiptHeadLine.intake(key: Data(count: 31), head: nil), #"{"receipts":{"key_hex":"zz"}}"#,
                    #"{"receipts":{"key_hex":"\#(String(repeating: "a", count: 64))","extra":1}}"#,
                    #"{"receipts":{"key_hex":"\#(String(repeating: "a", count: 64))","head":{"count":-1,"last":"start"}}}"#] {
            #expect(throws: GateError.self) { try Intake.split(grant + "\n" + bad) }
        }
    }

    /// The reset's check (VaultCore) and the gate's (GateCore, lagging head) give the same verdict on the same logs.
    @Test func theResetAndTheGateJudgeALogAlike() throws {
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("judge-\(UUID().uuidString).jsonl").path
        let r = try Receipts(path: path, key: key, head: nil, sync: false)
        for i in 0..<4 { r.write(["decision": i % 2 == 0 ? "forward" : "refuse", "name": "K"]) }
        let full = try String(contentsOfFile: path, encoding: .utf8)
        let ls = full.split(separator: "\n").map(String.init)
        let head = r.head()
        var other = key; other[3] ^= 1
        let cases: [(String, String, Receipts.Head?, Data)] = [
            ("intact", full, head, key),
            ("no head", full, nil, key),
            ("edited", [ls[0], ls[1].replacingOccurrences(of: "refuse", with: "forward"), ls[2], ls[3]].joined(separator: "\n") + "\n", head, key),
            ("reordered", [ls[1], ls[0], ls[2], ls[3]].joined(separator: "\n") + "\n", nil, key),
            ("cut below the head", ls.prefix(3).joined(separator: "\n") + "\n", head, key),
            ("torn last line", full + #"{"v":"sti1","n":4"#, head, key),
            ("another key", full, nil, other),
            ("a wrong head link", full, .init(count: 4, last: String(repeating: "0", count: 64)), key),
            ("a head of none", full, .init(count: 0, last: "start"), key),
        ]
        var verdicts: [String] = []
        for (what, text, h, k) in cases {
            try text.write(toFile: path, atomically: false, encoding: .utf8)
            let reset = ReceiptChain.broken(Data(text.utf8), key: k, head: h.map { ($0.count, $0.last) })
            let gate: Int?
            do { _ = try Receipts(path: path, key: k, head: h, sync: false, headMayLag: true); gate = nil } catch let e as Receipts.Broken { gate = e.line }
            #expect(reset == gate, "\(what): reset \(String(describing: reset)), gate \(String(describing: gate))")
            verdicts.append("\(what)=\(gate.map(String.init) ?? "ok")")
        }
        // Positive control: the cases really split both ways.
        #expect(verdicts.filter { $0.hasSuffix("=ok") }.count == 4, "\(verdicts)")
    }
}
