import Foundation
import Testing
import VaultCore
@testable import GateCore

/// Stand-in 8: the broker's approver line (VaultCore `ApproverLink.intakeLine`) read by the gate, next to the grants.
struct ApproverIntakeTests {
    let token = String(repeating: "5a", count: 32)
    let grant = #"{"name":"K","value":"sk-test-aaaaaaaaaaaaaaaaaaaa","hosts":["api.example.test"]}"#
    var line: String { ApproverLink.intakeLine(port: 49152, token: token) }

    @Test func theBrokersLineIsReadNextToTheGrantsAndTheReceiptsLine() throws {
        let key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let p = try Intake.parts(grant + "\n" + ReceiptHeadLine.intake(key: key, head: nil) + "\n" + line + "\n")
        #expect(p.grants.map(\.name) == ["K"] && p.receipts?.key == key)
        #expect(p.approver?.absoluteString == "http://127.0.0.1:49152/card/\(token)")
        // The order of the lines does not matter, and no line means no approver.
        #expect(try Intake.parts(line + "\n" + grant).approver != nil)
        #expect(try Intake.parts(grant).approver == nil)
        // `split` still gives the two it always gave, and does not choke on the line.
        let (grants, log) = try Intake.split(grant + "\n" + line)
        #expect(grants.map(\.name) == ["K"] && log == nil)
    }

    @Test func aBadOrSecondOrOffMacApproverLineStopsTheGate() {
        let good = "http://127.0.0.1:49152/card/\(token)"
        let bad = [line + "\n" + line,
                   #"{"approver":"https://127.0.0.1:49152/card/\#(token)"}"#,
                   #"{"approver":"http://evil.example:49152/card/\#(token)"}"#,
                   #"{"approver":"http://192.168.1.5:49152/card/\#(token)"}"#,
                   #"{"approver":"http://localhost:49152/card/\#(token)"}"#,
                   #"{"approver":"http://127.0.0.1/card/\#(token)"}"#,
                   #"{"approver":"http://127.0.0.1:49152/card/short"}"#,
                   #"{"approver":"http://127.0.0.1:49152/card/\#(token.uppercased())"}"#,
                   #"{"approver":"http://127.0.0.1:49152/other/\#(token)"}"#,
                   #"{"approver":"\#(good)?x=1"}"#, #"{"approver":"\#(good)#f"}"#,
                   #"{"approver":"http://user:pw@127.0.0.1:49152/card/\#(token)"}"#,
                   #"{"approver":"\#(good)","extra":1}"#, #"{"approver":5}"#, #"{"approver":"#]
        for b in bad {
            #expect(throws: GateError.self, "\(b.prefix(60))") { try Intake.parts(grant + "\n" + b) }
        }
    }

    @Test func aRefusedLineDoesNotCarryTheAddressInItsMessage() {
        do { _ = try Intake.parts(grant + "\n" + #"{"approver":"http://10.1.1.1:1/card/\#(token)"}"#); Issue.record("accepted") }
        catch { #expect(!"\(error)".contains(token)) }
    }
}
