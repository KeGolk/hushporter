import Foundation
import Testing
@testable import VaultCore

/// Pass step 2 wire pieces: the gate's framed refuse line (read by the broker's line filter) and the approver answer
/// that says a use pass gave the approval.
@Suite struct PassFrameTests {
    @Test func aRefusedLineRoundTripsItsConsumer() {
        #expect(RefusedLine.parse(Data(RefusedLine.line(consumer: "local").utf8)) == .some("local"))
        #expect(RefusedLine.parse(Data(RefusedLine.line(consumer: "grant:bot:1").utf8)) == .some("grant:bot:1"))
    }

    @Test func anOrdinaryLineIsNotOne() {
        for l in ["", "hello\n", "hushporter-refused {\"consumer\":\"local\"}\n", ReceiptHeadLine.line(count: 1, last: "start")] {
            #expect(RefusedLine.parse(Data(l.utf8)) == nil, "\(l)")
        }
    }

    @Test func aFramedLineThatDoesNotParseStillCountsButNamesNobody() {
        // Hidden from the output either way. With no usable consumer it is a strike that binds to nobody: the strict side.
        for tail in ["", "{", "[]", "{\"consumer\":7}", "{\"consumer\":\"\"}", "{\"consumer\":\"a b\"}",
                     "{\"consumer\":\"" + String(repeating: "a", count: 201) + "\"}", "{\"consumer\":\"é\"}"] {
            #expect(RefusedLine.parse(Data((RefusedLine.prefix + tail + "\n").utf8)) == .some(nil), "\(tail)")
        }
    }

    @Test func theLineNeverCarriesAnUnsafeConsumer() {
        // The gate writes what it has; an unsafe consumer goes out as an empty field, which parses as nobody.
        #expect(RefusedLine.parse(Data(RefusedLine.line(consumer: "a\nb").utf8)) == .some(nil))
        #expect(!RefusedLine.line(consumer: "a\nb").dropLast().contains("\n"))
    }

    @Test func aPassedChoiceIsAnAllowOnceWithThePassId() throws {
        let card = ApprovalCard(name: "K", consumer: "local", method: "POST", origin: "https://h.example", path: "/x",
                                    bodySHA256: String(repeating: "0", count: 64), bodyBytes: 0, agentSays: nil)
        let (status, body) = ApproverLink.answer(.passed("3f9c0a7e51d2b864"), for: card)
        let o = try #require(try JSONSerialization.jsonObject(with: body) as? [String: Any])
        #expect(status == 200 && o["decision"] as? String == "allow" && o["digest"] as? String == card.digest)
        #expect(o["pass"] as? String == "3f9c0a7e51d2b864" && o["remember"] == nil && o["uses"] == nil)
    }
}
