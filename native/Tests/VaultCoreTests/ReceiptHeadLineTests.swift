import Foundation
import Testing
@testable import VaultCore

/// Stand-in 9: the framed head line the gate prints and the broker takes out of its output.
struct ReceiptHeadLineTests {
    let last = String(repeating: "ab", count: 32)

    @Test func roundTripsAndIsAlwaysTakenOut() {
        let l = ReceiptHeadLine.line(count: 7, last: last)
        #expect(l.hasPrefix("\u{1E}") && l.hasSuffix("\n"))
        let p = ReceiptHeadLine.parse(Data(l.utf8))
        #expect(p??.count == 7 && p??.last == last)
        #expect(ReceiptHeadLine.parse(Data(ReceiptHeadLine.line(count: 0, last: "start").utf8))??.last == "start")
        // Framed but bad: still never shown (.some(nil)); a plain line is not framed (nil).
        for bad in [ReceiptHeadLine.line(count: -1, last: last), ReceiptHeadLine.line(count: 1, last: "ABCD"), ReceiptHeadLine.prefix + "not json\n",
                    ReceiptHeadLine.line(count: 1, last: last.uppercased())] {
            let r = ReceiptHeadLine.parse(Data(bad.utf8))
            #expect(r != nil && r! == nil, "\(bad.prefix(40))")
        }
        #expect(ReceiptHeadLine.parse(Data("hushporter-gate: listening\n".utf8)) == nil)
    }

    @Test func theIntakeLineHoldsTheKeyAndTheHead() throws {
        let key = Data((0..<32).map { UInt8($0) })
        let j = try #require(try JSONSerialization.jsonObject(with: Data(ReceiptHeadLine.intake(key: key, head: (3, last)).utf8)) as? [String: Any])
        let r = try #require(j["receipts"] as? [String: Any])
        #expect(r["key_hex"] as? String == key.map { String(format: "%02x", $0) }.joined())
        #expect((r["head"] as? [String: Any])?["count"] as? Int == 3)
        let none = try #require(try JSONSerialization.jsonObject(with: Data(ReceiptHeadLine.intake(key: key, head: nil).utf8)) as? [String: Any])
        #expect((none["receipts"] as? [String: Any])?["head"] == nil)
    }
}
