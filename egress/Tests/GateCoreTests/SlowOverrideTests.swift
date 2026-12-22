import Foundation
import Testing
@testable import GateCore

/// A request may not cost the gate more than its size: the override search reads bodies of up to 16 MiB, so a pattern
/// that goes back over what it read turned 32 KB of spaces into 44 seconds (2026-12-22).
@Suite struct SlowOverrideTests {
    static let form = [("content-type", "application/x-www-form-urlencoded")]
    static let multi = [("content-type", "multipart/form-data; boundary=x")]

    /// The patterns the two searches replaced, kept as the measure of what must still be refused. Asked of the engine
    /// itself: `String.range(of:)` gave no answer for a match that begins inside a CR LF, and the gate let it by.
    static let part = [#"content-disposition:[^\r\n]*\bname\*"#, #"\bname\s*=\s*"[\s.\[_+]*method""#].map { try! NSRegularExpression(pattern: $0) }
    static let field = [try! NSRegularExpression(pattern: #"(^|[&;?"{,\s])[\s.\[_]+method\s*("\s*:|=)"#)]
    static func old(_ res: [NSRegularExpression], _ s: String) -> Bool {
        res.contains { $0.firstMatch(in: s, range: NSRange(location: 0, length: (s as NSString).length)) != nil }
    }

    @Test func sameAnswersAsThePatterns() {
        var rng = SystemRandomNumberGenerator()
        let pieces = ["method", "name", "name*", "content-disposition:", "=", "\"", ":", " ", "  ", "\n", "\r", "\t", "\u{0B}", ".", "[", "_", "+", "&",
                      ";", "?", "{", ",", "x", "9", "é", "\u{A0}", "\u{2003}", "\u{2028}", "metho", "nam", "0*="]
        var yes = (part: 0, field: 0)
        for _ in 0..<200_000 {
            // Half of them near the two forms that count, with a random piece in most of the places.
            let near = [["content-disposition:", "", "name*", ""], ["name", "", "=", "", "\"", "", "method\""], ["&", "", "_", "", "method", "", "="],
                        ["\"", ".", "", "method", "\"", "", ":"], ["", "[", "method", " ", "="]]
            let s = (Bool.random(using: &rng) ? near.randomElement(using: &rng)!.map { p in Int.random(in: 0..<4, using: &rng) == 0 || p.isEmpty ? pieces.randomElement(using: &rng)! : p }
                : (0..<Int.random(in: 1...9, using: &rng)).map { _ in pieces.randomElement(using: &rng)! }).joined()
            let part = Self.old(Self.part, s), field = Self.old(Self.field, s)
            if part { yes.part += 1 }
            if field { yes.field += 1 }
            // A letter outside ASCII before `name` is a word character to the pattern and not here: refused more often, never less.
            if part || !s.contains("éname") { #expect(Gate.partNamesMethod(s) == part, "part: \(s.debugDescription)") }
            #expect(Gate.fieldNamesMethod(s) == field, "field: \(s.debugDescription)")
        }
        print("SAME refused by the patterns: \(yes)")
        #expect(yes.part > 2000 && yes.field > 2000, "the pieces must make both answers: \(yes)")
    }

    @Test func costGrowsWithTheSizeOnly() {
        let n = 2 << 20
        let rows: [(String, [(String, String)], String)] = [
            ("spaces", Self.form, String(repeating: " ", count: n)),
            ("marks", Self.form, "a=1&" + String(repeating: " ._[", count: n / 4)),
            ("spaces, then method", Self.form, String(repeating: String(repeating: " ", count: 1000) + "methods", count: n / 1007)),
            ("dispositions", Self.multi, String(repeating: "content-disposition:", count: n / 20)),
            ("an open quoted name", Self.multi, "name=\"" + String(repeating: " ", count: n)),
            ("names and spaces", Self.multi, String(repeating: "name    ", count: n / 8)),
            ("a JSON name of spaces", [("content-type", "application/json")], "{\"" + String(repeating: " ", count: n) + "\":1}"),
        ]
        for (what, headers, body) in rows {
            let t = Date()
            #expect(!Gate.overridesMethod(headers: headers, path: "/x", body: Data(body.utf8)), "\(what)")
            let s = Date().timeIntervalSince(t)
            print("SLOW \(what) \(s)")
            #expect(s < 20, "\(what): \(s) s for 2 MB")
        }
    }
}
