import Foundation
import Testing
@testable import VaultCore

/// SPEC 7.5: a value that holds a `&` or a `%` and something JSON escapes, deep in JSON whose backslashes are escapes themselves, behind
/// the start of an escape that takes its first characters. Made-up values only.
@Suite("A value with an escape sign, deep in JSON")
struct OddValueDeepTests {
    /// `8d`: an open `&#x` or `%` takes both.
    static let values = ["&", "%"].map { "8dKq7RvT2mXw9LpZ4sNc8H" + $0 + "Yb3FgJ6tV\"eA5uW\nkQ1rM" }

    static func run(_ a: String, _ b: String) -> Int {
        let a = Array(a.utf8), b = Array(b.utf8)
        var best = 0, before = [Int](repeating: 0, count: b.count + 1)
        for c in a {
            var now = before
            for j in 0..<b.count { now[j + 1] = c == b[j] ? before[j] + 1 : 0; best = max(best, now[j + 1]) }
            before = now
        }
        return best
    }

    @Test("leaves nothing readable", arguments: ["\\u005c", "%5C", "&#92;", "%255C"])
    func deep(_ slash: String) {
        for v in Self.values { for depth in [1, 2, 3, 5] { for lead in ["", "%", "&#x", "\\x", "\\X", "\\u00", "\\U00"] {
            let text = LineEndTests.json("it is @\(v) now", depth).replacingOccurrences(of: "\\", with: slash).replacingOccurrences(of: "@", with: lead)
            let part = String(v.dropFirst(2).prefix(20))
            #expect(text.contains(part), "the test has to see it")
            for (gate, step, idle) in [(true, 0, false), (true, 40, false), (false, 0, false), (false, 40, true)] {
                let got = Self.run(LineEndTests.out(text, v, gate: gate, step: step, idle: idle), part)
                #expect(got < 12, "depth \(depth), after \(lead.isEmpty ? "nothing" : lead), gate \(gate), pieces of \(step): \(got) of 20 came out")
            }
        } } }
    }

    @Test("escapes with a capital letter are read", arguments: [("\\x", 2), ("\\X", 2), ("\\u", 4), ("\\U", 4)])
    func capital(_ how: String, _ width: Int) {
        let v = LineEndTests.one
        let written = v.utf8.map { b in let h = String(b, radix: 16); return how + String(repeating: "0", count: width - h.count) + h }
        for (gate, step) in [(true, 0), (true, 40), (false, 0), (false, 40)] {
            let got = LineEndTests.out("it is " + written.joined() + " now", v, gate: gate, step: step)
            #expect(!got.contains(written[0..<8].joined()) && !got.contains(written[30..<38].joined()), "\(how), gate \(gate), pieces of \(step)")
        }
    }

    /// The value with a wrong last character gets no answer, however its end is written: else the last one could be guessed.
    @Test("a wrong last character gets no answer")
    func guess() {
        for v in ["Kq7RvT2mXw9L&pZ4sNc8HdYb+ku", "Kq7RvT2mXw9L%pZ4sNc8HdYb+kx", "Kq7RvT2mXw9LpZ4sNc8HdYbku", "Kq7RvT2x", "Kq7RvT2m\\Xw9LpZ4sNc8HdYbkx"] {
            let head = String(v.dropLast()), rest = head.utf8.map { "\\x" + String($0, radix: 16) }.joined()
            for end in ["\\x71", "\\u0071", "%71", "&#113;", "q"] { for depth in [0, 1, 2] {
                let text = LineEndTests.json("it is \(rest)\(end) now", depth)
                for (gate, step, idle) in [(true, 0, false), (true, 1, false), (true, 7, false), (false, 0, false), (false, 1, false), (false, 40, true)] {
                    #expect(LineEndTests.out(text, v, gate: gate, step: step, idle: idle) == text, "\(v.suffix(3)) as \(end), depth \(depth), gate \(gate), pieces of \(step)")
                }
            } }
        }
    }
}
