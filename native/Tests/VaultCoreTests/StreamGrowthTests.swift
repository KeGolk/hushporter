import Darwin
import Foundation
import Testing
@testable import VaultCore

/// What an upstream or a program writes must not decide how long the scrubber takes: four times the text takes about
/// four times as long, whatever the text is and however it arrives. A step that looks back over the text would take
/// sixteen. Timed on this thread's own processor time, so a busy machine does not count.
@Suite struct StreamGrowthTests {
    static let value = "planted_value/for+the=growth_test_0123456789"
    static let units: [String] = [
        "x", " ", "\n", "=", "=\n", "=3D", "%", "%25", "%2", "%2525", "\\", "\\\\", "\\u005c", "\\u", "\\134", "&", "&#", "&#x",
        "&#0", "&#38;", "&amp;", "&amp;amp;", "a&b", "-----BEGIN ", "-----BEGIN PRIVATE KEY----", "PRIVATE KEY----", "PRIVATE KEY ",
        "eyJ", "eyJhbGciOi", "sk-", "sk-svcacct-", "sk-svcacct-aaaaaaaaaaaaaaaaaaa.", "AKIA", "ghp_", "SG.", "\"d\"", "\"d\" : ",
        "\"d\":\"aaaa", "\r\n", "a\n", "UFJJVkFURSBLRVkt", String(value.dropLast()), value.dropLast().replacingOccurrences(of: "/", with: "%2F"),
        value.prefix(20) + "\n",
    ]

    /// A held text is not looked at with every piece, but all of it is before any of it goes out.
    @Test(arguments: units) func nothingGoesOutUnseen(unit: String) {
        for (shapes, standIn) in [(false, false), (true, false), (true, true)] {
            for before in [900, 5000, 20_000] {
                let text = String(repeating: unit, count: before / unit.utf8.count) + " " + Self.value + "\n" + String(repeating: unit, count: 3000 / unit.utf8.count)
                let body = Data(text.utf8)
                for idle in [false, true] {
                    let s = Scrubber(secrets: [("KEY", Self.value), ("SHORT", "abcdef")], shapes: shapes, standIn: standIn)
                    var out = Data(), at = 0
                    while at < body.count {
                        out += s.feed(body[at..<min(body.count, at + 64)])
                        at += 64
                        if idle, at % 640 == 0 { out += s.flushIdle() }
                    }
                    out += s.finish()
                    let seen = String(decoding: out, as: UTF8.self)
                    #expect(!seen.contains(Self.value), "\(unit.debugDescription) \(before) \(shapes) \(standIn) \(idle)")
                    #expect(s.isCut || seen.contains("[secret KEY]"), "\(unit.debugDescription) \(before) \(shapes) \(standIn) \(idle)")
                }
            }
        }
    }

    static func spent(_ body: Data, chunk: Int, shapes: Bool, standIn: Bool) -> Double {
        var least = Double.infinity
        for _ in 0..<3 where least >= 5 {
            var from = timespec(), to = timespec()
            clock_gettime(CLOCK_THREAD_CPUTIME_ID, &from)
            let s = Scrubber(secrets: [("KEY", value), ("SHORT", "abcdef")], shapes: shapes, standIn: standIn)
            var at = 0
            while at < body.count { _ = s.feed(body[at..<min(body.count, at + chunk)]); at += chunk }
            _ = s.finish()
            clock_gettime(CLOCK_THREAD_CPUTIME_ID, &to)
            least = min(least, Double(to.tv_sec - from.tv_sec) * 1000 + Double(to.tv_nsec - from.tv_nsec) / 1e6)
        }
        return least
    }

    @Test(arguments: units) func hostileText(unit: String) {
        for (shapes, standIn) in [(false, false), (true, false), (true, true)] {
            func body(_ n: Int) -> Data { Data(Data(String(repeating: unit, count: n / unit.utf8.count + 1).utf8).prefix(n)) }
            for (chunk, small) in [(1024, 8 * 1024), (64, 4 * 1024)] {
                var small = small
                var a = Self.spent(body(small), chunk: chunk, shapes: shapes, standIn: standIn)
                var b = Self.spent(body(4 * small), chunk: chunk, shapes: shapes, standIn: standIn)
                // What is held back grows up to its full length first, 5 KB of `&amp;amp;` for this value, and until then the time grows
                // faster than the text. So a second look at 4 times the length: work that is quadratic takes 16 times as long there too.
                if b >= 5, b >= a * 9 { small *= 4; (a, b) = (b, Self.spent(body(4 * small), chunk: chunk, shapes: shapes, standIn: standIn)) }
                #expect(b < 5 || b < a * 9, "\(unit.debugDescription) \(shapes) \(standIn) in chunks of \(chunk): \(small) bytes \(a) ms, \(4 * small) bytes \(b) ms")
            }
        }
    }
}
