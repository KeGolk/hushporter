import Foundation
import Testing
@testable import VaultCore

/// SPEC 7.5: line ends written as escapes at any depth, and CR LF where the value has LF. Made-up values only.
@Suite("Line ends written another way")
struct LineEndTests {
    static let one = "Kq7RvT2mXw9LpZ4sNc8HdYb3FgJ6tVeA5uWkQ1rMzPxC0oEiBnSaDfGhUjIl"
    static let many = (0..<5).map { "line\($0)" + String("Qw8Er5Ty2Ui9Op3As6Df4Gh7Jk1Lz0XcVbNm".reversed().dropFirst($0)) }.joined(separator: "\n")

    static func wrap(_ s: String, _ w: Int, _ nl: String) -> String {
        let c = Array(s)
        return stride(from: 0, to: c.count, by: w).map { String(c[$0..<min(c.count, $0 + w)]) }.joined(separator: nl)
    }
    static func json(_ s: String, _ depth: Int, numbers: Bool = false) -> String {
        var s = s
        for i in 0..<depth {
            s = "{\"h\":\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                .replacingOccurrences(of: "\r", with: numbers && i == 0 ? "\\u000d" : "\\r").replacingOccurrences(of: "\n", with: numbers && i == 0 ? "\\u000a" : "\\n") + "\"}"
        }
        return s
    }
    static func percent(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: .alphanumerics)! }

    /// What is out when `text` comes in pieces of `step` (0: at once). `idle`: `run`'s timer fires after every piece.
    static func out(_ text: String, _ v: String, gate: Bool, step: Int, idle: Bool = false) -> String {
        let s = Scrubber(secrets: [("MADE_KEY", v)], shapes: gate, standIn: gate), b = Data(text.utf8)
        var got = Data()
        for k in stride(from: 0, to: b.count, by: step == 0 ? b.count : step) {
            got += s.feed(b[k..<min(b.count, k + (step == 0 ? b.count : step))])
            if idle { got += s.flushIdle() }
        }
        return String(decoding: got + s.finish(), as: UTF8.self)
    }
    /// The text without what writes a line end, so what came out can be compared with the encoding.
    static func plain(_ s: String) -> String {
        var s = s
        for _ in 0..<3 { s = s.removingPercentEncoding ?? s }
        return s.replacingOccurrences(of: #"\\+(u000[ad]|[nr])"#, with: "", options: .regularExpression).filter { !$0.isWhitespace }
    }

    @Test("base64 and hex in lines, and a value of several lines, at every depth", arguments: [0, 1, 2, 3, 5, 7])
    func depths(_ d: Int) {
        for v in [Self.one, Self.many] {
            let b64 = Data(v.utf8).base64EncodedString(), hex = v.utf8.map { String(format: "%02x", $0) }.joined()
            for nl in ["\n", "\r\n"] {
                var texts = [(Self.wrap(b64, 20, nl), b64), (Self.wrap(b64, 76, nl), b64), (Self.wrap(hex, 32, nl), hex)]
                if v == Self.many { texts.append((v.replacingOccurrences(of: "\n", with: nl), v.replacingOccurrences(of: "\n", with: ""))) }
                for (t, whole) in texts { for numbers in d == 0 ? [false] : [false, true] {
                    let j = Self.json(t, d, numbers: numbers)
                    for s in [j, Self.percent(j), Self.percent(Self.percent(j))] {
                        let text = "out: " + s + " and that was all.\n"
                        #expect(Self.plain(text).contains(whole), "the test has to see it")
                        for (gate, step, idle) in [(true, 0, false), (true, 7, false), (false, 0, false), (false, 61, true)] {
                            // Half of the encoding is far more than anything a text around it can bring with it.
                            let got = Self.plain(Self.out(text, v, gate: gate, step: step, idle: idle))
                            let c = Array(whole), half = c.count / 2
                            let leak = got.contains(String(c[..<half])) || got.contains(String(c[(c.count - half)...]))
                            #expect(!leak, "depth \(d), \(nl.count == 1 ? "LF" : "CR LF"), gate \(gate), step \(step), numbers \(numbers), percent \(s != j)")
                        }
                    }
                } }
            }
        }
    }

    @Test("a value of several lines is marked in place with either line end")
    func marked() {
        let crlf = Self.many.replacingOccurrences(of: "\n", with: "\r\n")
        for (v, t) in [(Self.many, crlf), (crlf, Self.many), (Self.many, Self.many), (crlf, crlf)] {
            #expect(Self.out("a \(t) b\n", v, gate: false, step: 0) == "a [secret MADE_KEY] b\n")
        }
    }

    /// GitHub answers a file as base64 in lines of 60 in plain JSON. 45 bytes of the file are one such line, so 45 lengths of what
    /// stands before the key put the line end at every place in the marker.
    @Test("a new private key in a file, as GitHub answers it", arguments: ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"])
    func file(_ kind: String) {
        let body = Self.wrap(String(repeating: Self.one, count: 4), 64, "\n")
        for before in 0..<45 { for times in [1, 2, 3] {
            let text = String(repeating: "x", count: before) + "\nKEY=\"-----BEGIN \(kind)-----\n\(body)\n-----END \(kind)-----\"\n"
            let b64 = Data(text.utf8).base64EncodedString(), answer = Self.json(Self.wrap(b64, 60, "\n") + "\n", times)
            for step in [0, 64] {
                let got = Self.plain(Self.out(answer, "another-made-up-value", gate: true, step: step))
                #expect(!got.contains(String(b64.suffix(120).prefix(60))), "\(before) before, JSON x\(times), step \(step)")
            }
        } }
    }

    @Test("text before an encoding that takes its first letters for part of an escape")
    func startTaken() {
        // Base64 that begins with r, n and t (the value's older character set) and with `Cn`.
        for (v, raw, before) in [("\u{ac}made-up-value-0123456789", [0xAC] as [UInt8], ["C:\\", "\\\\\\\\"]), ("\u{153}made-up-value-0123456789", [0x9C], ["C:\\"]),
                                 ("\u{b4}made-up-value-0123456789", [0xB4], ["C:\\"]), ("\nxmade-up-value-0123456789", [0x0A, 0x78], ["%255", "%5", "\\x5", "\\u005"])] {
            let b64 = Data(raw + Array(v.utf8.drop { !($0 == 0x6D) })).base64EncodedString()
            for b in before { for nl in ["\\n", "\\\\\\\\n"] {
                let text = "x " + b + Self.wrap(b64, 12, nl) + " y\n"
                #expect(!FormFinder([Array(b64.utf8)]).any(in: ScrubNeedles.flat(Array(text.utf8), .both).bytes), "without its first letters it is missed")
                for gate in [true, false] { #expect(!Self.plain(Self.out(text, v, gate: gate, step: 0)).contains(b64.dropFirst(4)), "\(b) before \(b64.prefix(2)), \(nl), gate \(gate)") }
            } }
        }
        // The same letters with other text before them are no value.
        let v = "\u{ac}made-up-value-0123456789", b64 = Data([0xAC] + Array(v.utf8.dropFirst(2))).base64EncodedString()
        let text = "x q" + Self.wrap(String(b64.dropFirst()), 12, "\\\\\\\\n") + " y\n"
        #expect(Self.out(text, v, gate: true, step: 0) == text)
    }

    @Test("a value with a tab, and one that holds an escape itself")
    func tabs() {
        for v in ["user\tpass-0123456789\tmore", "first %41 line\nsecond &amp; line\nthird one"] {
            for d in 0...4 {
                let text = "x " + Self.json(v, d).replacingOccurrences(of: "\t", with: String(repeating: "\\", count: d == 0 ? 0 : 1 << (d - 1)) + (d == 0 ? "\t" : "t")) + " y\n"
                for gate in [true, false] { #expect(!Self.out(text, v, gate: gate, step: 0).contains(v.suffix(6)), "JSON x\(d), gate \(gate)") }
            }
        }
    }

    @Test("a value whose last characters make an escape with what follows them")
    func endOpen() {
        let v = "made-up-value-012345\nsecond789%4"
        for d in 0...4 {
            let json = Self.json(v + "1 now", d)
            for text in [json, Self.percent(json), Self.percent(Self.percent(json))] {
                for gate in [true, false] { #expect(!Self.out("x " + text + " y\n", v, gate: gate, step: 0).contains("value"), "JSON x\(d) \(text.prefix(30)) \(gate)") }
            }
        }
    }

    @Test("a NUL written as a backslash and a zero between the characters, as Rust shows UTF-16")
    func writtenNUL() {
        let v = "Zq7made9up3value5Kx1Lm8Wt4Rb6Yc2"
        for z in ["\\0", "\\\\0"] {
            for text in [v.map { "\($0)\(z)" }.joined(), v.map { "\(z)\($0)" }.joined(), v.prefix(9) + z + v.dropFirst(9)] {
                for gate in [true, false] { for step in [0, 7] { #expect(!Self.out("x \(text) y\n", v, gate: gate, step: step).replacingOccurrences(of: z, with: "").contains("Lm8W"), "\(text.prefix(12)) \(gate) \(step)") } }
            }
        }
        #expect(Self.out("a C:\\\\0 file \\0 of 10\\0\n", v, gate: true, step: 0) == "a C:\\\\0 file \\0 of 10\\0\n")
    }

    @Test("the short way to the flat view leaves the same as the long one")
    func shortWay() {
        let part = ["\\", "\\", "\\", "n", "r", "t", "u000a", "x0a", "\"", "/", "a", "0", "\n", "\r", "\t", "\\\\", "b", "\\0", "\u{e9}"]
        var short = 0
        for _ in 0..<20_000 {
            let b = Array((0..<Int.random(in: 1...14)).map { _ in part.randomElement()! }.joined().utf8)
            if ScrubNeedles.onlyBackslashes(b) { short += 1 }
            // The ` %41` at the end makes the second one decode.
            #expect((ScrubNeedles.flat(b).both ?? b) + Array(" A".utf8) == ScrubNeedles.flat(b + Array(" %41".utf8), .both).bytes, "\(String(decoding: b, as: UTF8.self).debugDescription)")
        }
        #expect(short > 1000 && short < 19_000)
    }

    @Test("the look that makes a text flat first is left out only where it reads nothing new")
    func flatFirst() {
        let part = ["\\", "\\", "\\\\\\", "n", "\n", "\t", "\"", "a", "=", " ", "&", "&quot;", "&amp;", "&#34;", "%", "%41", "%2541", "4", "1", ";", "quot;", "#", "&amp", "amp;", "%26", "%3B", "38;", "%25", "&#37;", "&#38;"]
        var left = 0
        for _ in 0..<60_000 {
            let b = Array((0..<Int.random(in: 1...12)).map { _ in part.randomElement()! }.joined().utf8)
            guard b.contains(0x5C), !ScrubNeedles.splitsEscape(b) else { continue }
            left += 1
            #expect(ScrubNeedles.flat(b, .both).bytes == ScrubNeedles.flat(b, .first).bytes, "\(String(decoding: b, as: UTF8.self).debugDescription)")
        }
        #expect(left > 1000)
    }

    @Test("a value with quotes, backslashes, percent signs and entities, in every mixture of nestings")
    func mixtures() {
        func html(_ s: String) -> String { s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "\"", with: "&quot;").replacingOccurrences(of: "<", with: "&lt;") }
        func php(_ s: String) -> String { Self.json(s, 1).replacingOccurrences(of: "/", with: "\\/") }
        let account = "{\n  \"type\": \"service_account\",\n  \"client_email\": \"made%40example.com\",\n  \"note\": \"a &amp; b\",\n  \"path\": \"C:\\\\keys\\\\new\"\n}\n"
        let values = ["pa\"ss\\word-0123456789", "a/b+c/made-up/0123456789", "x%41y&amp;z\\x41-0123456789", "first %41\nsecond &amp;amp; \"third\"\\end", account, "plain-value-0123456789"]
        let ways: [(String, (String) -> String)] = [
            ("JSON x3", { Self.json($0, 3) }), ("JSON x6", { Self.json($0, 6) }), ("PHP x3", { php(php(php($0))) }), ("JSON x3, percent", { Self.percent(Self.json($0, 3)) }),
            ("JSON x2, HTML", { html(Self.json($0, 2)) }), ("JSON x3, HTML", { html(Self.json($0, 3)) }), ("HTML, JSON x3", { Self.json(html($0), 3) }),
            ("percent, JSON x3", { Self.json(Self.percent($0), 3) }), ("JSON x2, HTML, JSON", { Self.json(html(Self.json($0, 2)), 1) }),
            ("lines, JSON x2", { Self.json(Self.wrap($0, 10, "\n"), 2) }),
        ]
        for v in values { for (name, way) in ways {
            let text = "x " + way(v) + " y\n"
            for (gate, step) in [(true, 0), (true, 50), (false, 0)] {
                let got = Self.out(text, v, gate: gate, step: step)
                // The last ten characters of the value as they stand in the text.
                #expect(!got.hasSuffix(" y\n") || got.contains("[secret"), "\(name), \(v.prefix(12).debugDescription), gate \(gate), step \(step)")
                #expect(!got.contains("0123456789") && !got.contains("service_account"), "\(name), \(v.prefix(12).debugDescription), gate \(gate), step \(step)")
            }
        } }
    }

    @Test("ordinary text with many line ends comes back as it was")
    func unchanged() {
        let texts = [Self.json("one line\nand another\r\nwith a\ttab and C:\\new\\table\n", 1), Self.json("first\nsecond", 4), "a\\\nb\r\n\r\nc\t\td\n", Self.wrap(Data("nothing in here but words, words and words".utf8).base64EncodedString(), 20, "\\n")]
        for t in texts { for v in [Self.one, Self.many] { for gate in [true, false] { for step in [0, 5] { #expect(Self.out(t, v, gate: gate, step: step) == t) } } } }
    }

    @Test("line ends written as escapes do not push the start of a value out; bare ones keep a stream moving")
    func streams() {
        for escaped in [#"\n"#, #"\\n"#, #"\\\\n"#, #"\u000a"#, "%0A", "&#10;", #"\\\\\\\\n"#] {
            let b64 = Array(Data(Self.one.utf8).base64EncodedString())
            let text = "x " + String(b64[..<40]) + String(repeating: escaped, count: 400) + String(b64[40...]) + " y\n"
            for gate in [true, false] {
                let got = Self.plain(Self.out(text, Self.one, gate: gate, step: 61, idle: !gate))
                #expect(!got.contains(String(b64[..<40])), "\(escaped), gate \(gate)")
            }
        }
        // A stream kept open with line ends still sends what came before them.
        let s = Scrubber(secrets: [("MADE_KEY", Self.one)], shapes: true, standIn: true)
        var got = s.feed(Data("data: first\n\n".utf8))
        for _ in 0..<400 { got += s.feed(Data("\n".utf8)) }
        #expect(String(decoding: got, as: UTF8.self).hasPrefix("data: first\n"))
    }

    @Test("long runs of backslashes and line ends take time in proportion to their length")
    func time() {
        let shapes: [(String, (Int) -> String)] = [
            ("backslashes", { String(repeating: "\\", count: $0) }), ("backslashes, n", { String(repeating: "\\", count: $0 - 1) + "n" }),
            ("written line ends", { String(repeating: "\\n", count: $0 / 2) }), ("written twice", { String(repeating: "\\\\n", count: $0 / 3) }),
            ("percent backslashes", { String(repeating: "%5C", count: $0 / 3) }), ("percent twice", { String(repeating: "%255Cn", count: $0 / 6) }),
            ("bare line ends", { String(repeating: "\r\n", count: $0 / 2) }), ("numbers", { String(repeating: "\\u000a", count: $0 / 6) }),
        ]
        func took(_ t: String, gate: Bool, step: Int) -> Duration {
            let s = Scrubber(needles: ScrubNeedles(secrets: [("MADE_KEY", Self.one), ("MANY", Self.many)]), shapes: gate, standIn: gate), b = Data(t.utf8), at = ContinuousClock.now
            for k in stride(from: 0, to: b.count, by: step) { _ = s.feed(b[k..<min(b.count, k + step)]) }
            _ = s.finish()
            return ContinuousClock.now - at
        }
        for (name, make) in shapes { for gate in [true, false] { for step in [1 << 20, 4096] {
            let short = took(make(10_000), gate: gate, step: step), long = took(make(80_000), gate: gate, step: step)
            #expect(long < max(short, .milliseconds(50)) * 40, "\(name), gate \(gate), pieces of \(step)")
        } } }
    }
}
