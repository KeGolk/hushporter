import Foundation
import Testing
@testable import VaultCore

// One key's value inside another's (`id`, and `id:secret`), and two values that share characters. The mark of one must
// not let the rest of the other go. Values are made up per run; a failure names the case, never the value.

private let set = Array("abcdefghijkmnopqrstuvwxyzABCDEFGHIJKLMNPQRSTUVWXYZ0123456789")
private func text(_ n: Int) -> String { String((0..<n).map { _ in set.randomElement()! }) }
private func esc(_ s: String, _ f: String) -> String { s.unicodeScalars.map { String(format: f, $0.value) }.joined() }

/// The longest piece of `v` that stands in `d`, in the text, in its decoded view, or in either without line breaks and NULs.
private func left(of v: String, in d: Data) -> Int {
    let b = [UInt8](d), views = [b, ScrubNeedles.decodedView(b, maps: false)?.bytes ?? b].flatMap { [$0, $0.filter { $0 != 0 && $0 != 0x0A && $0 != 0x0D }] }
    let raw = [[UInt8](v.utf8), [UInt8](Data(v.utf8).map { String(format: "%02x", $0) }.joined().utf8), [UInt8](Data(v.utf8).base64EncodedString().utf8)]
    var most = 0
    for view in views {
        let hay = String(decoding: view, as: UTF8.self)
        for n in raw {
            let s = String(decoding: n, as: UTF8.self)
            var i = s.startIndex
            while let e = s.index(i, offsetBy: most + 1, limitedBy: s.endIndex) {
                if hay.contains(s[i..<e]) { most += 1 } else { i = s.index(after: i) }
            }
        }
    }
    return most
}

private func run(_ s: Scrubber, _ d: Data, _ chunk: Int, idle: Bool = false) -> Data {
    var out = Data(), at = 0
    while at < d.count {
        out += s.feed(Data(d[at..<min(d.count, at + chunk)])); at += chunk
        if idle { out += s.flushIdle() }
    }
    return out + s.finish()
}

@Suite struct NestedValueTests {
    static let modes = [(false, false), (true, true)]

    /// `pair` holds `id`: in the encodings no form lists, nothing of the rest of it comes out, whatever the pieces.
    @Test func theRestOfAValueAroundAnotherOneStaysIn() {
        for order in 0..<3 {
            let id = text(12), rest = text(20)
            let pair = order == 0 ? "\(id):\(rest)" : order == 1 ? "\(rest):\(id)" : "\(rest):\(id):\(text(14))"
            let secrets = [(name: "ID", value: id), (name: "PAIR", value: pair)]
            let hexed = Data(pair.utf8).map { String(format: "%02x", $0) }.joined(), b64 = Data(pair.utf8).base64EncodedString()
            func lines(_ s: String, _ n: Int, _ br: String) -> String {
                stride(from: 0, to: s.count, by: n).map { String(s.dropFirst($0).prefix(n)) }.joined(separator: br)
            }
            var cases: [(String, Data)] = [
                ("as it is", Data(pair.utf8)), ("every %", Data(esc(pair, "%%%02x").utf8)), ("the : as %", Data(pair.replacingOccurrences(of: ":", with: "%3a").utf8)),
                ("the : as \\u", Data(pair.replacingOccurrences(of: ":", with: "\\u003a").utf8)),
                ("the id plain, the rest %", Data(pair.replacingOccurrences(of: rest, with: esc(rest, "%%%02x")).utf8)),
                ("the id plain, the rest \\u", Data(pair.replacingOccurrences(of: rest, with: esc(rest, "\\u%04x")).utf8)),
                ("the id plain, the rest &#", Data(pair.replacingOccurrences(of: rest, with: esc(rest, "&#%d;")).utf8)),
                ("hex, the : as %", Data(hexed.replacingOccurrences(of: "3a", with: "%33a").utf8)), ("hex in lines", Data(lines(hexed, 26, "\n").utf8)),
                ("base64 in lines", Data(lines(b64, 24, "\r\n").utf8)), ("base64 in lines, \\n", Data(lines(b64, 20, "\\n").utf8)),
            ]
            for little in [true, false] {
                let wide = Data(pair.utf16.flatMap { little ? [UInt8($0 & 255), UInt8($0 >> 8)] : [UInt8($0 >> 8), UInt8($0 & 255)] })
                cases += [("UTF-16 \(little)", wide), ("UTF-16 \(little), its outer NUL missing", little ? wide.dropLast() : Data(wide.dropFirst()))]
            }
            for (name, written) in cases { for (shapes, standIn) in NestedValueTests.modes { for chunk in [100_000, 40, 7, 1] {
                let s = Scrubber(secrets: secrets, shapes: shapes, standIn: standIn)
                let out = run(s, Data("~ ".utf8) + written + Data(" ~".utf8), chunk)
                // Five characters of base64 or hex may be there by chance.
                #expect(left(of: rest, in: out) < 6, "\(name), order \(order), pieces of \(chunk), \(standIn): \(left(of: rest, in: out)) characters, cut \(s.isCut)")
                #expect(s.markedValue)
            } } }
        }
    }

    /// Written in a form that is listed, the longer value is marked as itself, in any pieces.
    @Test func theLongerValueIsMarkedWhole() {
        let id = text(12), pair = "\(id):\(text(20))/\(text(4))", secrets = [(name: "ID", value: id), (name: "PAIR", value: pair)]
        for form in Scrubber.byteForms(of: pair) { for (shapes, standIn) in NestedValueTests.modes { for chunk in [100_000, 9, 1] {
            let s = Scrubber(secrets: secrets, shapes: shapes, standIn: standIn)
            #expect(run(s, Data("~ ".utf8) + form + Data(" ~".utf8), chunk) == Data("~ [secret PAIR] ~".utf8), "a form of \(form.count) bytes, pieces of \(chunk), \(standIn)")
        } } }
    }

    /// `hushporter run`: the program stops for a while with the shorter value out, then writes the rest.
    @Test func aPauseInsideALongerValueDoesNotLetTheRestGo() {
        let id = text(12), rest = text(20)
        for sep in [":", " ", "%3a"] {
            let s = Scrubber(secrets: [("ID", id), ("PAIR", "\(id)\(sep == "%3a" ? ":" : sep)\(rest)")])
            var out = s.feed(Data("x \(id)".utf8))
            for _ in 0..<12 { out += s.flushIdle() }
            for c in (sep + rest + " y\n").utf8 { out += s.feed(Data([c])); out += s.flushIdle() }
            out += s.finish()
            #expect(left(of: rest, in: out) < 6, "\(sep.debugDescription): \(left(of: rest, in: out)) characters")
        }
    }

    /// Two values that share characters: the stream stops, in any form that is listed and in any pieces.
    @Test func twoValuesThatShareCharactersStopTheStream() {
        let a = text(16), both = text(8), c = text(16), secrets = [(name: "A", value: a + both), (name: "B", value: both + c)]
        for (name, t) in [("as it is", a + both + c), ("every %", esc(a + both + c, "%%%02x")), ("every \\u", esc(a + both + c, "\\u%04x")), ("half", a + both + esc(c, "%%%02x"))] {
            for (shapes, standIn) in NestedValueTests.modes { for chunk in [100_000, 40, 3, 1] {
                let s = Scrubber(secrets: secrets, shapes: shapes, standIn: standIn)
                let out = run(s, Data("~ \(t) ~".utf8), chunk)
                #expect(left(of: a, in: out) < 6 && left(of: c, in: out) < 6, "\(name), pieces of \(chunk), \(standIn)")
                #expect(s.isCut)
            } }
        }
    }

    /// Two values one after the other share nothing, whatever encoding they are written in.
    @Test func twoValuesSideBySideAreBothMarked() {
        let a = text(24), b = text(24), secrets = [(name: "A", value: a), (name: "B", value: b)]
        for f in [{ $0 }, { Data($0.utf8).map { String(format: "%02x", $0) }.joined() }, { esc($0, "%%%02x") }] as [(String) -> String] {
            for chunk in [100_000, 5, 1] {
                let s = Scrubber(secrets: secrets, shapes: true, standIn: true)
                #expect(run(s, Data("~ \(f(a))\(f(b)) ~".utf8), chunk) == Data("~ [secret A][secret B] ~".utf8))
            }
        }
        for little in [true, false] {
            let wide = Data("~ \(a)\(b) ~".utf16.flatMap { little ? [UInt8($0 & 255), UInt8($0 >> 8)] : [UInt8($0 >> 8), UInt8($0 & 255)] })
            let s = Scrubber(secrets: secrets), out = run(s, wide, 7)
            #expect(left(of: a, in: out) < 6 && left(of: b, in: out) < 6)
        }
    }

    /// One value under two names, and a value that repeats itself: no overlap of two keys.
    @Test func oneValueUnderTwoNamesIsMarked() {
        let v = String(repeating: text(5), count: 4)
        let s = Scrubber(secrets: [("A", v), ("B", v)], shapes: true, standIn: true)
        let out = String(decoding: run(s, Data("~ \(v)\(v.prefix(10)) ~".utf8), 9), as: UTF8.self)
        #expect(!s.isCut && out.hasPrefix("~ [secret ") && out.hasSuffix(" ~"))
    }

    /// SPEC 7.5: hex or base64 of a value written with escapes in small pieces: nothing of it goes out before the whole is there.
    @Test func anEscapedEncodingInSmallPiecesDoesNotStartToGoOut() {
        let v = text(33), hexed = Data(v.utf8).map { String(format: "%02x", $0) }.joined(), b64 = Data(v.utf8).base64EncodedString()
        for (name, t) in [("hex", hexed), ("base64", b64)] { for f in ["\\u%04x", "%%%02x", "&#%d;", "&#x%031x;"] { for before in ["", "\\u00", "&#x"] {
            let s = Scrubber(secrets: [("K", v)], shapes: true, standIn: true)
            let out = run(s, Data("~ \(before)\(esc(t, f)) ~".utf8), 40)
            #expect(s.isCut && out.count <= 2 + before.utf8.count, "\(name) as \(f) after \(before.debugDescription): \(out.count) bytes out")
        } } }
    }

    /// Every mix of how `/` is written in JSON inside JSON is a form, and is marked.
    @Test func jsonInJsonInEveryWay() {
        let v = "\(text(10))/\(text(10))\"\(text(6))/\(text(4))"
        let forms = Scrubber.forms(of: v)
        for inner in [false, true] { for outer in [false, true] {
            #expect(forms.contains(Scrubber.jsonEscaped(Scrubber.jsonEscaped(v, slash: inner), slash: outer)))
        } }
    }

    /// Long bodies that hold no value come back as they are: hex digits, digits, one letter, a disk image.
    @Test func longBodiesComeBackWhole() {
        let v = text(40), secrets = [(name: "K", value: v), (name: "ID", value: String(v.prefix(12)))]
        var image = Data()
        while image.count < 3 << 20 {
            image += Data((0..<Int.random(in: 1...200)).map { _ in UInt8.random(in: 1...255) }).filter { $0 != 0x26 && $0 != 0x2D } + Data(count: [3, 15, 17, 4096, 70_000].randomElement()!)
        }
        let bodies: [(String, Data)] = [
            ("hex", Data((0..<(3 << 20)).map { _ in "0123456789abcdef".utf8.randomElement()! })), ("digits", Data((0..<(3 << 20)).map { _ in UInt8.random(in: 0x30...0x39) })),
            ("one letter", Data(repeating: 0x61, count: 3 << 20)), ("image", image),
        ]
        for (name, d) in bodies {
            let s = Scrubber(secrets: secrets), t = ContinuousClock.now
            #expect(run(s, d, 65536) == d && !s.isCut, "\(name)")
            print("long body \(name): \(ContinuousClock.now - t)")
        }
    }
}

/// Passwords made of words get a longer first look (`WrittenFinder`), and all keys can be short.
@Suite struct WordPasswordTests {
    private static let words = ["sunflower", "marmalade", "waterfall", "blackbird", "raincloud", "hazelnut", "driftwood", "lighthouse"]
    private static func password(_ n: Int, odd: Int? = nil) -> String {
        var v = Array((0..<12).map { _ in words.randomElement()! }.joined(separator: "-").prefix(n))
        if let odd { v[odd] = "é" }
        // `\u005a` holds a `u` with a backslash before it, which some readers take as a plain `u`: that would finish the value.
        if v.last == "u" { v[n - 1] = "k" }
        return String(v)
    }
    private static func partly(_ v: String, _ n: Int) -> String { String(v.enumerated().map { $0.offset < n ? $0.element : "Z" }) }
    static let ways: [(String, @Sendable (String) -> String)] = [("plain", { $0 }), ("%xx", { Data($0.utf8).map { String(format: "%%%02x", $0) }.joined() }),
        ("half", { $0.unicodeScalars.enumerated().map { $0.offset % 2 == 1 ? String(format: "\\u%04x", $0.element.value) : String($0.element) }.joined() }),
        ("hex", { esc(Data($0.utf8).map { String(format: "%02x", $0) }.joined(), "%%%02x") }), ("base64", { esc(Data($0.utf8).base64EncodedString(), "%%%02x") })]

    @Test func aPasswordOfWordsIsFoundWholeAndOnlyWhole() {
        for (n, odd) in [(9, nil), (12, nil), (31, nil), (32, nil), (33, nil), (33, 31), (34, 32), (45, nil), (70, 30)] as [(Int, Int?)] {
            let v = Self.password(n, odd: odd), needles = ScrubNeedles(secrets: [("K", v)])
            #expect(ScrubNeedles.guessable(Array(v.utf8)))
            for (name, way) in Self.ways { for open in ["", "%4", "\\u00"] { for chunk in [7, 100_000] {
                let d = Data("some text \(open)\(way(v)) and more\n".utf8)
                #expect(left(of: v, in: run(Scrubber(needles: needles, shapes: true, standIn: true), d, chunk)) < 9, "\(name) after \(open), \(n) characters, pieces of \(chunk)")
                for k in [1, 8, n - 1] where k < n && name != "base64" {
                    let g = Data("some text \(open)\(way(Self.partly(v, k))) and more\n".utf8)
                    #expect(run(Scrubber(needles: needles, shapes: true, standIn: true), g, chunk) == g, "\(name) after \(open), \(k) of \(n) right")
                }
            } } }
        }
    }

    /// C62: with a long run of NULs inside it, a value stops the stream. Beside it, the run changes nothing.
    @Test func aValueSpreadOverALongRunOfNULsStopsTheStream() {
        let v = text(35), needles = ScrubNeedles(secrets: [("K", v)])
        for chunk in [1400, 65536, 2_000_000] {
            let s = Scrubber(needles: needles, shapes: true, standIn: true)
            let o = run(s, Data("some text \(v.dropLast())".utf8) + Data(count: 1_500_000) + Data("\(v.last!) and more\n".utf8), chunk)
            #expect(s.isCut && left(of: v, in: o) < 8, "pieces of \(chunk)")
            let t = Scrubber(needles: needles, shapes: true, standIn: true)
            let p = run(t, Data("some text \(v)".utf8) + Data(count: 1_500_000) + Data("and more\n".utf8), chunk)
            #expect(!t.isCut && p == Data("some text [secret K]".utf8) + Data(count: 1_500_000) + Data("and more\n".utf8), "beside it, pieces of \(chunk)")
        }
    }

    @Test func aRandomKeyIsNotTakenForWords() {
        let some = (0..<200).filter { _ in ScrubNeedles.guessable(Array(text(40).utf8)) }.count
        #expect(some < 10)
    }

    /// SPEC 7.5, what a stream holds back: with short keys only, a token in long entities is still seen whole before any of it goes.
    @Test func shortKeysStillHoldATokenWhole() {
        let hex = Array("0123456789abcdef"), tokens = ["sntryu_" + String((0..<64).map { _ in hex.randomElement()! }), "pypi-AgEIcHlwaS5vcmc" + text(54), "xai-" + text(60), "ghp_" + text(36)]
        for t in tokens { for zeros in [0, 4, 20, 31] { for chunk in [1, 40, 1400] {
            let z = String(repeating: "0", count: zeros)
            for f in ["&#x\(z)%x;", "&#\(z)%d;", "\\u%04x", "%%%02x"] {
                let d = Data(("some text " + esc(t, f) + " and more " + String(repeating: "~", count: 3000)).utf8)
                let o = run(Scrubber(needles: ScrubNeedles(secrets: [("A", text(8)), ("B", text(8))]), shapes: true, standIn: true), d, chunk)
                #expect(left(of: t, in: o) < 8, "\(t.prefix(4)) as \(f.prefix(3)), \(zeros) zeros, pieces of \(chunk)")
            }
        } } }
    }
}

/// A value with a letter past ASCII, in the spellings that programs with an older character set give it: its UTF-8 read as
/// Latin-1 or Windows-1252 (`é` as `Ã©`, what many servers make of a header), and the value written in one of those.
@Suite struct OldCharacterSetTests {
    static let high: [UInt32] = [0x20AC, 0x81, 0x201A, 0x192, 0x201E, 0x2026, 0x2020, 0x2021, 0x2C6, 0x2030, 0x160, 0x2039, 0x152, 0x8D, 0x17D, 0x8F,
        0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x2DC, 0x2122, 0x161, 0x203A, 0x153, 0x9D, 0x17E, 0x178]
    static func misread(_ v: String, _ windows: Bool) -> String {
        var out = String.UnicodeScalarView()
        for b in v.utf8 { out.append(Unicode.Scalar(windows && b >= 0x80 && b < 0xA0 ? high[Int(b) - 0x80] : UInt32(b))!) }
        return String(out)
    }
    static func own(_ v: String, _ windows: Bool) -> [UInt8]? {
        var out: [UInt8] = []
        for u in v.unicodeScalars {
            if u.value < 0x80 || u.value < 0x100 && (!windows || u.value >= 0xA0) { out.append(UInt8(u.value)) }
            else if windows, let k = high.firstIndex(of: u.value) { out.append(UInt8(k + 0x80)) } else { return nil }
        }
        return out
    }

    @Test func everySpellingOfALetterPastASCIIIsMasked() {
        for letter in ["é", "É", "š", "€", "ć", "🔑"] {
            let a = "pa" + text(6), b = text(20), v = a + letter + b, needles = ScrubNeedles(secrets: [("OTHER", text(30)), ("K", v)])
            var spelled: [(String, [UInt8])] = []
            for windows in [false, true] {
                for (how, w) in [("as it is", v), ("capitals", v.uppercased()), ("small letters", v.lowercased())] {
                    let m = OldCharacterSetTests.misread(w, windows)
                    spelled.append(("misread \(windows), \(how)", Array(m.utf8)))
                    spelled.append(("misread \(windows), \(how), \\u", Array(m.utf16.map { $0 > 126 ? String(format: "\\u%04x", $0) : String(UnicodeScalar(UInt8($0))) }.joined().utf8)))
                    spelled.append(("misread \(windows), \(how), all \\u", Array(m.utf16.map { String(format: "\\u%04X", $0) }.joined().utf8)))
                    if let o = OldCharacterSetTests.own(w, windows) {
                        spelled.append(("own \(windows), \(how)", o))
                        spelled.append(("own \(windows), \(how), %xx", Array(o.map { $0 > 126 ? String(format: "%%%02X", $0) : String(UnicodeScalar($0)) }.joined().utf8)))
                    }
                }
                let m = OldCharacterSetTests.misread(v, windows)
                for d in [Data(m.utf8), OldCharacterSetTests.own(v, windows).map { Data($0) }].compactMap({ $0 }) {
                    spelled.append(("base64 \(windows)", Array((Data("me:".utf8) + d).base64EncodedString().utf8)))
                    spelled.append(("hex \(windows)", Array(d.map { String(format: "%02x", $0) }.joined().utf8)))
                    spelled.append(("every %xx \(windows)", Array(d.map { String(format: "%%%02x", $0) }.joined().utf8)))
                }
            }
            for (name, form) in spelled { for (shapes, standIn) in [(false, false), (true, true)] { for chunk in [3, 100_000] {
                let o = run(Scrubber(needles: needles, shapes: shapes, standIn: standIn), Data("{\"h\":\"".utf8) + Data(form) + Data("\"}\n".utf8), chunk)
                let most = [a, a.uppercased(), a.lowercased(), b, b.uppercased(), b.lowercased(), "me:" + v].map { left(of: $0, in: o) }.max()!
                #expect(most < 8, "\(letter), \(name), \(standIn ? "gate" : "run"), pieces of \(chunk): \(most) characters readable")
            } } }
        }
    }

    /// A value whose letters are one byte each, as JSON, HTML and URL writers leave it.
    @Test func theSingleBytesInsideJSONAndHTML() {
        for windows in [false, true] {
            let a = "pa" + text(6), b = text(20), v = a + "é\"/&'<" + b, needles = ScrubNeedles(secrets: [("K", v)])
            let o = OldCharacterSetTests.own(v, windows)!
            func write(_ to: [UInt8: String]) -> [UInt8] { o.flatMap { c in to[c].map { Array($0.utf8) } ?? [c] } }
            let json: [UInt8: String] = [0x22: "\\\"", 0x2F: "\\/"], html: [UInt8: String] = [0x22: "&quot;", 0x26: "&amp;", 0x27: "&#39;", 0x3C: "&lt;"]
            let js = o.flatMap { c in c < 0x80 && "!'()*-._~".utf8.contains(c) || c < 0x80 && Unicode.Scalar(c).properties.isAlphabetic || (0x30...0x39).contains(c) ? [c] : Array(String(format: "%%%02X", c).utf8) }
            for form in [write(json), write(html), js] { for (shapes, standIn) in [(false, false), (true, true)] { for chunk in [3, 100_000] {
                let out = run(Scrubber(needles: needles, shapes: shapes, standIn: standIn), Data("x ".utf8) + Data(form) + Data(" y\n".utf8), chunk)
                #expect(max(left(of: a, in: out), left(of: b, in: out)) < 8)
            } } }
        }
    }

    /// The value as UTF-16, either way round, and what an older character set makes of it as UTF-16 too.
    @Test func realUTF16BytesAreMasked() {
        for letter in ["é", "š", "€", "ć", "č", "🔑"] {
            let a = "pa" + text(6), b = text(20), v = a + letter + b, needles = ScrubNeedles(secrets: [("K", v)])
            for w in [v, OldCharacterSetTests.misread(v, false), OldCharacterSetTests.misread(v, true)] { for big in [false, true] {
                let form = Data(w.utf16.flatMap { big ? [UInt8($0 >> 8), UInt8($0 & 0xFF)] : [UInt8($0 & 0xFF), UInt8($0 >> 8)] })
                for (shapes, standIn) in [(false, false), (true, true)] { for chunk in [3, 100_000] {
                    let out = run(Scrubber(needles: needles, shapes: shapes, standIn: standIn), Data("x ".utf8) + form + Data(" y\n".utf8), chunk)
                    #expect(max(left(of: a, in: out), left(of: b, in: out)) < 8, "\(letter) \(big ? "big" : "little") end first, \(standIn ? "gate" : "run")")
                } }
            } }
        }
    }

    /// Two `\u` escapes that stand for one character past the first 65,536, whatever stands around them.
    @Test func aPairOfEscapesIsOneCharacter() {
        for round in 0..<40 {
            let a = "pa" + text(6), b = text(20), v = a + "🔑" + b, needles = ScrubNeedles(secrets: [("K", v)])
            let units = { (s: String, f: String) in s.utf16.map { String(format: f, $0) }.joined() }
            let mixed = v.unicodeScalars.map { u in
                if u.value > 126 { return units(String(u), round % 2 == 0 ? "\\u%04x" : "\\u%04X") }
                return [String(u), String(format: "%%%02x", u.value), String(format: "\\u%04x", u.value), String(format: "&#%d;", u.value)].randomElement()!
            }.joined()
            let forms = [mixed, "%4" + mixed, "\\u00" + mixed, mixed.replacingOccurrences(of: "\\", with: "\\\\"), "%4" + mixed.replacingOccurrences(of: "\\", with: "\\\\"),
                         "%4" + mixed.replacingOccurrences(of: "\\", with: "\\u005c")]
            for (k, form) in forms.enumerated() { for chunk in [1, 5, 100_000] {
                let s = Scrubber(needles: needles, shapes: true, standIn: true)
                let out = run(s, Data("{\"h\":\"".utf8) + Data(form.utf8) + Data("\"}\n".utf8), chunk)
                #expect(max(left(of: a, in: out), left(of: b, in: out)) < 8 && (s.isCut || s.markedValue), "form \(k), pieces of \(chunk)")
            } }
        }
    }

    /// A letter as its HTML name, as PHP's `htmlentities` writes it. The names of characters past ASCII keep their letter case.
    @Test func aLetterAsItsHTMLNameIsMasked() {
        let names = ["é": "eacute", "É": "Eacute", "ü": "uuml", "ß": "szlig", "€": "euro", "š": "scaron", "Š": "Scaron", "½": "frac12", "²": "sup2", "∴": "there4", "ϑ": "thetasym", "Θ": "Theta"]
        for (letter, name) in names {
            let a = "pa" + text(6), b = text(20), v = a + letter + b, needles = ScrubNeedles(secrets: [("K", v)])
            func look(_ t: String, _ shapes: Bool, _ standIn: Bool, _ chunk: Int) -> (Data, Bool) {
                let s = Scrubber(needles: needles, shapes: shapes, standIn: standIn)
                return (run(s, Data("<p>\(t)</p>\n".utf8), chunk), s.markedValue || s.isCut)
            }
            for (shapes, standIn) in [(false, false), (true, true)] { for chunk in [1, 5, 100_000] {
                for t in ["\(a)&\(name);\(b)", "\(a)&amp;\(name);\(b)", "%4\(a)&\(name);\(b)", "&#\(a.utf8.first!);\(a.dropFirst())&\(name);\(b)"] {
                    let (o, met) = look(t, shapes, standIn, chunk)
                    #expect(max(left(of: a, in: o), left(of: b, in: o)) < 8 && met, "\(name) in \(t.prefix(5))..., \(standIn ? "gate" : "run"), pieces of \(chunk)")
                }
                // Another name, or this one in other letters, is another character: no value stands there.
                for other in [name == "eacute" ? "egrave" : "eacute", name.uppercased()] {
                    let t = "\(a)&\(other);\(b)", (o, met) = look(t, shapes, standIn, chunk)
                    #expect(o == Data("<p>\(t)</p>\n".utf8) && !met, "\(name): \(other) was taken for it")
                }
            } }
        }
    }

    @Test func aGuessAtAPartIsNoAnswer() {
        let v = "pa" + text(6) + "é" + text(20), needles = ScrubNeedles(secrets: [("K", v)])
        for windows in [false, true] { for w in [String(v.dropLast()), String(v.dropFirst()), String(v.prefix(12))] {
            for form in [Data(OldCharacterSetTests.misread(w, windows).utf8), Data(OldCharacterSetTests.own(w, windows)!)] {
                let d = Data("some ".utf8) + form + Data(" text\n".utf8), s = Scrubber(needles: needles, shapes: true, standIn: true)
                #expect(run(s, d, 5) == d && !s.isCut && !s.markedValue)
            }
        } }
    }

    @Test func aKeyInsideAKeyInAnOldCharacterSet() {
        let id = "id" + text(5) + "é" + text(8), v = id + ":" + text(20), needles = ScrubNeedles(secrets: [("ID", id), ("PAIR", v)])
        for windows in [false, true] { for form in [Data(OldCharacterSetTests.misread(v, windows).utf8), Data(OldCharacterSetTests.own(v, windows)!)] {
            let o = run(Scrubber(needles: needles, shapes: true, standIn: true), Data("x ".utf8) + form + Data(" y\n".utf8), 7)
            #expect(left(of: String(v.suffix(20)), in: o) < 8)
        } }
    }
}
