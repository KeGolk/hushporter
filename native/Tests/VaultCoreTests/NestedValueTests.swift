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
