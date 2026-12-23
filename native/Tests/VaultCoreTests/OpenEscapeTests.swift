import Foundation
import Testing
@testable import VaultCore

// A value written with escapes, where reading the escapes from the left does not give the value back: an escape the
// text before it left open takes the value's first characters, or the value holds `&`, `\` or `%` of its own and is
// undone once too often. Values are made up per run; a failure names the case, never the value.

private func hex(_ c: Character, _ f: String) -> String { String(format: f, c.unicodeScalars.first!.value) }
private func half(_ v: String, _ f: (Character) -> String) -> String {
    v.enumerated().map { $0.offset % 2 == 1 ? f($0.element) : String($0.element) }.joined()
}

/// Encodings of a value that no fixed form covers, so only the decoded reading finds them.
private let encodings: [(name: String, of: @Sendable (String) -> String)] = [
    ("every character \\u", { $0.map { hex($0, "\\U%04X") }.joined() }),
    ("half \\u", { half($0) { hex($0, "\\u%04x") } }),
    ("half %", { half($0) { hex($0, "%%%02x") } }),
    ("every character %", { $0.map { hex($0, "%%%02X") }.joined() }),
    ("half \\x", { half($0) { hex($0, "\\x%02x") } }),
    ("every character &#", { $0.map { hex($0, "&#%d;") }.joined() }),
    ("half &#x", { half($0) { hex($0, "&#x%x;") } }),
    ("half &amp;#", { half($0) { hex($0, "&amp;#%d;") } }),
    ("half &#38;#x", { half($0) { hex($0, "&#38;#x%x;") } }),
    ("half %25", { half($0) { hex($0, "%%25%02x") } }),
    ("half %5Cu", { half($0) { hex($0, "%%5Cu%04x") } }),
]

private func letters(_ n: Int, _ from: String = "abcdefghijkmnopqrstuvwxyzABCDEFGHIJKLMNPQRSTUVWXYZ") -> String { String((0..<n).map { _ in from.randomElement()! }) }

@Suite struct OpenEscapeTests {
    static let opens = ["", "%", "%4", "%2", "%25", "%254", "\\", "\\x", "\\x4", "\\u", "\\u0", "\\u00", "\\u006", "&", "&#", "&#x", "&#x6", "&#9",
                        "&amp;", "&amp;#", "&amp;#x", "&#38;#x6", "\\\\", "%5C", "%5Cu00", "%26%23"]

    static func modes() -> [(Bool, Bool)] { [(false, false), (true, true)] }

    /// The mark stands where the value stood, and nothing of the value is left on either side.
    private func check(_ v: String, _ enc: (name: String, of: @Sendable (String) -> String), open: String, _ kind: String) {
        let written = enc.of(v)
        for (shapes, standIn) in OpenEscapeTests.modes() {
            for chunk in [written.utf8.count + 100, 5, 1] {
                let s = Scrubber(secrets: [("K", v)], shapes: shapes, standIn: standIn)
                let body = Data("x \(open)\(written) end".utf8)
                var out = Data(), at = 0
                while at < body.count { out += s.feed(body[at..<min(body.count, at + chunk)]); at += chunk }
                out += s.finish()
                let text = String(decoding: out, as: UTF8.self)
                let left = text.replacingOccurrences(of: "[secret K]", with: "")
                #expect(text.contains("[secret K]") && left.utf8.count <= "x \(open) end".utf8.count,
                        "\(enc.name) after \(open.debugDescription), \(kind), chunks of \(chunk), \(standIn): \(text.contains("[secret K]") ? "marked" : "not marked"), \(left.utf8.count) of \(body.count) bytes left")
            }
        }
    }

    @Test func aValueAfterAnOpenEscapeIsFound() {
        // The first characters are ones an escape can take: hex digits.
        // Not a 3 and a digit: `3\x34` reads as `34` from its start and from inside the escape too, and the mark then begins there.
        // The 3 is all that is left of the value.
        var random = "39"
        while random.wholeMatch(of: /3[0-9].*/) != nil { random = letters(6, "0123456789abcdef") + letters(26) }
        for v in ["4a6b" + letters(28), random] {
            for e in encodings { for o in OpenEscapeTests.opens { check(v, e, open: o, "a value that starts with hex digits") } }
        }
    }

    @Test func aValueThatHoldsAnEscapeOfItsOwnIsFound() {
        for own in ["&amp;", "&#65;", "\\", "\\n", "\\u0041", "%", "%41", "%25", "\\\\", "&lt;%5C"] {
            let v = letters(12) + own + letters(12)
            for e in encodings { for o in ["", "%4", "\\"] { check(v, e, open: o, "a value that holds \(own.debugDescription)") } }
        }
    }

    /// The value's own backslash as it stands, every character around it written as an escape.
    @Test func aBareBackslashBetweenEscapesIsFound() {
        let v = letters(12) + "\\" + letters(12)
        for (name, f) in [("%", "%%%02x"), ("\\u", "\\u%04x"), ("\\x", "\\x%02x"), ("&#", "&#%d;"), ("&amp;#x", "&amp;#x%x;")] {
            for o in ["", "\\", "%4"] {
                check(v, (name, { $0.map { $0 == "\\" ? "\\" : hex($0, f) }.joined() }), open: o, "a bare backslash in the value")
            }
        }
    }

    /// Everything of a value but its first or its last characters is no value: it is not marked, cut or answered in any way, so
    /// the parts of a value can't be guessed one after the other.
    @Test func aPartOfAValueTellsNothing() {
        let v = letters(8) + "4a6b" + letters(20), other = letters(8)
        for e in encodings { for part in [String(v.dropFirst(8)), String(v.dropFirst()), String(v.dropLast()), other + v.dropFirst(8)] {
            for (shapes, standIn) in OpenEscapeTests.modes() {
                let s = Scrubber(secrets: [("K", v)], shapes: shapes, standIn: standIn), text = Data("x %4\(e.of(part)) end".utf8)
                #expect(s.feed(text) + s.finish() == text && !s.isCut && !s.markedValue, "\(e.name), \(part.count) of \(v.count) characters")
            }
        } }
    }

    /// Base64 of the value, its `/` and `+` escaped or its lines wrapped, behind an open escape: the stream stops.
    @Test func anEncodingAfterAnOpenEscapeStopsTheStream() {
        var v = ""
        repeat { v = letters(24) + "?>" + letters(6) + "?~" } while !Data(v.utf8).base64EncodedString().contains("/")
        let b64 = Data(v.utf8).base64EncodedString()
        let first = b64.first!
        for written in [b64.replacingOccurrences(of: "/", with: "\\/"), b64.replacingOccurrences(of: "/", with: "\\u002F"), half(b64) { hex($0, "%%%02x") },
                        b64.prefix(20) + "\\n" + b64.dropFirst(20), b64.prefix(20) + "\r\n" + b64.dropFirst(20)] {
            for o in ["", "%4", "\\", "\\u00", "&#x"] {
                let s = Scrubber(secrets: [("K", v)], shapes: true, standIn: true)
                let out = s.feed(Data("x \(o)\(written) end".utf8)) + s.finish()
                let text = String(decoding: out, as: UTF8.self)
                #expect(s.isCut || text.contains("[secret K]"), "after \(o.debugDescription), first \(first.isHexDigit)")
            }
        }
    }

    /// Text that only looks like it stays as it is, and text full of open escapes costs no more than other text.
    @Test func otherTextIsLeftAlone() {
        let v = "4a6b" + letters(28)
        let text = "100% of \\u00 and &amp;#x and %4" + v.dropLast() + " \\" + v.dropFirst() + " &#38;#x; %25%25 \\\\\\\\ C:\\dir\\new"
        for (shapes, standIn) in OpenEscapeTests.modes() {
            let s = Scrubber(secrets: [("K", v)], shapes: shapes, standIn: standIn)
            #expect(s.feed(Data(text.utf8)) + s.finish() == Data(text.utf8))
            #expect(!s.isCut && !s.markedValue)
        }
    }

    /// A field written to the log, with the value the same way in it.
    @Test func aLogFieldWithSuchAValueIsMarked() {
        let v = "4a6b" + letters(28), t = ScrubNeedles(secrets: [("K", v)])
        for e in encodings { for o in ["%4", "\\u00", "&amp;#x"] {
            let out = t.logSafe("/a/\(o)\(e.of(v))/b")
            #expect(out.contains("[secret"), "\(e.name) after \(o.debugDescription)")
        } }
    }
}
