import Foundation
import Testing
@testable import VaultCore

// Conformance step 1 gaps 1 and 2: a value with only some characters escaped, and a value in entities padded past
// the stream hold. Values are random per run; failures name the form, never the value.
private func value() -> String { "pv_" + UUID().uuidString.replacingOccurrences(of: "-", with: "") + "/+=" }

private func half(_ v: String, _ f: (Character) -> String) -> String {
    v.enumerated().map { $0.offset % 2 == 1 ? f($0.element) : String($0.element) }.joined()
}

/// What a reader recovers: entities, \u and percent escapes undone.
private func readable(_ s: String) -> String {
    var t = s.replacingOccurrences(of: "&amp;", with: "&").replacingOccurrences(of: "&#38;", with: "&")
    for (p, radix) in [("&#0*([0-9]+);", 10), ("\\\\u([0-9a-fA-F]{4})", 16), ("\\\\x([0-9a-fA-F]{2})", 16), ("%([0-9a-fA-F]{2})", 16)] {
        let re = try! NSRegularExpression(pattern: p)
        var out = "", at = t.startIndex
        for m in re.matches(in: t, range: NSRange(t.startIndex..., in: t)) {
            let r = Range(m.range, in: t)!, d = Range(m.range(at: 1), in: t)!
            out += t[at..<r.lowerBound]
            out += UInt32(t[d], radix: radix).flatMap(Unicode.Scalar.init).map { String(Character($0)) } ?? ""
            at = r.upperBound
        }
        t = out + t[at...]
    }
    return (try! NSRegularExpression(pattern: "&#x([0-9a-fA-F]+);")).matches(in: t, range: NSRange(t.startIndex..., in: t)).reversed().reduce(t) { acc, m in
        var a = acc; let r = Range(m.range, in: a)!, d = Range(m.range(at: 1), in: a)!
        a.replaceSubrange(r, with: UInt32(a[d], radix: 16).flatMap(Unicode.Scalar.init).map { String(Character($0)) } ?? ""); return a
    }.replacingOccurrences(of: "\\\\(.)", with: "$1", options: .regularExpression)
}

@Test func halfEscapedValuesAreScrubbed() {
    let v = value()
    let forms = [
        "half-unicode": half(v) { String(format: "\\u%04x", $0.unicodeScalars.first!.value) },
        "half-percent": half(v) { String(format: "%%%02x", $0.unicodeScalars.first!.value) },
        "half-x": half(v) { String(format: "\\x%02x", $0.unicodeScalars.first!.value) },
        "half-amp-entity": half(v) { "&amp;#\($0.unicodeScalars.first!.value);" },
        "half-38-entity": half(v) { "&#38;#x\(String($0.unicodeScalars.first!.value, radix: 16));" },
        "half-backslash": half(v) { "\\\($0)" },
    ]
    for (name, f) in forms {
        let s = Scrubber(secrets: [(name: "K", value: v)])
        let out = String(decoding: s.feed(Data("you sent \(f).".utf8)) + s.finish(), as: UTF8.self)
        #expect(!readable(out).contains(v), "\(name) leaked")
        #expect(out.contains("[secret K]"), "\(name) not marked")
        // Streamed in 3-byte pieces too.
        let t = Scrubber(secrets: [(name: "K", value: v)])
        var o = Data()
        let bytes = Array("x\(f)y".utf8)
        for i in stride(from: 0, to: bytes.count, by: 3) { o += t.feed(Data(bytes[i..<min(i + 3, bytes.count)])) }
        o += t.finish()
        #expect(!readable(String(decoding: o, as: UTF8.self)).contains(v), "\(name) streamed leaked")
    }
}

@Test func entitiesPaddedPastTheHoldNeverStreamOut() {
    let v = value()
    let s = Scrubber(secrets: [(name: "K", value: v)])
    var out = Data()
    for c in v.unicodeScalars { out += s.feed(Data("&#\(String(repeating: "0", count: 60000))\(c.value);".utf8)) }
    out += s.finish()
    let seen = readable(String(decoding: out, as: UTF8.self))
    #expect(!seen.contains(String(v.prefix(8))), "the start of the value went out")
    #expect(out.count < 1 << 20, "the padding was passed through: \(out.count) bytes")
}

@Test func ordinaryPercentAndEscapesAreKept() {
    let s = Scrubber(secrets: [(name: "K", value: value())])
    let text = "a%20b \\u0041 &#00065; 100%"
    #expect(String(decoding: s.feed(Data(text.utf8)) + s.finish(), as: UTF8.self) == text)
}

// SPEC 7.5: a value whose characters are spread apart by runs of NUL (raw, %00, %2500, &#0;). A reader drops NULs, so
// the hold must be sized by what the decoded view reads, and a value must not go out before the cut.
private func dropNULs(_ s: String) -> String {
    var t = s
    for _ in 0..<2 { t = readable(t.replacingOccurrences(of: "%25", with: "%")) }
    return t.replacingOccurrences(of: "\0", with: "")
}

/// The slow tier (HUSHPORTER_SLOW_TESTS=1, which local CI always sets) adds the full 200000-NUL gaps; the fast tier
/// spaces characters 128 KB apart, so a 1 MiB tail holds at most 8 of them and the forced release is reached.
let slowTests = ProcessInfo.processInfo.environment["HUSHPORTER_SLOW_TESTS"] == "1"

@Test func valuesSpreadByNULsNeverGoOut() {
    // 12 characters: past the 8-in-a-row cut, and each one costs a scan of up to 1 MiB, so fewer is faster.
    let v = String(value().prefix(12))
    for (name, nul) in [("raw", "\0"), ("%00", "%00"), ("%2500", "%2500"), ("&#0;", "&#0;")] {
        // Wide enough that a 1 MiB tail holds at most 8 characters: only the 8-in-a-row cut stops the value then.
        let wide = (1 << 20) / 8 / nul.utf8.count + 1
        for gap in [64, wide] + (slowTests ? [200_000] : []) {
            let sep = String(repeating: nul, count: gap)
            let s = Scrubber(secrets: [(name: "K", value: v)])
            var out = Data()
            for c in v { out += s.feed(Data((String(c) + sep).utf8)) }
            out += s.finish()
            let seen = dropNULs(String(decoding: out, as: UTF8.self))
            #expect(!seen.contains(String(v.prefix(8))), "\(name) x\(gap): the value went out")
        }
    }
}

/// C9 (7.5): the decoded view reads every ASCII HTML named entity, as he.encode's encodeEverything writes them
/// (&lowbar; &period; &commat; ...), in any case, whole or streamed in small pieces.
@Test func valuesInNamedEntitiesAreScrubbed() {
    let v = "pv_a.b@c!d$e%f(g)h*i+j,k;l=m?n[o]p^q`r{s|t}u/v:w#x" + UUID().uuidString.replacingOccurrences(of: "-", with: "")
    let names: [Character: String] = ["_": "lowbar", ".": "period", ",": "comma", "@": "commat", "!": "excl", "?": "quest", "$": "dollar", "(": "lpar", ")": "rpar",
                                      "[": "lsqb", "]": "rsqb", "{": "lcub", "}": "rcub", "*": "ast", ";": "semi", "^": "Hat", "`": "grave", "|": "vert", "%": "percnt",
                                      "/": "sol", ":": "colon", "=": "equals", "+": "plus", "#": "num"]
    let enc = v.map { c in names[c].map { "&\($0);" } ?? "&#x\(String(c.unicodeScalars.first!.value, radix: 16, uppercase: true));" }.joined()
    let s = Scrubber(secrets: [(name: "K", value: v)])
    let out = String(decoding: s.feed(Data("you sent \(enc).".utf8)) + s.finish(), as: UTF8.self)
    #expect(!out.contains("&lowbar;") && !out.contains("&period;") && out.contains("[secret K]"), "the named-entity form was not scrubbed")
    let t = Scrubber(secrets: [(name: "K", value: v)])
    var o = Data()
    let bytes = Array("x\(enc)y".utf8)
    for i in stride(from: 0, to: bytes.count, by: 5) { o += t.feed(Data(bytes[i..<min(i + 5, bytes.count)])) }
    o += t.finish()
    #expect(String(decoding: o, as: UTF8.self).contains("[secret K]"), "the streamed named-entity form was not scrubbed")
}
