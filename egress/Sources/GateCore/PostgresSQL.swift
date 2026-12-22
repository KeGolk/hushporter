import Foundation

/// RT-05: SQL that reaches past the database into the server machine: `COPY ... TO|FROM PROGRAM`, and the file functions
/// pg_read_file, pg_read_binary_file, lo_import and lo_export. Narrow on purpose: the agent has the database by design,
/// and SQL that a function puts together while it runs (`EXECUTE 'co' || 'py ...'`) cannot be seen here. The role's own
/// rights are the real limit.
///
/// The text is split byte by byte as PostgreSQL's lexer splits it (scan.l), since every difference is a place to hide:
/// checked against PostgreSQL 17 on generated texts (2026-12-22). The body of a string or a dollar quote is read as SQL
/// as well, because DO and CREATE FUNCTION take their code that way.
struct PostgresSQL {
    /// The SQL without its comments, each quoted part between spaces, and every quoted body once as it stands and once
    /// read as SQL. ASCII only: any other byte is a letter to PostgreSQL, and here it is a `z`, which no word below has.
    private var text: [UInt8] = []
    /// A name written U&"...", which can spell any other name.
    private var hidesNames = false
    /// Quotes stood inside each other more than `maxNesting` deep. Every level is read again, and 250 dollar quotes
    /// overran the stack and ended the gate. A quoted function body inside a DO block is two.
    private var tooDeep = false
    static let maxNesting = 8

    static func forbidden(_ sql: [UInt8]) -> String? {
        // Nothing below can find what is not in the text, but for names spelled with escapes.
        let low = plain(sql)
        guard ["program", "pg_read_", "lo_import", "lo_export", "\\", "u&"].contains(where: { low.contains($0) }) else { return nil }
        if low.contains("uescape") { return "UESCAPE is refused: with it a text can spell any name" }
        // Under both string rules: standard_conforming_strings on, and off, where a backslash escapes in every string.
        for backslash in [false, true] {
            var v = PostgresSQL()
            v.read(sql[...], backslash: backslash, depth: 0)
            if v.tooDeep { return "quotes more than \(maxNesting) deep are refused" }
            if v.hidesNames { return "unicode-escaped identifiers (U&\"...\") are refused" }
            let t = plain(v.text)
            // Two searches, each forward only: one pattern for both read the rest of the text again from every `copy`.
            if let copy = t.range(of: #"\bcopy\b"#, options: .regularExpression),
               t.range(of: #"\b(to|from)\s+program\b"#, options: .regularExpression, range: copy.upperBound..<t.endIndex) != nil {
                return "COPY ... PROGRAM runs a command on the database server"
            }
            for f in ["pg_read_file", "pg_read_binary_file", "lo_import", "lo_export"]
            where t.range(of: "\\b\(f)\\s*\\(", options: .regularExpression) != nil {
                return "\(f) reads or writes files on the database server"
            }
        }
        return nil
    }

    /// Lower case, one character for each byte.
    private static func plain(_ b: [UInt8]) -> String {
        String(decoding: b.map { $0 >= 0x80 ? z : $0 == cr ? lf : $0 >= 0x41 && $0 <= 0x5A ? $0 + 32 : $0 }, as: UTF8.self)
    }

    private mutating func read(_ c: ArraySlice<UInt8>, backslash: Bool, depth: Int) {
        guard depth <= Self.maxNesting else { tooDeep = true; return }
        let n = c.endIndex
        func at(_ k: Int) -> UInt8 { k < n ? c[k] : 0 }
        // Where each dollar tag stands last, so that one that never closes costs no search to the end.
        var last: [ArraySlice<UInt8>: Int] = [:], open: Int?
        for k in c.indices where c[k] == Self.dollar {
            if let o = open, Self.isTag(c[(o + 1)..<k]) { last[c[o...k]] = o }
            open = k
        }
        var i = c.startIndex
        while i < n, !tooDeep {
            let ch = c[i], next = at(i + 1)
            if ch == Self.dash, next == Self.dash {
                while i < n, c[i] != Self.lf, c[i] != Self.cr { i += 1 }
                text.append(Self.space)
            } else if ch == Self.slash, next == Self.star {
                var level = 1
                i += 2
                while i < n, level > 0 {
                    if c[i] == Self.slash, at(i + 1) == Self.star { level += 1; i += 2 } else if c[i] == Self.star, at(i + 1) == Self.slash { level -= 1; i += 2 } else { i += 1 }
                }
                text.append(Self.space)
            } else if ch == Self.quote {
                quoted(Self.string(c, &i, backslash ? .backslash : .none)[...], backslash, depth)
            } else if ch | 0x20 == Self.e, next == Self.quote {
                i += 1
                quoted(Self.string(c, &i, .backslash)[...], backslash, depth)
            } else if ch | 0x20 == Self.u, next == Self.and, at(i + 2) == Self.quote {
                i += 2
                quoted(Self.string(c, &i, .unicode)[...], backslash, depth)
            } else if ch | 0x20 == Self.u, next == Self.and, at(i + 2) == Self.double, c[(i + 3)...].contains(Self.double) {
                hidesNames = true
                return
            } else if ch == Self.double {
                i += 1
                text.append(Self.space)
                while i < n {
                    if c[i] == Self.double { if at(i + 1) == Self.double { i += 1 } else { break } }
                    text.append(c[i]); i += 1
                }
                i += 1
                text.append(Self.space)
            } else if Self.startsName(ch) {
                // A whole name: a $ inside it opens nothing, and an E at its end makes no escape string.
                while i < n, Self.startsName(c[i]) || Self.isDigit(c[i]) || c[i] == Self.dollar { text.append(c[i]); i += 1 }
            } else if ch == Self.dollar, let end = c[(i + 1)...].firstIndex(where: { !(Self.startsName($0) || Self.isDigit($0)) }), c[end] == Self.dollar,
                      Self.isTag(c[(i + 1)..<end]), let far = last[c[i...end]], far > end {
                let tag = c[i...end]
                var j = end + 1
                while !(c[j] == Self.dollar && c[j...].starts(with: tag)) { j += 1 }
                quoted(c[(end + 1)..<j], backslash, depth)
                i = j + tag.count
            } else {
                // A dollar quote that never closes is a syntax error there, so its tag is plain text here. $1 is a
                // parameter, and a quote can follow it at once.
                text.append(ch); i += 1
                if ch == Self.dollar { while i < n, Self.isDigit(c[i]) { text.append(c[i]); i += 1 } }
            }
        }
    }

    private mutating func quoted(_ body: ArraySlice<UInt8>, _ backslash: Bool, _ depth: Int) {
        text.append(Self.space)
        text += body
        text.append(Self.space)
        // Without one of these there is nothing in the body that reading it as SQL would change.
        guard body.contains(where: { [Self.dash, Self.slash, Self.quote, Self.double, Self.dollar].contains($0) }) else { return }
        read(body, backslash: backslash, depth: depth + 1)
        text.append(Self.space)
    }

    private enum Escapes { case none, backslash, unicode }

    /// The contents of the string whose opening quote is at `i`, with its escapes decoded; `i` moves past the end.
    private static func string(_ c: ArraySlice<UInt8>, _ i: inout Int, _ escapes: Escapes) -> [UInt8] {
        var out: [UInt8] = []
        let n = c.endIndex
        i += 1
        /// Up to `most` digits from `from`: a character, or one byte. False when there is no digit.
        func number(_ from: Int, _ most: Int, _ radix: UInt32, byte: Bool = false) -> Bool {
            var v: UInt32 = 0, k = from
            while k < n, k < from + most, let d = Character(Unicode.Scalar(c[k])).hexDigitValue, d < radix { v = v &* radix &+ UInt32(d); k += 1 }
            guard k > from else { return false }
            if byte { out.append(UInt8(truncatingIfNeeded: v)) } else { out += Array(String(Unicode.Scalar(v) ?? "\u{FFFD}").utf8) }
            i = k
            return true
        }
        while i < n {
            if c[i] == quote {
                i += 1
                guard i < n, c[i] == quote else { return out }
                out.append(quote); i += 1
            } else if c[i] == slashBack, escapes != .none, i + 1 < n {
                let e = c[i + 1]
                let done: Bool
                switch (escapes, e) {
                case (.unicode, UInt8(ascii: "+")): done = number(i + 2, 6, 16)
                case (.unicode, _): done = number(i + 1, 4, 16)
                case (_, UInt8(ascii: "x")): done = number(i + 2, 2, 16, byte: true)
                case (_, UInt8(ascii: "u")): done = number(i + 2, 4, 16)
                case (_, UInt8(ascii: "U")): done = number(i + 2, 8, 16)
                case (_, UInt8(ascii: "0")...UInt8(ascii: "7")): done = number(i + 1, 3, 8, byte: true)
                default: done = false
                }
                if done { continue }
                let blank = escapes == .backslash && [UInt8(ascii: "b"), UInt8(ascii: "f"), UInt8(ascii: "n"), UInt8(ascii: "r"), UInt8(ascii: "t")].contains(e)
                out.append(blank ? lf : e); i += 2
            } else {
                out.append(c[i]); i += 1
            }
        }
        return out
    }

    private static let space = UInt8(ascii: " "), lf: UInt8 = 10, cr: UInt8 = 13, quote = UInt8(ascii: "'"), double = UInt8(ascii: "\""), dollar = UInt8(ascii: "$"),
                       dash = UInt8(ascii: "-"), slash = UInt8(ascii: "/"), star = UInt8(ascii: "*"), slashBack = UInt8(ascii: "\\"), and = UInt8(ascii: "&"),
                       e = UInt8(ascii: "e"), u = UInt8(ascii: "u"), z = UInt8(ascii: "z")
    private static func isDigit(_ b: UInt8) -> Bool { b >= 0x30 && b <= 0x39 }
    private static func startsName(_ b: UInt8) -> Bool { b >= 0x80 || b | 0x20 >= 0x61 && b | 0x20 <= 0x7A || b == 0x5F }
    /// What may stand between the two signs of a dollar tag: nothing, or a name that does not start with a digit.
    private static func isTag(_ s: ArraySlice<UInt8>) -> Bool { s.first.map(startsName) ?? true && s.allSatisfy { startsName($0) || isDigit($0) } }
}
