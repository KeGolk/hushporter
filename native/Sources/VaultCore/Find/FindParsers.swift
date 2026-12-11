import Foundation

/// One value a parser found: where it sits in the bytes it was given, its meaning (quotes and escapes taken off), the
/// key it belongs to and the key path above it. Parsers are pure functions over bytes: they return byte ranges and never
/// copy a value anywhere but into this struct, which the finder drops when it has judged it.
struct FindSpan {
    var start: Int, end: Int
    var value: [UInt8]
    var key: String
    var path: [String]
    /// netrc: the machine the password belongs to.
    var machine: String?
}

/// The parsers the catalog names (spec section 8). Each one reads a file's bytes and returns the values it can name a key
/// for. Lines longer than `maxLine` are skipped by the line parsers (the limit for regexes in the sandboxed helper).
enum FindParse {
    // MARK: bytes

    @inline(__always) static func isWS(_ c: UInt8) -> Bool { c == 0x20 || (c >= 0x09 && c <= 0x0D) }
    @inline(__always) static func isAlpha(_ c: UInt8) -> Bool { (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) }
    @inline(__always) static func isDigit(_ c: UInt8) -> Bool { c >= 0x30 && c <= 0x39 }
    @inline(__always) static func isNameStart(_ c: UInt8) -> Bool { isAlpha(c) || c == 0x5F }
    @inline(__always) static func isNameChar(_ c: UInt8) -> Bool { isAlpha(c) || isDigit(c) || c == 0x5F }

    static func string(_ b: ArraySlice<UInt8>) -> String { String(decoding: b, as: UTF8.self) }

    /// Line ranges (start, end without the newline), skipping lines over `maxLine`.
    static func lines(_ b: [UInt8], maxLine: Int) -> [(Int, Int)] {
        var out: [(Int, Int)] = []
        var s = 0
        let n = b.count
        while s <= n {
            var e = s
            while e < n, b[e] != 0x0A { e += 1 }
            if e - s <= maxLine { out.append((s, e)) }
            s = e + 1
        }
        return out
    }

    /// Trims ASCII whitespace from both ends of [lo, hi).
    static func trim(_ b: [UInt8], _ lo: Int, _ hi: Int) -> (Int, Int) {
        var a = lo, z = hi
        while a < z, isWS(b[a]) { a += 1 }
        while z > a, isWS(b[z - 1]) { z -= 1 }
        return (a, z)
    }

    static func skipWS(_ b: [UInt8], _ i: Int, _ hi: Int) -> Int {
        var j = i
        while j < hi, isWS(b[j]) { j += 1 }
        return j
    }

    /// `\"` and `\\` inside a double-quoted shell, TOML or YAML string.
    static func unescapeBasic(_ b: ArraySlice<UInt8>) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(b.count)
        var i = b.startIndex
        while i < b.endIndex {
            if b[i] == 0x5C, i + 1 < b.endIndex, b[i + 1] == 0x22 || b[i + 1] == 0x5C { out.append(b[i + 1]); i += 2 } else { out.append(b[i]); i += 1 }
        }
        return out
    }

    /// The value in [lo, hi) as a shell, dotenv, YAML or INI reader takes it: matching quotes come off (a double-quoted
    /// value loses its backslash escapes), a trailing ` #comment` is cut from an unquoted one. Returns the range of the
    /// meaning inside the line, not a copy of the text around it.
    static func unquote(_ b: [UInt8], _ lo: Int, _ hi: Int) -> (start: Int, end: Int, value: [UInt8]) {
        let (a, z) = trim(b, lo, hi)
        if z - a >= 2, b[a] == 0x22 || b[a] == 0x27 {
            let q = b[a]
            // The closing quote: the first unescaped one when only blank space or a comment follows it (`"abc" # note`),
            // else the last character when it is the same quote (a value that holds quotes of its own).
            var close = -1
            var j = a + 1
            while j < z {
                if q == 0x22, b[j] == 0x5C { j += 2; continue }
                if b[j] == q { break }
                j += 1
            }
            if j < z {
                let rest = skipWS(b, j + 1, z)
                if rest == z || (rest > j + 1 && b[rest] == 0x23) { close = j }
            }
            if close < 0, b[z - 1] == q { close = z - 1 }
            if close > a {
                let inner = b[(a + 1)..<close]
                return (a + 1, close, q == 0x22 ? unescapeBasic(inner) : Array(inner))
            }
        }
        var cut = z
        var i = a
        while i + 1 < z { if isWS(b[i]), b[i + 1] == 0x23 { cut = i; break }; i += 1 }
        let (_, e) = trim(b, a, cut)
        return (a, max(a, e), Array(b[a..<max(a, e)]))
    }

    // MARK: dotenv, shell, properties

    /// `[export] NAME = value`, one per line.
    static func dotenv(_ b: [UInt8], maxLine: Int) -> [FindSpan] {
        var out: [FindSpan] = []
        for (ls, le) in lines(b, maxLine: maxLine) {
            if let s = assignment(b, ls, le, keyChar: { isNameChar($0) || $0 == 0x2E || $0 == 0x2D }, seps: [0x3D], exportWord: true) { out.append(s) }
        }
        return out
    }

    /// Properties files: `name = value` or `name: value`.
    static func properties(_ b: [UInt8], maxLine: Int) -> [FindSpan] {
        var out: [FindSpan] = []
        for (ls, le) in lines(b, maxLine: maxLine) {
            if let s = assignment(b, ls, le, keyChar: { isNameChar($0) || $0 == 0x2E || $0 == 0x2D }, seps: [0x3D, 0x3A], exportWord: false) { out.append(s) }
        }
        return out
    }

    private static func assignment(_ b: [UInt8], _ ls: Int, _ le: Int, keyChar: (UInt8) -> Bool, seps: [UInt8], exportWord: Bool) -> FindSpan? {
        func attempt(_ from: Int) -> FindSpan? {
            guard from < le, isNameStart(b[from]) else { return nil }
            var k = from
            while k < le, keyChar(b[k]) { k += 1 }
            let afterKey = skipWS(b, k, le)
            guard afterKey < le, seps.contains(b[afterKey]) else { return nil }
            let vs = skipWS(b, afterKey + 1, le)
            let (s, e, v) = unquote(b, vs, le)
            return FindSpan(start: s, end: e, value: v, key: string(b[from..<k]), path: [string(b[from..<k])], machine: nil)
        }
        let first = skipWS(b, ls, le)
        // `export NAME=value`; a name that is itself "export" is tried second.
        if exportWord, first + 6 < le, Array(b[first..<(first + 6)]) == Array("export".utf8), isWS(b[first + 6]) {
            if let s = attempt(skipWS(b, first + 6, le)) { return s }
        }
        return attempt(first)
    }

    /// fish: `set [-flags] NAME value`.
    static func fish(_ b: [UInt8], maxLine: Int) -> [FindSpan] {
        var out: [FindSpan] = []
        for (ls, le) in lines(b, maxLine: maxLine) {
            var i = skipWS(b, ls, le)
            guard i + 3 < le, Array(b[i..<(i + 3)]) == Array("set".utf8), isWS(b[i + 3]) else { continue }
            i = skipWS(b, i + 3, le)
            while i < le, b[i] == 0x2D {
                var j = i + 1
                while j < le, isAlpha(b[j]) { j += 1 }
                guard j > i + 1, j < le, isWS(b[j]) else { break }
                i = skipWS(b, j, le)
            }
            guard i < le, isNameStart(b[i]) else { continue }
            var k = i
            while k < le, isNameChar(b[k]) { k += 1 }
            guard k < le, isWS(b[k]) else { continue }
            let vs = skipWS(b, k, le)
            let (s, e, v) = unquote(b, vs, le)
            out.append(FindSpan(start: s, end: e, value: v, key: string(b[i..<k]), path: [string(b[i..<k])], machine: nil))
        }
        return out
    }

    /// Shell files: dotenv-style lines and fish `set` lines.
    static func shell(_ b: [UInt8], maxLine: Int) -> [FindSpan] { dotenv(b, maxLine: maxLine) + fish(b, maxLine: maxLine) }

    // MARK: history

    /// Every `NAME=value` on a command line, after zsh's `: TIME:0;` prefix when there is one.
    static func history(_ b: [UInt8], maxLine: Int) -> [FindSpan] {
        var out: [FindSpan] = []
        for (ls, le) in lines(b, maxLine: maxLine) {
            var bs = ls
            if le - ls >= 2, b[ls] == 0x3A, b[ls + 1] == 0x20, let semi = b[ls..<le].firstIndex(of: 0x3B) { bs = semi + 1 }
            var p = bs
            while p <= le {
                guard let m = historyAssign(b, p, bs, le) else { p += 1; continue }
                let (s, e, v) = unquote(b, m.valStart, m.valEnd)
                out.append(FindSpan(start: s, end: e, value: v, key: string(b[m.nameStart..<m.nameEnd]), path: [string(b[m.nameStart..<m.nameEnd])], machine: nil))
                p = max(m.valEnd, p + 1)
            }
        }
        return out
    }

    /// `(?:^|[\s;&|(])(?:export\s+)?NAME=(VALUE)` starting at p: p is the delimiter, or the start of the command.
    private static func historyAssign(_ b: [UInt8], _ p: Int, _ bs: Int, _ le: Int) -> (nameStart: Int, nameEnd: Int, valStart: Int, valEnd: Int)? {
        func tryAt(_ q: Int) -> (Int, Int, Int, Int)? {
            func name(_ from: Int) -> (Int, Int, Int, Int)? {
                guard from < le, isNameStart(b[from]) else { return nil }
                var k = from
                while k < le, isNameChar(b[k]) { k += 1 }
                guard k < le, b[k] == 0x3D else { return nil }
                let vs = k + 1
                var ve = vs
                if vs < le, b[vs] == 0x27, let close = b[(vs + 1)..<le].firstIndex(of: 0x27) { ve = close + 1 }
                else if vs < le, b[vs] == 0x22, let close = b[(vs + 1)..<le].firstIndex(of: 0x22) { ve = close + 1 }
                else { while ve < le, !isWS(b[ve]), b[ve] != 0x3B, b[ve] != 0x26, b[ve] != 0x7C, b[ve] != 0x29 { ve += 1 } }
                return ve > vs ? (from, k, vs, ve) : nil
            }
            if q + 6 < le, Array(b[q..<(q + 6)]) == Array("export".utf8), isWS(b[q + 6]), let m = name(skipWS(b, q + 6, le)) { return m }
            return name(q)
        }
        if p == bs, let m = tryAt(p) { return m }
        if p < le, isWS(b[p]) || b[p] == 0x3B || b[p] == 0x26 || b[p] == 0x7C || b[p] == 0x28 { return tryAt(p + 1) }
        return nil
    }

    // MARK: INI

    /// `[section]` headers (a leading `profile ` is dropped, as in ~/.aws/config) and `key = value` or `key: value` lines.
    static func ini(_ b: [UInt8], maxLine: Int) -> [FindSpan] {
        var out: [FindSpan] = []
        var section = ""
        for (ls, le) in lines(b, maxLine: maxLine) {
            let (ts, te) = trim(b, ls, le)
            if te - ts >= 2, b[ts] == 0x5B, b[te - 1] == 0x5D, !b[(ts + 1)..<(te - 1)].contains(0x5D) {
                var (a, z) = trim(b, ts + 1, te - 1)
                if z - a > 8, Array(b[a..<(a + 7)]) == Array("profile".utf8), isWS(b[a + 7]) {
                    let (a2, _) = trim(b, a + 8, z)
                    if a2 < z { a = a2 }
                }
                if a < z { section = string(b[a..<z]); continue }
            }
            guard ts < te, b[ts] != 0x23, b[ts] != 0x3B else { continue }
            var k = ts
            while k < te, isNameChar(b[k]) || b[k] == 0x2E || b[k] == 0x2D { k += 1 }
            guard k > ts else { continue }
            let sep = skipWS(b, k, te)
            guard sep < te, b[sep] == 0x3D || b[sep] == 0x3A else { continue }
            let vs = skipWS(b, sep + 1, te)
            let (s, e, v) = unquote(b, vs, te)
            let key = string(b[ts..<k])
            out.append(FindSpan(start: s, end: e, value: v, key: key, path: section.isEmpty ? [key] : [section, key], machine: nil))
        }
        return out
    }

    // MARK: npmrc

    /// `key = value`, where the key may be a registry path such as `//registry.npmjs.org/:_authToken`. The key a rule sees
    /// is the part after the last colon.
    static func npmrc(_ b: [UInt8], maxLine: Int) -> [FindSpan] {
        var out: [FindSpan] = []
        for (ls, le) in lines(b, maxLine: maxLine) {
            let ks = skipWS(b, ls, le)
            guard ks < le, b[ks] != 0x3D, b[ks] != 0x23, let eq = b[ks..<le].firstIndex(of: 0x3D) else { continue }
            let (_, ke) = trim(b, ks, eq)
            let key = string(b[ks..<ke])
            let (s, e, v) = unquote(b, skipWS(b, eq + 1, le), le)
            let short = key.split(separator: ":", omittingEmptySubsequences: false).last.map(String.init) ?? key
            out.append(FindSpan(start: s, end: e, value: v, key: short, path: [key], machine: nil))
        }
        return out
    }

    // MARK: netrc

    /// `machine HOST ... password VALUE` tokens, across lines.
    static func netrc(_ b: [UInt8]) -> [FindSpan] {
        var toks: [(Int, Int)] = []
        var i = 0
        while i < b.count {
            if isWS(b[i]) { i += 1; continue }
            var j = i
            while j < b.count, !isWS(b[j]) { j += 1 }
            toks.append((i, j))
            i = j
        }
        var out: [FindSpan] = []
        var machine: String?
        for (n, t) in toks.enumerated() {
            let w = b[t.0..<t.1]
            if n + 1 < toks.count, Array(w) == Array("machine".utf8) { machine = string(b[toks[n + 1].0..<toks[n + 1].1]) }
            if n + 1 < toks.count, Array(w) == Array("password".utf8) {
                let v = toks[n + 1]
                out.append(FindSpan(start: v.0, end: v.1, value: Array(b[v.0..<v.1]), key: "password", path: ["password"], machine: machine))
            }
        }
        return out
    }

    // MARK: TOML

    /// `[section]` headers and `key = value` lines; an inline table `{ a = "x" }` gives one span per string.
    static func toml(_ b: [UInt8], maxLine: Int) -> [FindSpan] {
        var out: [FindSpan] = []
        var section: [String] = []
        for (ls, le) in lines(b, maxLine: maxLine) {
            let (ts, te) = trim(b, ls, le)
            guard ts < te else { continue }
            if b[ts] == 0x5B, b[te - 1] == 0x5D, !(te - ts >= 2 && b[ts + 1] == 0x5B) {
                let name = string(b[ts..<te]).trimmingCharacters(in: CharacterSet(charactersIn: "[] \t"))
                section = name.isEmpty ? [] : name.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
                continue
            }
            guard b[ts] != 0x23, b[ts..<te].contains(0x3D) else { continue }
            var k = ts
            if b[k] == 0x22 { k += 1 }
            let keyStart = k
            while k < te, isNameChar(b[k]) || b[k] == 0x2E || b[k] == 0x2D { k += 1 }
            guard k > keyStart else { continue }
            let key = string(b[keyStart..<k])
            if k < te, b[k] == 0x22 { k += 1 }
            let eq = skipWS(b, k, te)
            guard eq < te, b[eq] == 0x3D else { continue }
            let rs = skipWS(b, eq + 1, le)
            if rs < le, b[rs] == 0x7B {
                var p = rs
                while p < le {
                    // `name = "string"` inside the braces
                    guard isNameChar(b[p]) || b[p] == 0x2D else { p += 1; continue }
                    var q = p
                    while q < le, isNameChar(b[q]) || b[q] == 0x2D { q += 1 }
                    let name = string(b[p..<q])
                    let e1 = skipWS(b, q, le)
                    guard e1 < le, b[e1] == 0x3D else { p = q; continue }
                    let v0 = skipWS(b, e1 + 1, le)
                    guard v0 < le, b[v0] == 0x22 else { p = max(q, e1 + 1); continue }
                    var v1 = v0 + 1
                    while v1 < le, b[v1] != 0x22 { v1 += b[v1] == 0x5C ? 2 : 1 }
                    guard v1 < le else { break }
                    out.append(FindSpan(start: v0 + 1, end: v1, value: unescapeBasic(b[(v0 + 1)..<v1]), key: name, path: section + [key, name], machine: nil))
                    p = v1 + 1
                }
            } else if rs < le {
                if b[rs] == 0x22 {
                    var v1 = rs + 1
                    while v1 < le, b[v1] != 0x22 { v1 += b[v1] == 0x5C ? 2 : 1 }
                    guard v1 < le else { continue }
                    out.append(FindSpan(start: rs + 1, end: v1, value: unescapeBasic(b[(rs + 1)..<v1]), key: key, path: section + [key], machine: nil))
                } else if b[rs] == 0x27 {
                    guard let v1 = b[(rs + 1)..<le].firstIndex(of: 0x27) else { continue }
                    out.append(FindSpan(start: rs + 1, end: v1, value: Array(b[(rs + 1)..<v1]), key: key, path: section + [key], machine: nil))
                } else {
                    var v1 = rs
                    while v1 < le, !isWS(b[v1]) { v1 += 1 }
                    out.append(FindSpan(start: rs, end: v1, value: Array(b[rs..<v1]), key: key, path: section + [key], machine: nil))
                }
            }
        }
        return out
    }

    // MARK: YAML

    /// `key: value` lines with a key path from the indentation; a `- ` list item is `*` in the path. Enough for the
    /// flat configs the catalog names; block scalars and flow maps give no span.
    static func yaml(_ b: [UInt8], maxLine: Int) -> [FindSpan] {
        var out: [FindSpan] = []
        var stack: [(indent: Int, key: String)] = []
        for (ls, le) in lines(b, maxLine: maxLine) {
            var ind = 0
            while ls + ind < le, b[ls + ind] == 0x20 { ind += 1 }
            var bs = ls + ind
            guard bs < le, b[bs] != 0x23 else { continue }
            let isItem = le - bs >= 2 && b[bs] == 0x2D && b[bs + 1] == 0x20
            while let top = stack.last, top.indent > ind || (top.indent == ind && (!isItem || top.key == "*")) { stack.removeLast() }
            var boff = ind
            if isItem { stack.append((ind, "*")); bs += 2; boff = ind + 2 }
            _ = boff
            // the key: "quoted", 'quoted', or a run of name characters
            var k = bs
            var key: String
            if k < le, b[k] == 0x22 || b[k] == 0x27 {
                guard let close = b[(k + 1)..<le].firstIndex(of: b[k]) else { continue }
                key = string(b[(k + 1)..<close]); k = close + 1
            } else {
                while k < le, isNameChar(b[k]) || b[k] == 0x2E || b[k] == 0x2D || b[k] == 0x2F { k += 1 }
                guard k > bs else { continue }
                key = string(b[bs..<k])
            }
            let colon = skipWS(b, k, le)
            guard colon < le, b[colon] == 0x3A else { continue }
            let afterColon = colon + 1
            let (ts, te) = trim(b, afterColon, le)
            if ts == te { stack.append((bs - ls, key)); continue }
            // a value needs a space after the colon: `key:value` is not a mapping
            guard isWS(b[afterColon]) else { continue }
            if b[ts] == 0x7C || b[ts] == 0x3E { stack.append((bs - ls, key)); continue }
            let (s, e, v) = unquote(b, ts, te)
            out.append(FindSpan(start: s, end: e, value: v, key: key, path: stack.map(\.key) + [key], machine: nil))
        }
        return out
    }

    // MARK: JSON and JSONC

    /// String values with their key path. Comments (`//`, `/* */`) are skipped. A malformed document gives the spans
    /// found before the break; nesting deeper than 64 stops the walk.
    static func json(_ b: [UInt8]) -> [FindSpan] {
        var r = JSONReader(b: b)
        _ = r.value(path: [], key: "")
        return r.out
    }

    private struct JSONReader {
        let b: [UInt8]
        var i = 0
        var out: [FindSpan] = []
        var depth = 0

        mutating func ws() {
            while i < b.count {
                let c = b[i]
                if c == 0x20 || c == 0x09 || c == 0x0D || c == 0x0A || c == 0x2C || c == 0x3A { i += 1 }
                else if c == 0x2F, i + 1 < b.count, b[i + 1] == 0x2F { while i < b.count, b[i] != 0x0A { i += 1 } }
                else if c == 0x2F, i + 1 < b.count, b[i + 1] == 0x2A {
                    i += 2
                    while i + 1 < b.count, !(b[i] == 0x2A && b[i + 1] == 0x2F) { i += 1 }
                    i = min(b.count, i + 2)
                } else { break }
            }
        }

        /// The string at i: its raw range between the quotes, and its meaning.
        mutating func string() -> (Int, Int, [UInt8])? {
            guard i < b.count, b[i] == 0x22 else { return nil }
            let s = i + 1
            var j = s
            while j < b.count, b[j] != 0x22 { j += b[j] == 0x5C ? 2 : 1 }
            guard j < b.count else { return nil }
            i = j + 1
            return (s, j, FindParse.jsonUnescape(b[s..<j]))
        }

        /// false: stop reading (malformed or too deep).
        mutating func value(path: [String], key: String) -> Bool {
            ws()
            guard i < b.count else { return false }
            switch b[i] {
            case 0x7B:
                depth += 1; defer { depth -= 1 }
                guard depth <= 64 else { return false }
                i += 1
                while true {
                    ws()
                    guard i < b.count else { return false }
                    if b[i] == 0x7D { i += 1; return true }
                    guard let k = string() else { return false }
                    let name = FindParse.string(k.2[...])
                    ws()
                    guard value(path: path + [name], key: name) else { return false }
                }
            case 0x5B:
                depth += 1; defer { depth -= 1 }
                guard depth <= 64 else { return false }
                i += 1
                while true {
                    ws()
                    guard i < b.count else { return false }
                    if b[i] == 0x5D { i += 1; return true }
                    guard value(path: path + ["*"], key: key) else { return false }
                }
            case 0x22:
                guard let (s, e, v) = string() else { return false }
                out.append(FindSpan(start: s, end: e, value: v, key: key, path: path, machine: nil))
                return true
            default:
                let s = i
                while i < b.count, !FindParse.isWS(b[i]), b[i] != 0x2C, b[i] != 0x5D, b[i] != 0x7D { i += 1 }
                return i > s
            }
        }
    }

    /// The meaning of a JSON string body: escapes, `\uXXXX` and surrogate pairs. A broken escape is kept as it is.
    static func jsonUnescape(_ s: ArraySlice<UInt8>) -> [UInt8] {
        guard s.contains(0x5C) else { return Array(s) }
        var out: [UInt8] = []
        var i = s.startIndex
        func hex4(_ at: Int) -> UInt32? {
            guard at + 4 <= s.endIndex else { return nil }
            var v: UInt32 = 0
            for k in at..<(at + 4) {
                let c = s[k]
                let d: UInt32
                switch c {
                case 0x30...0x39: d = UInt32(c - 0x30)
                case 0x41...0x46: d = UInt32(c - 0x41 + 10)
                case 0x61...0x66: d = UInt32(c - 0x61 + 10)
                default: return nil
                }
                v = v << 4 | d
            }
            return v
        }
        while i < s.endIndex {
            let c = s[i]
            guard c == 0x5C, i + 1 < s.endIndex else { out.append(c); i += 1; continue }
            let n = s[i + 1]
            switch n {
            case 0x22, 0x5C, 0x2F: out.append(n); i += 2
            case 0x62: out.append(0x08); i += 2
            case 0x66: out.append(0x0C); i += 2
            case 0x6E: out.append(0x0A); i += 2
            case 0x72: out.append(0x0D); i += 2
            case 0x74: out.append(0x09); i += 2
            case 0x75:
                guard var u = hex4(i + 2) else { out.append(c); i += 1; continue }
                var used = 6
                if (0xD800...0xDBFF).contains(u), i + 7 < s.endIndex, s[i + 6] == 0x5C, s[i + 7] == 0x75, let lo = hex4(i + 8), (0xDC00...0xDFFF).contains(lo) {
                    u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00); used = 12
                }
                out += Array(String(Unicode.Scalar(u).map { Character($0) } ?? "\u{FFFD}").utf8)
                i += used
            default: out.append(c); i += 1
            }
        }
        return out
    }

    // MARK: XML (Gradle and Maven settings)

    /// `<tag>value</tag>` alone on a line, with the open tags above it as the path.
    static func xmlLines(_ b: [UInt8], maxLine: Int) -> [FindSpan] {
        var out: [FindSpan] = []
        var stack: [String] = []
        func isTagChar(_ c: UInt8) -> Bool { isNameChar(c) || c == 0x2E || c == 0x2D }
        for (ls, le) in lines(b, maxLine: maxLine) {
            var i = ls
            while i < le {
                guard b[i] == 0x3C else { i += 1; continue }
                var j = i + 1
                let closing = j < le && b[j] == 0x2F
                if closing { j += 1 }
                let ns = j
                while j < le, isTagChar(b[j]) { j += 1 }
                guard j > ns, let gt = b[j..<le].firstIndex(of: 0x3E) else { i += 1; continue }
                let name = string(b[ns..<j])
                let selfClosing = gt - 1 >= j && b[gt - 1] == 0x2F
                if closing { if stack.last == name { stack.removeLast() } } else if !selfClosing { stack.append(name) }
                i = gt + 1
            }
            // a whole line `<name>value</name>`
            let (ts, te) = trim(b, ls, le)
            guard ts < te, b[ts] == 0x3C else { continue }
            var j = ts + 1
            let ns = j
            while j < te, isTagChar(b[j]) { j += 1 }
            guard j > ns, j < te, b[j] == 0x3E else { continue }
            let name = Array(b[ns..<j])
            let vs = j + 1
            guard let lt = b[vs..<te].firstIndex(of: 0x3C) else { continue }
            let tail = Array("</".utf8) + name + [0x3E]
            guard Array(b[lt..<te]) == tail else { continue }
            out.append(FindSpan(start: vs, end: lt, value: Array(b[vs..<lt]), key: string(name[...]), path: stack + [string(name[...])], machine: nil))
        }
        return out
    }

    // MARK: URLs with a password, zsh history

    /// A URL `scheme://user:password@host/...` at the start of `b`: the password's range in `b` and the host.
    static func urlPassword(_ b: [UInt8]) -> (start: Int, end: Int, host: String)? {
        var i = 0
        guard i < b.count, b[i] >= 0x61, b[i] <= 0x7A else { return nil }
        while i < b.count, (b[i] >= 0x61 && b[i] <= 0x7A) || isDigit(b[i]) || b[i] == 0x2B || b[i] == 0x2E || b[i] == 0x2D { i += 1 }
        guard i + 2 < b.count, b[i] == 0x3A, b[i + 1] == 0x2F, b[i + 2] == 0x2F else { return nil }
        i += 3
        let us = i
        while i < b.count, b[i] != 0x3A, b[i] != 0x40, b[i] != 0x2F, !isWS(b[i]) { i += 1 }
        guard i > us, i < b.count, b[i] == 0x3A else { return nil }
        let ps = i + 1
        i = ps
        while i < b.count, b[i] != 0x40, b[i] != 0x2F, !isWS(b[i]) { i += 1 }
        guard i > ps, i < b.count, b[i] == 0x40 else { return nil }
        let pe = i
        var h = pe + 1
        while h < b.count, b[h] != 0x2F, !isWS(b[h]) { h += 1 }
        return (ps, pe, string(b[(pe + 1)..<h]))
    }

    /// Percent-decoding (`%40` is `@`).
    static func percentDecode(_ s: [UInt8]) -> [UInt8] {
        guard s.contains(0x25) else { return s }
        var out: [UInt8] = []
        var i = 0
        func hv(_ c: UInt8) -> UInt8? {
            switch c { case 0x30...0x39: c - 0x30; case 0x41...0x46: c - 0x41 + 10; case 0x61...0x66: c - 0x61 + 10; default: nil }
        }
        while i < s.count {
            if s[i] == 0x25, i + 2 < s.count, let a = hv(s[i + 1]), let c = hv(s[i + 2]) { out.append(a << 4 | c); i += 3 }
            else { out.append(s[i]); i += 1 }
        }
        return out
    }

    /// zsh writes a byte in 0x83...0xA2 (and NUL) to its history as 0x83 followed by the byte XOR 0x20. Returns the bytes
    /// as typed and, for each, its offset in the file.
    static func unmetafy(_ b: [UInt8]) -> (bytes: [UInt8], at: [Int]) {
        var out: [UInt8] = [], at: [Int] = []
        out.reserveCapacity(b.count); at.reserveCapacity(b.count)
        var i = 0
        while i < b.count {
            if b[i] == 0x83, i + 1 < b.count { out.append(b[i + 1] ^ 0x20); at.append(i); i += 2 }
            else { out.append(b[i]); at.append(i); i += 1 }
        }
        return (out, at)
    }

    /// Base64 as Python reads it: characters outside the alphabet are dropped, padding is optional.
    static func base64(_ s: [UInt8]) -> [UInt8]? {
        var bits: UInt32 = 0, n = 0
        var out: [UInt8] = []
        for c in s {
            let v: UInt32
            switch c {
            case 0x41...0x5A: v = UInt32(c - 0x41)
            case 0x61...0x7A: v = UInt32(c - 0x61 + 26)
            case 0x30...0x39: v = UInt32(c - 0x30 + 52)
            case 0x2B, 0x2D: v = 62
            case 0x2F, 0x5F: v = 63
            default: continue
            }
            bits = bits << 6 | v; n += 6
            if n >= 8 { n -= 8; out.append(UInt8((bits >> UInt32(n)) & 0xFF)) }
        }
        return out.isEmpty ? nil : out
    }
}
