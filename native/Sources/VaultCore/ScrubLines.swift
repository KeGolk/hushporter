import Foundation

/// SPEC 7.5, line ends written another way. The base64 or hex of a value in lines, or a value of several lines, inside JSON inside
/// JSON: each round of decoding halves the backslashes, and after the last one `\n` is only the letter `n`. So the text is
/// looked at once more, flat: decoded, then without line ends, tabs and backslashes. JSON adds nothing but backslashes to those,
/// so text and value read the same flat, however deep the JSON.
extension ScrubNeedles {
    /// How many bytes at `i`, right after a backslash, write a line end or a tab with it: `n`, `r`, `t`, `u000a`, `x0a` and so on.
    private static func lineTail(_ b: UnsafeBufferPointer<UInt8>, _ i: Int) -> Int {
        guard i < b.count else { return 0 }
        func last(_ k: Int) -> Bool { k < b.count && (b[k] == 0x39 || b[k] | 0x20 == 0x61 || b[k] | 0x20 == 0x64) }
        switch b[i] {
        case 0x6E, 0x72, 0x74: return 1
        case 0x75: return last(i + 4) && b[i + 1] == 0x30 && b[i + 2] == 0x30 && b[i + 3] == 0x30 ? 5 : 0
        case 0x78: return last(i + 2) && b[i + 1] == 0x30 ? 3 : 0
        default: return 0
        }
    }
    private static func isLine(_ c: UInt8) -> Bool { c == 0x0A || c == 0x0D || c == 0x09 }

    /// `b` without line ends, tabs and backslashes, and without what a run of backslashes makes a line end or a tab. `from`: where
    /// each byte that is left stands in `b`. `stays`: the line ends and tabs that are kept.
    private static func strip(_ b: [UInt8], maps: Bool = false, stays: (Int) -> Bool = { _ in false }) -> (bytes: [UInt8], from: [Int]) {
        b.withUnsafeBufferPointer { p in
            var out: [UInt8] = [], from: [Int] = [], i = 0
            out.reserveCapacity(p.count)
            while i < p.count {
                if p[i] == 0x5C {
                    repeat { i += 1 } while i < p.count && p[i] == 0x5C
                    i += lineTail(p, i)
                } else { if !isLine(p[i]) || stays(i) { out.append(p[i]); if maps { from.append(i) } }; i += 1 }
            }
            return (out, from)
        }
    }

    /// How a text is looked at flat: as it is, after one round of decoding, after both, and made flat before the decoding too. JSON in JSON in
    /// HTML needs the last one (`\\\&quot;`): a round takes `\&` as a `&`, and the quote is never read.
    enum Look { case raw, one, both, first }

    /// `b` seen that way. `from`: where each byte that is left stands in `b`. `bare`: with the line ends and tabs that stand in `b` as such.
    /// `single`: `%2541` takes two rounds. What only counts characters reads it in one, as the rest of the scrub does: it holds more then.
    static func flat(_ b: [UInt8], _ look: Look, maps: Bool = false, bare: Bool = false, single: Bool = true) -> (bytes: [UInt8], from: [Int]) {
        var v = b, from: [Int]?
        if look == .first {
            let s = strip(b, maps: maps) { _ in bare }
            v = s.bytes; from = maps ? s.from : nil
        }
        let d = look == .raw ? nil : look == .one ? decodeEntities(v, maps: maps, controls: true, single: single)
            : decodedView(v, maps: maps, controls: true, single: single)
        if let d {
            v = d.bytes
            if maps { from = from.map { f in d.from.map { f[$0] } } ?? d.from }
        }
        let s = strip(v, maps: maps) { bare && b[from?[$0] ?? $0] == v[$0] }
        return (s.bytes, maps ? s.from.map { from?[$0] ?? $0 } : [])
    }

    /// The flat views every text gets. nil: the same as the text itself, or as the one before.
    struct Flat { var both: [UInt8]?; var first: [UInt8]? }

    static func flat(_ b: [UInt8]) -> Flat {
        if onlyBackslashes(b) { return Flat(both: b.contains { isLine($0) || $0 == 0x5C } ? strip(b).bytes : nil) }
        return Flat(both: flat(b, .both).bytes, first: splitsEscape(b) ? flat(b, .first).bytes : nil)
    }

    /// Whether nothing in `b` decodes but backslashes before characters that stand for themselves, a line end or a tab. Such a text (most
    /// JSON) is the same flat however often it is decoded first, so it is not decoded at all.
    static func onlyBackslashes(_ b: [UInt8]) -> Bool {
        b.withUnsafeBufferPointer { p -> Bool in
            guard let at = p.baseAddress else { return true }
            for c: Int32 in [0x26, 0x25, 0] where memchr(at, c, p.count) != nil { return false }
            var i = 0
            while i < p.count, let hit = memchr(at + i, 0x5C, p.count - i) {
                i = UnsafeRawPointer(hit) - UnsafeRawPointer(at) + 1
                guard i < p.count else { break }
                switch p[i] | 0x20 { case 0x30, 0x62, 0x66, 0x75, 0x78: return false; default: break }
            }
            return true
        }
    }

    /// Whether a backslash or a line end stands inside an escape of `b` that begins with `&` or `%`, or right before one. Only then can
    /// making it flat first read an escape that decoding it first does not. A finished escape counts as an open one: `&amp;` is a `&`
    /// for the next round. A text without backslashes is not looked at that way (SPEC 7.5).
    static func splitsEscape(_ b: [UInt8]) -> Bool {
        guard b.contains(0x5C) else { return false }
        return b.withUnsafeBufferPointer { p in
            var i = 0, open = false   // `open`: what stands right before `i` may be the start of an escape.
            while i < p.count {
                let c = p[i]
                if c == 0x5C || isLine(c) {
                    if open { return true }
                    repeat {
                        let slash = p[i] == 0x5C
                        i += 1
                        if slash, i < p.count, p[i] != 0x5C { i += lineTail(p, i) }
                    } while i < p.count && (p[i] == 0x5C || isLine(p[i]))
                    if i < p.count, p[i] == 0x26 || p[i] == 0x25 { return true }
                    continue
                }
                if c == 0x26 || c == 0x25 { open = true }
                else if open { open = c == 0x23 || c == 0x3B || c >= 0x30 && c <= 0x39 || c | 0x20 >= 0x61 && c | 0x20 <= 0x7A }
                i += 1
            }
            return false
        }
    }

    /// The other look at a decoded view, in which `\n` is the letter `n`: without line ends, tabs and backslashes, nil without those.
    static func bare(_ v: [UInt8]) -> [UInt8]? {
        v.contains { isLine($0) || $0 == 0x5C } ? v.filter { !isLine($0) && $0 != 0x5C } : nil
    }

    /// What is looked for in the flat views: the encodings, and every value made flat too. `escapes`: one of the values holds escapes itself.
    /// The text before a value may end in the start of an escape, or in a backslash, that takes its first letters (`%255` before `Cn`, `\`
    /// before `n`). So each that begins with such letters counts without them too: `heads` says which have to stand right before it.
    static func flatForms(encoded: [[UInt8]], values: [[UInt8]]) -> (forms: [[UInt8]], heads: [Set<[UInt8]>], escapes: Bool) {
        let open = values.filter { mayEscape($0) }
        let part = Set("0123456789abcdefABCDEFuUxXnrt".utf8)
        var all: [[UInt8]: Set<[UInt8]>] = [:]
        for f in Set(encoded + (values.map { strip($0).bytes } + open.flatMap(undone)).filter { $0.count >= 8 }) {
            all[f, default: []].insert([])
            for k in 1..<10 where f.count >= k + 8 {
                guard part.contains(f[k - 1]) else { break }
                all[Array(f[k...]), default: []].insert(Array(f[..<k]))
            }
        }
        let list = Array(all)
        return (list.map(\.key), list.map { $0.value.contains([]) ? [] : $0.value }, !open.isEmpty)
    }

    /// A round of decoding undoes a `%41` or an `&amp;` in the value as well as in the text around it. So a value that holds such a thing
    /// itself also counts as it looks after each round, made flat before that or not, and with only its percent escapes or only its
    /// entities undone.
    private static func undone(_ v: [UInt8]) -> [[UInt8]] {
        let f = strip(v).bytes
        // The sign that is not to be read, out of sight while the others are.
        func without(_ c: UInt8) -> [UInt8] {
            let h = f.map { $0 == c ? 1 : $0 }
            return strip((decodeEntities(h, maps: false, single: true)?.bytes ?? h).map { $0 == 1 ? c : $0 }).bytes
        }
        return [flat(v, .one).bytes, flat(v, .both).bytes, flat(f, .one).bytes, flat(f, .both).bytes, without(0x26), without(0x25)]
    }

    /// Whether `v`, which is `b` seen as `look` says, holds one of them.
    private func holdsFlat(_ v: [UInt8], of b: [UInt8], _ look: Look) -> Bool {
        var yes = false, from: [Int]?
        v.withUnsafeBytes { p in flatFinder.each(p) { which, at in
            let heads = flatHeads[which]
            if heads.isEmpty { yes = true; return false }
            if from == nil { from = ScrubNeedles.flat(b, look, maps: true).from }
            let start = from![at]
            yes = heads.contains { $0.count <= start && b[(start - $0.count)..<start].elementsEqual($0) }
            return !yes
        } }
        return yes
    }

    /// Whether `b` holds a value or its encoding once line ends, tabs and backslashes are left out. `flat`: how it looks then, when the
    /// caller knows.
    func holdsFlat(_ b: [UInt8], flat known: Flat? = nil) -> Bool {
        let f = known ?? ScrubNeedles.flat(b)
        if let v = f.both, holdsFlat(v, of: b, .both) { return true }
        if let v = f.first, holdsFlat(v, of: b, .first) { return true }
        // A value without escapes of its own that stands in one of these two is not changed by decoding: it was found above.
        guard flatEscapes, ScrubNeedles.mayEscape(b) else { return false }
        return holdsFlat(ScrubNeedles.flat(b, .raw).bytes, of: b, .raw) || holdsFlat(ScrubNeedles.flat(b, .one).bytes, of: b, .one)
    }

    /// A value of several lines with LF line ends and with CR LF: those of the two that it is not itself.
    static func lineSpellings(of v: String) -> [String] {
        guard v.utf8.contains(where: { $0 == 0x0A || $0 == 0x0D }) else { return [] }
        let lf = v.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        return [lf, lf.replacingOccurrences(of: "\n", with: "\r\n")].filter { !$0.utf8.elementsEqual(v.utf8) }
    }

    /// Where the characters start that count in what is held back (`decodedCut`): those of the flat view, of the shorter one if there are
    /// two. A line end or a tab written as an escape does not count, and no backslash does, or enough of them would push the start of a
    /// value out before its end is there. A line end that stands in the text as such counts: some APIs keep a stream open with those,
    /// and they have to get through.
    static func countedStarts(_ b: [UInt8]) -> [Int] {
        func starts(_ look: Look) -> [Int] {
            var out: [Int] = []
            for f in flat(b, look, maps: true, bare: true, single: false).from where out.last != f { out.append(f) }
            return out
        }
        let both = starts(.both)
        guard splitsEscape(b) else { return both }
        let first = starts(.first)
        return first.count < both.count ? first : both
    }
}
