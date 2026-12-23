import Foundation

/// SPEC 7.5: every value found in one text, and where its mark goes. The text itself is never changed while more of it may
/// come: `Scrubber` keeps it as it came and marks a copy on each look. A value marked at once, before the text after it was
/// there, took the start of a longer value it stands in, or of another one that begins inside it, and the rest went out.
extension ScrubNeedles {
    /// A stretch of the text and what stands there instead. `inner`: hex or base64 of a value that stands inside another
    /// key's value, so this may be a piece of the other one's.
    struct Edit { var start: Int; var end: Int; var mark: [UInt8]; var owner: Int32; var inner = false }
    /// `needles[which]` stands at `start`.
    struct Hit { var which: Int; var start: Int }

    /// Every form that stands in `d` from `from` on.
    func find(_ d: Data, from: Int = 0, into hits: inout [Hit]) {
        d.withUnsafeBytes { p in needleFinder.each(p, from: from) { hits.append(Hit(which: $0, start: $1)); return true } }
    }

    /// The forms that get a mark: the longest first, then from left to right, one that lies in one already taken left out.
    /// `clash`: a form of another key goes on past the one taken. The mark takes what they share, so what is left of the
    /// other would go out: there is no way to mark both.
    func settle(_ hits: [Hit], in d: Data) -> (edits: [Edit], clash: Bool) {
        guard !hits.isEmpty else { return ([], false) }
        let order = hits.sorted { $0.which != $1.which ? $0.which < $1.which : $0.start < $1.start }
        var owner = [Int32](repeating: -1, count: d.count), taken: [Edit] = [], clash = false
        d.withUnsafeBytes { p in
            for h in order {
                let end = h.start + needles[h.which].0.count, mine = needleOwner[h.which]
                var free = 0, left = false, other = false
                for j in h.start..<end {
                    if owner[j] < 0 { free += 1; if p[j] != 0 { left = true } } else if owner[j] != mine { other = true }
                }
                if free == end - h.start {
                    for j in h.start..<end { owner[j] = mine }
                    taken.append(Edit(start: h.start, end: end, mark: needles[h.which].1, owner: mine, inner: needleInner[h.which]))
                } else if left, other { clash = true }   // NULs alone are no part of a value: UTF-16 read one byte off
            }
        }
        taken.sort { $0.start < $1.start }
        return (taken, clash)
    }

    static func apply(_ edits: [Edit], to d: Data) -> Data {
        guard !edits.isEmpty else { return d }
        var out = Data(capacity: d.count), at = 0
        d.withUnsafeBytes { p in
            for e in edits { out.append(contentsOf: p[at..<e.start]); out.append(contentsOf: e.mark); at = e.end }
            out.append(contentsOf: p[at...])
        }
        return out
    }

    /// A place in the text as it came, in the marked copy. One inside a value is where its mark starts.
    static func marked(_ at: Int, _ edits: [Edit]) -> Int {
        var shift = 0
        for e in edits where e.start < at {
            if e.end > at { return e.start + shift }
            shift += e.mark.count - (e.end - e.start)
        }
        return at + shift
    }

    /// A place in the marked copy, in the text as it came. One inside a mark is where the value starts.
    static func raw(_ at: Int, _ edits: [Edit]) -> Int {
        var shift = 0
        for e in edits where e.start + shift < at {
            if e.start + shift + e.mark.count > at { return e.start }
            shift += e.mark.count - (e.end - e.start)
        }
        return at - shift
    }

    /// A text with every value in it marked. `edits`: where, in the text as it came. `read`: some were found only by reading
    /// escapes or leaving out NULs. `view`: the decoded view of the first `seen` bytes of `text`, nil when nothing decodes.
    struct Marked { var text: Data; var edits: [Edit]; var read = false; var view: [UInt8]?; var seen = 0 }

    /// `d` with the forms in `hits` marked, and every value that only a reader of escapes sees. nil when it holds one that has
    /// no place to mark: an encoding written with escapes or over several lines, or two values that share characters.
    /// `whole`: nothing follows. If something may, an escape at the very end that is not finished is not read yet: what it
    /// stands for is not known (`&#x4d`, `\`). `view`, `flat`: the decoded and the flat view of `d`, when the caller has them.
    func mark(_ d: Data, _ hits: [Hit], whole: Bool, view known: [UInt8]? = nil, flat: Flat? = nil) -> Marked? {
        let (edits, clash) = settle(hits, in: d)
        guard !clash else { return nil }
        var m = Marked(text: ScrubNeedles.apply(edits, to: d), edits: edits)
        guard ScrubNeedles.mayEscape(d) else {
            m.seen = m.text.count
            return holdsFlat([UInt8](m.text), flat: edits.isEmpty ? flat : nil) ? nil : m
        }
        var b = [UInt8](d)
        if !whole { b.removeSubrange(ScrubNeedles.openEnd(b)...) }
        // Read as it came, not as it is marked: a value that another key's value is a part of is still whole there.
        let view = known != nil && b.count == d.count ? known : ScrubNeedles.decodedView(b, maps: false)?.bytes
        let found = readWritten(b) + (view.map(holdsPlain) ?? false ? decodedValues(b) : [])
        if !found.isEmpty {
            guard let all = ScrubNeedles.merge(edits, found, b) else { return nil }
            if all.changed { m = Marked(text: ScrubNeedles.apply(all.edits, to: d), edits: all.edits, read: true) }
        }
        let t = m.text.prefix(ScrubNeedles.marked(b.count, m.edits))
        m.view = m.edits.isEmpty ? view : ScrubNeedles.decodedView([UInt8](t), maps: false)?.bytes
        m.seen = t.count
        return holdsComposedEncoded(t, decodedView: m.view) || holdsFlat([UInt8](t), flat: m.edits.isEmpty && t.count == d.count ? flat : nil) ? nil : m
    }

    /// The marks for the forms in `edits` and for what reading found. nil: an encoding that no form covers, or two values that
    /// share characters.
    private static func merge(_ edits: [Edit], _ found: [Found], _ b: [UInt8]) -> (edits: [Edit], changed: Bool)? {
        var all = edits, changed = false
        for f in found {
            // A form of the same value stands there: that is the one to mark. What else can be read may take in a `\` before it.
            var lo = 0, hi = edits.count
            while lo < hi { let k = (lo + hi) / 2; if edits[k].end <= f.start { lo = k + 1 } else { hi = k } }
            var known = false
            while lo < edits.count, edits[lo].start < f.end {
                if edits[lo].owner == f.owner || edits[lo].start <= f.start && edits[lo].end >= f.end { known = true; break }
                lo += 1
            }
            if known { continue }
            if f.encoded { return nil }
            all.append(Edit(start: f.start, end: f.end, mark: f.mark, owner: f.owner)); changed = true
        }
        guard changed else { return (edits, false) }
        all.sort { $0.start != $1.start ? $0.start < $1.start : $0.end > $1.end }
        let text = { (r: Range<Int>) in b[r.clamped(to: 0..<b.count)].contains { $0 != 0 } }
        var out: [Edit] = []
        for f in all {
            guard let l = out.last, f.start < l.end else { out.append(f); continue }
            if f.end <= l.end { continue }
            if f.owner == l.owner { out[out.count - 1].end = f.end; continue }
            if !text(f.start..<l.end) { var g = f; g.start = l.end; out.append(g); continue }
            if text(l.end..<f.end) { return nil }
        }
        return (out, true)
    }

    /// Where an escape starts that the end of `b` may have cut off: the first one of the last 44 bytes (the longest escape)
    /// with nothing after it but what can go on with it. The end of `b` when there is none.
    static func openEnd(_ b: [UInt8]) -> Int {
        var i = b.count, open = b.count
        while i > 0, b.count - i < longestEscape {
            let c = b[i - 1]
            if EscapeReader.opens[Int(c)] { open = i - 1 } else if c != 0x23, !(c >= 0x30 && c <= 0x39), !((c | 0x20) >= 0x61 && (c | 0x20) <= 0x7A) { break }
            i -= 1
        }
        return open
    }

    /// `&#x`, 31 zeros, 8 digits and `;`, and one to spare. An entity with more zeros cuts the stream (`collapseZeros`).
    static let longestEscape = 44

    /// The values in the decoded view of `b`, where they stand in `b`.
    private func decodedValues(_ b: [UInt8]) -> [Found] {
        guard let (dec, from, to) = ScrubNeedles.decodedView(b) else { return [] }
        var out: [Found] = []
        dec.withUnsafeBytes { p in
            plainFinder.each(p) { which, at in
                out.append(Found(start: from[at], end: to[at + plain[which].0.count - 1], owner: plainOwner[which], mark: plain[which].1)); return true
            }
        }
        return out
    }

    /// What Windows-1252 has at 0x80 to 0x9F; the five places it leaves open stand for themselves.
    private static let windows1252: [UInt32] = [0x20AC, 0x81, 0x201A, 0x192, 0x201E, 0x2026, 0x2020, 0x2021, 0x2C6, 0x2030, 0x160, 0x2039, 0x152, 0x8D, 0x17D, 0x8F,
        0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x2DC, 0x2122, 0x161, 0x203A, 0x153, 0x9D, 0x17E, 0x178]

    /// The other spellings of a value with a character past ASCII, none for any other value. `text`: its UTF-8 read as Latin-1 or
    /// as Windows-1252 (`\u{C3}\u{A9}` for `\u{E9}`), as many servers read a header. `bytes`: the value written in one of
    /// those, where every character has a place there. Each also with its letters folded either way; none twice. A value of several
    /// lines has its other line ends too (`lineSpellings`).
    static func spellings(of v: String) -> (text: [String], bytes: [[UInt8]]) {
        let lines = lineSpellings(of: v)
        guard !lines.isEmpty else { return charsets(of: v) }
        var all = charsets(of: v)
        for l in lines {
            let c = charsets(of: l)
            all.text += [l] + c.text; all.bytes += c.bytes
        }
        return all
    }

    private static func charsets(of v: String) -> (text: [String], bytes: [[UInt8]]) {
        guard v.utf8.contains(where: { $0 >= 0x80 }) else { return ([], []) }
        var text: [String] = [], bytes: [[UInt8]] = []
        let folded = [v, v.lowercased(), v.uppercased()]
        for w in folded { for windows in [false, true] {
            var read = String.UnicodeScalarView(), own: [UInt8]? = []
            for b in w.utf8 { read.append(Unicode.Scalar(windows && b >= 0x80 && b < 0xA0 ? windows1252[Int(b) - 0x80] : UInt32(b))!) }
            for u in w.unicodeScalars {
                if u.value < 0x80 || u.value < 0x100 && (!windows || u.value >= 0xA0) { own?.append(UInt8(u.value)) }
                else if windows, let k = windows1252.firstIndex(of: u.value) { own?.append(UInt8(k + 0x80)) } else { own = nil; break }
            }
            if !folded.contains(String(read)), !text.contains(String(read)) { text.append(String(read)) }
            // Bytes that are UTF-8 too are text like any other.
            if let own, let s = String(validating: own, as: UTF8.self) { if !folded.contains(s), !text.contains(s) { text.append(s) } }
            else if let own, !bytes.contains(own) { bytes.append(own) }
        } }
        return (text, bytes)
    }

    /// For each value with another key's value inside: which those are, and what is left of its hex and base64 once they are
    /// marked (`[secret ID]3a7365`). Spread over lines, that is what stands in the text: the inner one is whole in its line.
    static func leftovers(_ secrets: [(name: String, value: String)]) -> (inner: Set<String>, encoded: [[UInt8]]) {
        let low = secrets.map { [UInt8]($0.value.lowercased().utf8) }, finder = FormFinder(low)
        var all = Set<String>(), encoded = Set<[UInt8]>()
        for (i, s) in secrets.enumerated() {
            var inside = Set<Int>()
            low[i].withUnsafeBytes { p in finder.each(p) { k, _ in if low[k].count < low[i].count { inside.insert(k) }; return true } }
            guard !inside.isEmpty else { continue }
            all.formUnion(inside.map { secrets[$0].value })
            // Without this step of their own, or a chain of values one in the other costs twice as much for each.
            let small = ScrubNeedles(secrets: inside.sorted().map { secrets[$0] }, nested: false)
            for f in Scrubber.encodedForms(of: s.value) {
                if let r = small.replace(Data(f.utf8)) { encoded.insert([UInt8](r)) }
            }
        }
        return (all, Array(encoded))
    }
}
