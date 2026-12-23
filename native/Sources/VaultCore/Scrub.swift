import Foundation

/// Every form of every secret, built once and shared by any number of scrubbers (P4: the gate builds this once, not
/// twice per request). One pass over a buffer finds every match (P3, `FormFinder`).
public final class ScrubNeedles: @unchecked Sendable {
    /// (bytes to find, replacement), longest first: an encoding that contains the raw value is replaced whole.
    let needles: [([UInt8], [UInt8])]
    /// Each value itself and its letters folded either way, for the decoded view; and the longest of them.
    let plain: [([UInt8], [UInt8])]
    /// Non-plain encoded forms (base64 standard/URL-safe whole, unpadded, 3-alignment cores, and hex >= 8 bytes)
    /// checked on decoded / CRLF-unwrapped views to close composed-encoding bypasses (RT-08).
    let encodedPlain: [[UInt8]]
    let longestPlain: Int
    /// SPEC 7.5: the longest text the decoded view is read for: a value, its base64 or hex, or what is left of those
    /// when another key's value inside is marked (`leftovers`).
    let longestRead: Int
    let hold: Int
    /// No needle spans a newline, so whole lines can go out at once: a long-running program's last line is not stuck.
    let lineSafe: Bool
    /// RT-08 (CLI): what a run scrubber keeps back: the longest form wrapped at one character a line with CRLF (3x),
    /// so an encoding split across lines is seen whole by the composed check before any of it goes out.
    let wrapHold: Int
    let kind: Kind
    /// Which value each needle, and each of `plain`, belongs to. One value under two names counts as one.
    let needleOwner: [Int32], plainOwner: [Int32], encodedOwner: [Int32]
    /// Whether a needle is hex or base64 of a value that stands inside another key's value.
    let needleInner: [Bool]
    let needleFinder: FormFinder, plainFinder: FormFinder, encodedFinder: FormFinder, foldedFinder: FormFinder
    /// The values and their encodings, looked for in text with escapes (`readWritten`).
    let written: WrittenFinder
    /// What is looked for in the flat view (`flatForms`).
    let flatFinder: FormFinder, flatHeads: [Set<[UInt8]>], flatEscapes: Bool

    public convenience init(secrets: [(name: String, value: String)]) { self.init(secrets: secrets, nested: true) }

    /// `nested`: whether to look for what is left of a value that holds another key's value (`leftovers`).
    init(secrets: [(name: String, value: String)], nested: Bool) {
        var list: [(bytes: [UInt8], mark: [UInt8], owner: Int32)] = []
        var raw: [(bytes: [UInt8], mark: [UInt8], owner: Int32)] = []
        var owners: [String: Int32] = [:]
        var encSeen = Set<[UInt8]>()
        var encList: [(bytes: [UInt8], owner: Int32)] = []
        for (name, value) in secrets where value.count >= 4 {
            let mark = Array("[secret \(name)]".utf8), owner = owners[value] ?? Int32(owners.count)
            owners[value] = owner
            for v in Set([value, value.lowercased(), value.uppercased()]) { raw.append((Array(v.utf8), mark, owner)) }
            for form in Scrubber.byteForms(of: value) where form.count >= 2 { list.append(([UInt8](form), mark, owner)) }
            var encodings = Scrubber.encodedForms(of: value)
            // SPEC 7.5: the spellings a letter past ASCII gets from an older character set, looked for as the value is.
            let old = ScrubNeedles.spellings(of: value)
            for t in old.text {
                owners[t] = owners[t] ?? owner
                raw.append((Array(t.utf8), mark, owner))
                for form in Scrubber.byteForms(of: t) { list.append(([UInt8](form), mark, owner)) }
                encodings.formUnion(Scrubber.encodedForms(of: t))
            }
            for b in old.bytes {
                raw.append((b, mark, owner))
                let enc = Scrubber.encodedForms(ofBytes: Data(b))
                for form in Scrubber.forms(ofBytes: b).union(enc.map { Array($0.utf8) }) { list.append((form, mark, owner)) }
                encodings.formUnion(enc)
            }
            for ef in encodings where ef.count >= 6 {
                let b = Array(ef.utf8)
                if encSeen.insert(b).inserted { encList.append((b, owner)) }
            }
        }
        raw.sort { $0.bytes.count > $1.bytes.count }
        plain = raw.map { ($0.bytes, $0.mark) }
        plainOwner = raw.map(\.owner)
        encList.sort { $0.bytes.count > $1.bytes.count }
        encodedPlain = encList.map(\.bytes)
        encodedOwner = encList.map(\.owner)
        longestPlain = plain.first?.0.count ?? 0
        let sorted = list.enumerated().sorted { $0.element.bytes.count != $1.element.bytes.count ? $0.element.bytes.count > $1.element.bytes.count : $0.offset < $1.offset }.map(\.element)
        needles = sorted.map { ($0.bytes, $0.mark) }
        needleOwner = sorted.map(\.owner)
        let left = nested ? ScrubNeedles.leftovers(secrets.filter { $0.value.count >= 4 }.flatMap { s in [s] + ScrubNeedles.spellings(of: s.value).text.map { (s.name, $0) } }) : ([], [])
        let inner = Set(left.0.compactMap { owners[$0] })
        needleInner = sorted.map { inner.contains($0.owner) && encSeen.contains($0.bytes) }
        let longestLeft = left.1.map(\.count).max() ?? 0
        longestRead = max(longestPlain, encodedPlain.first?.count ?? 0, longestLeft)
        hold = max(0, max(needles.first?.0.count ?? 1, longestLeft) - 1)
        lineSafe = !needles.contains { $0.0.contains(0x0A) }
        let longestForm = max(needles.first?.0.count ?? 0, longestRead)
        wrapHold = longestForm == 0 ? 0 : 3 * longestForm + 4
        needleFinder = FormFinder(needles.map(\.0))
        plainFinder = FormFinder(plain.map(\.0))
        encodedFinder = FormFinder(encodedPlain + left.1)
        let open = Set(secrets.filter { ScrubNeedles.guessable(Array($0.value.utf8)) }.compactMap { owners[$0.value] })
        written = WrittenFinder(plain: plain.map(\.0), encoded: encodedPlain, guessable: (plainOwner + encodedOwner).map(open.contains))
        let flat = ScrubNeedles.flatForms(encoded: encodedPlain + left.1, values: plain.map(\.0))
        (flatFinder, flatHeads, flatEscapes) = (FormFinder(flat.forms), flat.heads, flat.escapes)
        let values = secrets.filter { $0.value.count >= 4 }.map { Array($0.value.utf8) }
        kind = values.allSatisfy { $0.allSatisfy { Shapes.isToken($0) } } ? .key
            : values.allSatisfy { $0.allSatisfy { ScrubNeedles.wordByte[Int($0)] && $0 != 0x0A && $0 != 0x0D } } ? .word : .any
        var seen = Set<[UInt8]>(), f: [[UInt8]] = []
        for n in needles {
            let low = n.0.map { $0 >= 0x41 && $0 <= 0x5A ? $0 | 0x20 : $0 }
            if seen.insert(low).inserted { f.append(low) }
        }
        folded = f
        foldedFinder = FormFinder(f)
    }

    /// Every needle with its ASCII capitals folded, once, without duplicates: what `holdsSecretIgnoringCase` looks for.
    /// Folding them per call cost every response header the whole table again (F sweep, 2026-12-09).
    let folded: [[UInt8]]

    /// Whether a value stands in `text` in any of its forms, in any ASCII letter case.
    func holdsFolded(_ text: [UInt8]) -> Bool { foldedFinder.any(in: ScrubNeedles.lower(text)) }

    private static func lower(_ b: [UInt8]) -> [UInt8] { b.map { $0 >= 0x41 && $0 <= 0x5A ? $0 | 0x20 : $0 } }

    /// `s` as a log may hold it: every value in it replaced by `[secret NAME]`. For one short field a caller wrote (a
    /// request's host, path or reason). Nobody is sent this text, so it looks further than the scrub of an answer: a
    /// value in mixed letter case (a host is logged in lower case) or percent-encoded several times over has no exact
    /// place to mark, and takes the whole field with it.
    public func logSafe(_ s: String) -> String {
        guard holdsAtAnyDepth([UInt8](s.utf8)) else { return s }
        let sc = Scrubber(needles: self)
        var out = sc.feed(Data(s.utf8))
        out.append(sc.finish())
        return sc.isCut || holdsAtAnyDepth([UInt8](out)) ? "[secret]" : String(decoding: out, as: UTF8.self)
    }

    /// Whether a value stands in `b` or in what it decodes to. Text that is still encoded after 16 rounds counts as one
    /// that does: what cannot be read is not written.
    private func holdsAtAnyDepth(_ b: [UInt8]) -> Bool {
        var view = b
        for _ in 0..<16 {
            if holdsFolded(view) || !readWritten(view).isEmpty || !readWritten(ScrubNeedles.lower(view)).isEmpty || holdsFlat(view) { return true }
            guard let next = ScrubNeedles.decodeEntities(view, maps: false)?.bytes else { return false }
            view = next
        }
        return true
    }

    /// Whether any raw value occurs in `v`.
    func holdsPlain(_ v: [UInt8]) -> Bool { plainFinder.any(in: v) }

    /// Whether any base64/hex encoded form occurs in `v` (used on decoded or CRLF-unwrapped views), or what is left of one.
    func holdsEncoded(_ v: [UInt8]) -> Bool { encodedFinder.any(in: v) }

    static func stripMIMEBreaks(_ b: [UInt8]) -> [UInt8]? {
        var changed = false
        var out: [UInt8] = []
        out.reserveCapacity(b.count)
        var i = 0
        while i < b.count {
            if b[i] == 0x0A || b[i] == 0x0D {
                changed = true; i += 1; continue
            }
            if b[i] == 0x5C, i + 1 < b.count, (b[i + 1] == 0x72 || b[i + 1] == 0x6E) {
                changed = true; i += 2; continue
            }
            out.append(b[i]); i += 1
        }
        return changed ? out : nil
    }

    /// A byte an encoded value can be written with: base64 and hex, line breaks, what writes an escape, and NUL.
    static let encodingByte: [Bool] = {
        var t = [Bool](repeating: false, count: 256)
        for c in UInt8.min...UInt8.max where Shapes.isToken(c) || Shapes.isEscape(c) { t[Int(c)] = true }
        t[0x2E] = false; t[0x0A] = true; t[0x0D] = true; t[0] = true
        return t
    }()

    /// RT-08 (CLI): what the values are made of, taken together, the only thing about them that decides what waits: letters,
    /// digits and `+/=_-.` alone (nearly every key), anything but white space, or anything at all.
    enum Kind { case key, word, any }

    /// Where the last `wrapHold` characters of `p` start, counted as `decodedCut` counts them: line ends written with many
    /// backslashes take more room than the value between them.
    func wrapStart(_ p: ArraySlice<UInt8>) -> Int {
        let raw = max(p.startIndex, p.endIndex - wrapHold)
        guard raw > p.startIndex, ScrubNeedles.mayEscape(p[raw...]) else { return raw }
        let starts = ScrubNeedles.countedStarts(Array(p))
        return starts.count > wrapHold ? min(raw, p.startIndex + starts[starts.count - wrapHold]) : p.startIndex
    }

    /// How many bytes of `d` its first `wrapHold` characters take, counted the same way.
    func wrapEnd(_ d: Data) -> Int {
        guard d.count > wrapHold, ScrubNeedles.mayEscape(d.prefix(wrapHold)) else { return min(d.count, wrapHold) }
        let starts = ScrubNeedles.countedStarts([UInt8](d))
        return starts.count > wrapHold ? starts[wrapHold] : d.count
    }

    /// Where the last stretch of bytes that `held` knows starts in `p`, looking back at most `wrapHold` characters.
    private func stretch(_ p: ArraySlice<UInt8>, _ held: [Bool]) -> Int {
        let floor = wrapStart(p)
        var i = p.endIndex
        while i > floor, held[Int(p[i - 1])] { i -= 1 }
        return i
    }
    private static let keyByte: [Bool] = { var t = encodingByte; t[0x2E] = true; return t }()
    private static let wordByte: [Bool] = { var t = [Bool](repeating: true, count: 256); t[0x20] = false; t[0x09] = false; return t }()

    /// RT-08 (CLI): how much of the held text `p` can go out before what follows it is there, never the start of a value or
    /// of an encoding of one. Only the kinds of bytes decide, never whether the text matches a value: the moment it appears
    /// would tell whoever wrote it that a value starts with it.
    /// `lineEnd`: the end of the last finished line, 0 when a value has line breaks of its own. `idle`: the program is quiet,
    /// so the unfinished line may go too, up to what could be a value. `settled`: it has been for 2 s. `behind`: what went
    /// out last.
    func ready(_ p: [UInt8], lineEnd: Int, idle: Bool, settled: Bool, behind: Data) -> Int {
        if idle {
            // A value stands within one line, or it holds line breaks and could be anywhere.
            let t: Int
            switch kind {
            case .key: t = stretch(p[lineEnd...], ScrubNeedles.keyByte)
            case .word: t = stretch(p[lineEnd...], ScrubNeedles.wordByte)
            case .any: t = lineEnd
            }
            if t > lineEnd { return t }
        }
        if !lineSafe {
            // Text of any kind can be part of a value with line breaks, so by the rule above nothing would show before the
            // program ends. Its finished lines go once it is settled (THREAT-MODEL.md).
            return settled ? p.lastIndex(of: 0x0A).map { $0 + 1 } ?? 0 : 0
        }
        // The finished lines: no value goes on after one, only an encoding wrapped over lines. A line that ends in one word
        // of under 16 characters is no such line; a line that is nothing but one can be, and waits.
        guard lineEnd > 0 else { return 0 }
        let s = stretch(p[...], ScrubNeedles.encodingByte)
        if s >= lineEnd { return lineEnd }
        let word = p[s..<lineEnd].reversed().drop { $0 == 0x0A || $0 == 0x0D }
        let plain = !word.contains { $0 == 0 || Shapes.isEscape($0) }
        if s > 0, plain, word.count < 16, !word.contains(0x0A) { return lineEnd }
        // Short words on lines of their own ("done") go once it is settled, counted with what is out already.
        if settled, plain, s > 0 || behind.count < wrapHold || !behind.allSatisfy({ ScrubNeedles.encodingByte[Int($0)] }) {
            let before = s > 0 ? 0 : behind.reversed().prefix { ScrubNeedles.encodingByte[Int($0)] }.filter { $0 != 0x0A && $0 != 0x0D }.count
            if before + p[s...].filter({ $0 != 0x0A && $0 != 0x0D }).count < 16 { return lineEnd }
        }
        // The stretch waits from the start of its line on; one that begins with a line's end leaves that line free.
        if let at = p[s..<lineEnd].firstIndex(where: { $0 != 0x0A && $0 != 0x0D }), at > s, p[s..<at].contains(0x0A) { return at }
        return p[..<s].lastIndex(of: 0x0A).map { $0 + 1 } ?? 0
    }

    /// Checks for composed encodings (JSON-escaped `\/`, URL-encoded `%2B`/`%2F`/`%3D`, or MIME `\r\n`-wrapped base64/hex).
    func holdsComposedEncoded(_ d: Data, decodedView dv: [UInt8]?) -> Bool {
        guard !encodedFinder.list.isEmpty else { return false }
        if let dv {
            if holdsEncoded(dv) { return true }
            if let flat = ScrubNeedles.stripMIMEBreaks(dv), holdsEncoded(flat) { return true }
            if let bare = ScrubNeedles.bare(dv), holdsEncoded(bare) { return true }
        }
        if d.contains(0x0A) || d.contains(0x0D) || d.contains(0x5C) {
            if let flat = ScrubNeedles.stripMIMEBreaks([UInt8](d)), holdsEncoded(flat) { return true }
        }
        return false
    }

    /// Every form in `d` marked, nil when it holds none.
    func replace(_ d: Data) -> Data? {
        var hits: [Hit] = []
        find(d, into: &hits)
        return hits.isEmpty ? nil : ScrubNeedles.apply(settle(hits, in: d).edits, to: d)
    }
}

/// SPEC 7.5: a long run of raw NULs, held as its first `keep` bytes and a count of the rest. A reader drops NULs, so what
/// stands before a run and after it has to be held together, and a file with a gigabyte of them must still go out whole.
struct ZeroRun {
    static let keep = 16
    /// Where in the held text the rest belongs: inside the bytes kept, so a value in UTF-16 that begins or ends with one
    /// of them does not take the run along.
    var at: Int
    var more: Int

    /// The runs after the text changed: `edits` are what was replaced, in order (start, end, new length). A run inside a
    /// replaced stretch went with it.
    static func move(_ runs: inout [ZeroRun], _ edits: [(start: Int, end: Int, len: Int)]) {
        guard !runs.isEmpty, !edits.isEmpty else { return }
        var out: [ZeroRun] = [], k = 0, shift = 0
        for r in runs {
            while k < edits.count, edits[k].end <= r.at { shift += edits[k].len - (edits[k].end - edits[k].start); k += 1 }
            if k < edits.count, edits[k].start < r.at { continue }
            out.append(ZeroRun(at: r.at + shift, more: r.more))
        }
        runs = out
    }
}

extension ScrubNeedles {
    /// Whether every byte is NUL, eight at a time.
    static func allNUL(_ d: Data) -> Bool {
        d.withUnsafeBytes { p in
            var i = 0
            while i + 8 <= p.count { if p.loadUnaligned(fromByteOffset: i, as: UInt64.self) != 0 { return false }; i += 8 }
            while i < p.count { if p[i] != 0 { return false }; i += 1 }
            return true
        }
    }

    /// Whether the bytes hold anything the decoded view would change: each test is one fast byte search.
    static func mayEscape<C: Collection>(_ b: C) -> Bool where C.Element == UInt8 {
        b.withContiguousStorageIfAvailable { p in
            [0x26, 0x25, 0x5C, 0].contains { memchr(p.baseAddress, Int32($0), p.count) != nil }
        } ?? b.contains { $0 == 0x26 || $0 == 0x25 || $0 == 0x5C || $0 == 0 }
    }

    /// HTML entities (numeric with any number of leading zeros, decimal or hex, and the five named ones), `\\uXXXX` and
    /// `%XX` escapes decoded, with the original byte range of every decoded byte. nil when the text holds none. Any mix
    /// of escaped and literal characters decodes to the value (conformance gap 1: every second character escaped).
    /// `controls`: `\\n`, `\\r`, `\\t`, `\\b` and `\\f` read as what they stand for in JSON, not as the letter.
    static func decodeEntities(_ b: [UInt8], maps: Bool = true, controls: Bool = false, single: Bool = false) -> (bytes: [UInt8], from: [Int], to: [Int])? {
        guard ScrubNeedles.mayEscape(b) else { return nil }
        let hexValue = { (c: UInt8) -> UInt32? in
            switch c { case 0x30...0x39: UInt32(c - 0x30); case 0x41...0x46: UInt32(c - 0x37); case 0x61...0x66: UInt32(c - 0x57); default: nil }
        }
        // Most text has no escape at all: find the first byte that could start one before building anything.
        let isHex = { (c: UInt8) in hexValue(c) != nil }
        guard let first = b.indices.first(where: { k in
            switch b[k] {
            case 0: return true
            case 0x26: return k + 1 < b.count && (b[k + 1] == 0x23 || (b[k + 1] | 0x20) >= 0x61 && (b[k + 1] | 0x20) <= 0x7A)
            case 0x25: return k + 2 < b.count && isHex(b[k + 1]) && isHex(b[k + 2])
            case 0x5C: return k + 1 < b.count
            default: return false
            }
        }) else { return nil }
        var out: [UInt8] = Array(b[..<first]), from: [Int] = maps ? Array(0..<first) : [], to: [Int] = maps ? Array(1..<(first + 1)) : []
        out.reserveCapacity(b.count); if maps { from.reserveCapacity(b.count); to.reserveCapacity(b.count) }
        var i = first, any = false
        // The first `;` at or after a position, remembered: text with many `&` and no `;` after them (a decoded view
        // of `&amp;` written over and over) searched to its end once per `&`, quadratic in the text (measured
        // 2026-12-08: 548 s for 1 MB held whole). A search from `f` that found `r` answers every position up to `r`.
        var semiFrom = Int.max, semiAt: Int? = nil
        func semi(after k: Int) -> Int? {
            if semiFrom <= k, semiAt.map({ $0 >= k }) ?? true { return semiAt }
            semiFrom = k; semiAt = b[k...].firstIndex(of: 0x3B); return semiAt
        }
        while i < b.count {
            if b[i] == 0x26, i + 1 < b.count, let semi = semi(after: i + 1) {
                let body = b[(i + 1)..<semi]
                var cp: UInt32?
                if body.first == 0x23 {
                    let hex = body.count > 1 && (body[body.startIndex + 1] | 0x20) == 0x78
                    let digits = body.dropFirst(hex ? 2 : 1)
                    if !digits.isEmpty, digits.allSatisfy({ hex ? ($0 >= 0x30 && $0 <= 0x39) || (($0 | 0x20) >= 0x61 && ($0 | 0x20) <= 0x66) : ($0 >= 0x30 && $0 <= 0x39) }) {
                        // Leading zeros mean nothing, however many there are.
                        let sig = digits.drop { $0 == 0x30 }
                        if sig.count <= 8 { cp = sig.isEmpty ? 0 : UInt32(String(decoding: sig, as: UTF8.self), radix: hex ? 16 : 10) }
                    }
                } else if body.count <= 8, let n = ScrubNeedles.named(body) { cp = n }
                if cp == 0 { i = semi + 1; any = true; continue }   // SPEC 7.5: a reader drops NULs
                if let cp, let u = Unicode.Scalar(cp) {
                    for byte in String(Character(u)).utf8 { out.append(byte); if maps { from.append(i); to.append(semi + 1) } }
                    i = semi + 1; any = true; continue
                }
            }
            if b[i] == 0x5C, i + 3 < b.count, b[i + 1] | 0x20 == 0x78, let hi = hexValue(b[i + 2]), let lo = hexValue(b[i + 3]) {
                let n = UInt8(hi << 4 | lo)
                if n != 0 { out.append(n); if maps { from.append(i); to.append(i + 4) } }
                i += 4; any = true; continue
            }
            if b[i] == 0x5C, i + 5 < b.count, b[i + 1] == 0x75 || b[i + 1] == 0x55 {
                let h = b[(i + 2)..<(i + 6)].compactMap(hexValue)
                if h.count == 4, h.allSatisfy({ $0 == 0 }) { i += 6; any = true; continue }   // \\u0000: a NUL, dropped
                var v: UInt32 = h.count == 4 ? h.reduce(0) { $0 << 4 | UInt32($1) } : 0xD800, end = i + 6
                // Two halves of one character (`\ud83d\ude00`).
                if h.count == 4, v >> 10 == 0x36, i + 11 < b.count, b[i + 6] == 0x5C, b[i + 7] | 0x20 == 0x75 {
                    let l = b[(i + 8)..<(i + 12)].compactMap(hexValue)
                    let low: UInt32 = l.count == 4 ? l.reduce(0) { $0 << 4 | UInt32($1) } : 0
                    if low >> 10 == 0x37 { v = 0x10000 + (v & 0x3FF) << 10 + low & 0x3FF; end = i + 12 }
                }
                if let u = Unicode.Scalar(v) {
                    for byte in String(Character(u)).utf8 { out.append(byte); if maps { from.append(i); to.append(end) } }
                    i = end; any = true; continue
                }
            }
            // A plain backslash escape (\\/, \\_, \\\\) reads as the character after it.
            if b[i] == 0x5C, i + 1 < b.count {
                let c = controls ? ScrubNeedles.control(b[i + 1]) : b[i + 1]
                if c != 0 { out.append(c); if maps { from.append(i); to.append(i + 2) } }   // `\0` is a NUL, dropped
                i += 2; any = true; continue
            }
            if b[i] == 0x25, i + 2 < b.count, let hi = hexValue(b[i + 1]), let lo = hexValue(b[i + 2]) {
                // A second round: %25XX reads as %XX, then as the byte. With `single` a round is one round: a value that ends in
                // `%4` with a `1` after it is only there before the last one.
                var n = UInt8(hi << 4 | lo), end = i + 3
                if !single, n == 0x25, i + 4 < b.count, let h2 = hexValue(b[i + 3]), let l2 = hexValue(b[i + 4]) { n = UInt8(h2 << 4 | l2); end = i + 5 }
                if n != 0 { out.append(n); if maps { from.append(i); to.append(end) } }
                i = end; any = true; continue
            }
            if b[i] == 0 { i += 1; any = true; continue }
            out.append(b[i]); if maps { from.append(i); to.append(i + 1) }; i += 1
        }
        return any ? (out, from, to) : nil
    }

    /// C9: every HTML named reference of at most 8 letters that stands for one ASCII character, in lowercase (&lowbar; and
    /// &period; are how he.encode's encodeEverything writes _ and .), and nbsp as a space. Same table as the Go reference.
    static let namedEntities: [[UInt8]: UInt8] = {
        let t: [String: Character] = [
            "tab": "\t", "newline": "\n", "nbsp": " ", "excl": "!", "quot": "\"", "num": "#", "dollar": "$", "percnt": "%", "amp": "&", "apos": "'",
            "lpar": "(", "rpar": ")", "ast": "*", "midast": "*", "plus": "+", "comma": ",", "period": ".", "sol": "/", "colon": ":", "semi": ";",
            "lt": "<", "equals": "=", "gt": ">", "quest": "?", "commat": "@", "lsqb": "[", "lbrack": "[", "bsol": "\\", "rsqb": "]", "rbrack": "]",
            "hat": "^", "lowbar": "_", "underbar": "_", "grave": "`", "lcub": "{", "lbrace": "{", "verbar": "|", "vert": "|", "rcub": "}", "rbrace": "}"]
        return Dictionary(uniqueKeysWithValues: t.map { (Array($0.key.utf8), $0.value.asciiValue!) })
    }()

    /// The character an HTML name of at most 8 letters and digits stands for. HTML 4's names past ASCII keep their letter case
    /// (`&Eacute;` is not `&eacute;`), as `htmlentities` writes them; the others are read in any.
    static func named(_ name: ArraySlice<UInt8>) -> UInt32? {
        // The four that nearly all text has, without a look into the tables: those cost more than all the rest of the decoding.
        let i = name.startIndex
        switch name.count {
        case 2 where name[i + 1] == 0x74: if name[i] == 0x6C { return 0x3C }; if name[i] == 0x67 { return 0x3E }
        case 3 where name[i] == 0x61 && name[i + 1] == 0x6D && name[i + 2] == 0x70: return 0x26
        case 4 where name[i] == 0x71 && name[i + 1] == 0x75 && name[i + 2] == 0x6F && name[i + 3] == 0x74: return 0x22
        default: break
        }
        let name = Array(name)
        return html4Names[name] ?? namedEntities[name.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 32 : $0 }].map { UInt32($0) }
    }

    /// Stand-in's table: HTML 4's 247 names for characters past ASCII without nbsp, each with its code point.
    private static let html4Names: [[UInt8]: UInt32] = {
        let t = """
        iexcl A1 cent A2 pound A3 curren A4 yen A5 brvbar A6 sect A7 uml A8 copy A9 ordf AA laquo AB not AC shy AD reg AE macr \
        AF deg B0 plusmn B1 sup2 B2 sup3 B3 acute B4 micro B5 para B6 middot B7 cedil B8 sup1 B9 ordm BA raquo BB frac14 BC \
        frac12 BD frac34 BE iquest BF Agrave C0 Aacute C1 Acirc C2 Atilde C3 Auml C4 Aring C5 AElig C6 Ccedil C7 Egrave C8 \
        Eacute C9 Ecirc CA Euml CB Igrave CC Iacute CD Icirc CE Iuml CF ETH D0 Ntilde D1 Ograve D2 Oacute D3 Ocirc D4 Otilde \
        D5 Ouml D6 times D7 Oslash D8 Ugrave D9 Uacute DA Ucirc DB Uuml DC Yacute DD THORN DE szlig DF agrave E0 aacute E1 \
        acirc E2 atilde E3 auml E4 aring E5 aelig E6 ccedil E7 egrave E8 eacute E9 ecirc EA euml EB igrave EC iacute ED icirc \
        EE iuml EF eth F0 ntilde F1 ograve F2 oacute F3 ocirc F4 otilde F5 ouml F6 divide F7 oslash F8 ugrave F9 uacute FA \
        ucirc FB uuml FC yacute FD thorn FE yuml FF OElig 152 oelig 153 Scaron 160 scaron 161 Yuml 178 fnof 192 circ 2C6 tilde \
        2DC Alpha 391 Beta 392 Gamma 393 Delta 394 Epsilon 395 Zeta 396 Eta 397 Theta 398 Iota 399 Kappa 39A Lambda 39B Mu 39C \
        Nu 39D Xi 39E Omicron 39F Pi 3A0 Rho 3A1 Sigma 3A3 Tau 3A4 Upsilon 3A5 Phi 3A6 Chi 3A7 Psi 3A8 Omega 3A9 alpha 3B1 \
        beta 3B2 gamma 3B3 delta 3B4 epsilon 3B5 zeta 3B6 eta 3B7 theta 3B8 iota 3B9 kappa 3BA lambda 3BB mu 3BC nu 3BD xi 3BE \
        omicron 3BF pi 3C0 rho 3C1 sigmaf 3C2 sigma 3C3 tau 3C4 upsilon 3C5 phi 3C6 chi 3C7 psi 3C8 omega 3C9 thetasym 3D1 \
        upsih 3D2 piv 3D6 ensp 2002 emsp 2003 thinsp 2009 zwnj 200C zwj 200D lrm 200E rlm 200F ndash 2013 mdash 2014 lsquo \
        2018 rsquo 2019 sbquo 201A ldquo 201C rdquo 201D bdquo 201E dagger 2020 Dagger 2021 bull 2022 hellip 2026 permil 2030 \
        prime 2032 Prime 2033 lsaquo 2039 rsaquo 203A oline 203E frasl 2044 euro 20AC image 2111 weierp 2118 real 211C trade \
        2122 alefsym 2135 larr 2190 uarr 2191 rarr 2192 darr 2193 harr 2194 crarr 21B5 lArr 21D0 uArr 21D1 rArr 21D2 dArr 21D3 \
        hArr 21D4 forall 2200 part 2202 exist 2203 empty 2205 nabla 2207 isin 2208 notin 2209 ni 220B prod 220F sum 2211 minus \
        2212 lowast 2217 radic 221A prop 221D infin 221E ang 2220 and 2227 or 2228 cap 2229 cup 222A int 222B there4 2234 sim \
        223C cong 2245 asymp 2248 ne 2260 equiv 2261 le 2264 ge 2265 sub 2282 sup 2283 nsub 2284 sube 2286 supe 2287 oplus \
        2295 otimes 2297 perp 22A5 sdot 22C5 lceil 2308 rceil 2309 lfloor 230A rfloor 230B lang 2329 rang 232A loz 25CA spades \
        2660 clubs 2663 hearts 2665 diams 2666
        """.split(separator: " ")
        return Dictionary(uniqueKeysWithValues: stride(from: 0, to: t.count, by: 2).map { (Array(t[$0].utf8), UInt32(t[$0 + 1], radix: 16)!) })
    }()

    private static func control(_ c: UInt8) -> UInt8 {
        switch c { case 0x6E: 0x0A; case 0x72: 0x0D; case 0x74: 0x09; case 0x62: 0x08; case 0x66: 0x0C; case 0x30: 0; default: c }
    }

    /// SPEC 7.5: the decoded view, two rounds (`&amp;#97;` and `&#38;#x61;` read as `a`), each byte mapped back to the
    /// original bytes it came from. nil when nothing decodes.
    static func decodedView(_ b: [UInt8], maps: Bool = true, controls: Bool = false, single: Bool = false) -> (bytes: [UInt8], from: [Int], to: [Int])? {
        guard let one = decodeEntities(b, maps: maps, controls: controls, single: single) else { return nil }
        guard let two = decodeEntities(one.bytes, maps: maps, controls: controls, single: single) else { return one }
        return maps ? (two.bytes, two.from.map { one.from[$0] }, two.to.map { one.to[$0 - 1] }) : (two.bytes, [], [])
    }

    /// Conformance gap 2: the bytes with every numeric entity padded with 32 or more leading zeros cut to one zero, or nil when
    /// there is none. The scrubber stops the stream on one (a value padded past the hold, 60000 zeros a character).
    static func collapseZeros(_ d: Data) -> Data? {
        guard d.contains(0x26) else { return nil }
        let b = [UInt8](d)
        var out: [UInt8] = [], i = 0, changed = false
        out.reserveCapacity(b.count)
        while i < b.count {
            out.append(b[i])
            if b[i] == 0x26, i + 1 < b.count, b[i + 1] == 0x23 {
                out.append(0x23); i += 2
                if i < b.count, b[i] | 0x20 == 0x78 { out.append(b[i]); i += 1 }
                var z = i
                while z < b.count, b[z] == 0x30 { z += 1 }
                if z - i >= 32 { out.append(0x30); i = z; changed = true }
                continue
            }
            i += 1
        }
        return changed ? Data(out) : nil
    }

    /// Review finding (5): where a cut may fall so the held tail still holds, in decoded characters (an entity counts as
    /// one), twice the longest value, and the longest text that is looked for there with the longest escape before it:
    /// what such an escape takes is no longer than itself. Without entities in the tail this is the plain hold. `padded`: that tail is
    /// over 1 MiB (or 64 bytes a character, for a value so long that ordinary escaped text needs more). Nothing but escaped
    /// NULs makes it so long, and the stream is cut then, whatever the text is: letting some of it go, or looking for a
    /// part of a value first, would tell a caller which characters of a value it had guessed.
    func decodedCut(_ d: Data, at cut: Int, lineEnd: Int) -> (cut: Int, padded: Bool) {
        // No escape or NUL behind the cut: the raw hold reads as itself, so it already holds enough.
        guard longestPlain > 0, ScrubNeedles.mayEscape(d), cut >= d.count || ScrubNeedles.mayEscape(d[(d.startIndex + max(0, cut - ScrubNeedles.longestEscape))...]) else { return (max(cut, lineEnd), false) }
        let b = [UInt8](d)
        let entityChar = { (c: UInt8) in c == 0x23 || (c >= 0x30 && c <= 0x39) || ((c | 0x20) >= 0x61 && (c | 0x20) <= 0x7A) }
        // An entity not finished yet at the end counts as one character, and the cut never falls inside it. The longest
        // there is has 31 zeros and 8 digits: more letters than that after an `&` are only letters.
        var end = b.count, tail = 0
        if let amp = b[max(0, b.count - 48)...].lastIndex(of: 0x26), b[(amp + 1)...].allSatisfy(entityChar) { end = amp; tail = 1 }
        let need = max(2 * longestPlain, longestRead + ScrubNeedles.longestEscape) - tail
        // Only the last stretch matters: decode a window that holds the needed characters with room to spare (an
        // escape is at most 32 bytes over two rounds), and the whole text only when NULs spread them wider.
        func charStarts(from lo: Int) -> [Int] {
            ScrubNeedles.countedStarts(Array(b[lo..<end])).map { lo + $0 }
        }
        var starts = charStarts(from: max(0, end - 32 * (need + 16)))
        if starts.count <= need + 8, end > 32 * (need + 16) { starts = charStarts(from: 0) }
        // NULs ahead of the first character the reader sees may go out.
        let at = need <= 0 ? end : (starts.count > need ? starts[starts.count - need] : (starts.first ?? end))
        let to = max(min(cut, at), lineEnd)
        return (to, b.count - to > max(1 << 20, 64 * longestPlain))
    }

}

/// Replaces secrets (and their common encodings) in a byte stream with `[secret NAME]`. Streams are cut anywhere,
/// so the last few bytes of each chunk are held back until the next one could complete a match.
public final class Scrubber: @unchecked Sendable {
    private let table: ScrubNeedles
    private var hold: Int { table.hold }
    private var lineSafe: Bool { table.lineSafe }
    /// S30: also remove key-shaped text that is not in the vault (private key blocks, JWTs, vendor tokens).
    private let shapes: Bool
    /// Stand-in 7.5 (the gate): shapes are marked `[credential]`, and a private key header withholds the body or cuts
    /// the stream, like a value, since its base64 lines have no prefix to find them by.
    private let standIn: Bool
    private var pending = Data()
    /// RT-08 (CLI): `flushIdle` runs on a timer beside the reader, so every entry point takes this lock.
    private let lock = NSLock()
    /// SPEC 7.5: set once the stream is cut; nothing more goes out.
    private var stopped = false
    /// Whether the stream was cut (SPEC 7.5). A swap point that has sent none of the body yet withholds it then.
    public var isCut: Bool { stopped }
    /// Stand-in 9 notices: whether a value (in any of its forms) was marked, and whether a key shape was.
    public private(set) var markedValue = false
    public private(set) var markedShape = false
    /// The NULs counted and left out of `pending`, in order.
    private var zeros: [ZeroRun] = []
    /// RT-08 (CLI): the last bytes that went out, as they were held. Text can go out before what follows it is there, so
    /// a value finished across that point is looked for in both together.
    private var behind = Data()
    /// The same bytes as they came, before anything in them was marked.
    private var came = Data()
    /// The forms found in `pending` so far. `pending` stays as it came, so a longer value, or another one that begins
    /// inside, is still whole when its end arrives (`ScrubNeedles.mark`).
    private var hits: [ScrubNeedles.Hit] = []
    /// How many times in a row `flushIdle` found nothing new, and after how many the program counts as settled (2 s).
    private var quiet = 0
    static let quietTicks = 8
    /// How many bytes at the start of `pending` the last `Shapes.safeCut` found to be one held run, nothing sent since.
    private var heldRun = 0
    /// How many bytes of `pending` have been looked at, and how long it is when it is looked at again.
    private var checked = 0, nextAt = 0

    /// Stand-in 7.8 step 9 (the run binding): a value found only by decoding (NULs between its characters, HTML
    /// entities) is one the program tried to get past the scrub, so the stream stops there instead of being marked.
    public var withholdDecoded = false

    public convenience init(secrets: [(name: String, value: String)], shapes: Bool = false, standIn: Bool = false) {
        self.init(needles: ScrubNeedles(secrets: secrets), shapes: shapes, standIn: standIn)
    }

    /// Whether `text` holds a secret in any of its forms, in any ASCII letter case. For short fields that are never
    /// passed through (a response header's name: HTTP libraries change its case, so an exact match can miss it).
    public func holdsSecretIgnoringCase(_ text: String) -> Bool {
        table.holdsFolded(Array(text.utf8))
    }

    /// A fresh scrubber over needles built once.
    public init(needles: ScrubNeedles, shapes: Bool = false, standIn: Bool = false) {
        self.table = needles; self.shapes = shapes; self.standIn = standIn && shapes
    }

    /// Stand-in 7.5: a private key header in the text or its decoded (or MIME-unwrapped) view stops the stream.
    private func privateKey(_ d: Data, view v: [UInt8]?, flat: ScrubNeedles.Flat) -> Bool {
        guard standIn else { return false }
        if Shapes.holdsPrivateKeyHeader(d) { return true }
        for case let f? in [flat.both, flat.first] where Shapes.holdsPrivateKeyHeader(Data(f)) { return true }
        if (d.contains(0x0A) || d.contains(0x0D)), Shapes.holdsPrivateKeyHeader(Data([UInt8](d).filter { $0 != 0x0A && $0 != 0x0D })) { return true }
        guard let v else { return false }
        if Shapes.holdsPrivateKeyHeader(Data(v)) { return true }
        if let flat = ScrubNeedles.stripMIMEBreaks(v), Shapes.holdsPrivateKeyHeader(Data(flat)) { return true }
        if let bare = ScrubNeedles.bare(v), Shapes.holdsPrivateKeyHeader(Data(bare)) { return true }
        return false
    }

    /// The decoded view the stand-in checks read, once per buffer: nil without stand-in or when nothing in it decodes.
    /// Each check decoding the whole held buffer for itself doubled the cost of a held run (measured 2026-12-08).
    private func standInView(_ d: Data) -> [UInt8]? {
        guard standIn, ScrubNeedles.mayEscape(d) else { return nil }
        return ScrubNeedles.decodedView([UInt8](d), maps: false)?.bytes
    }

    /// C32 (SPEC 7.5, 2026-12-08): the text holds an escape (`\`, `%`, `&` or a NUL) and its decoded view, after the
    /// shapes in the text are marked, still holds a shape. The upstream wrote an escape inside a credential (PHP's
    /// json_encode writes `/` as `\/`, .NET's encoder `+` as `\u002B`, a reflecting upstream may escape the prefix),
    /// which the agent's parser undoes. The body is withheld or the stream cut, as for a value.
    private func escapedShape(_ d: Data, view raw: [UInt8]?) -> Bool {
        guard standIn, ScrubNeedles.mayEscape(d) else { return false }
        // Most escaped text (`%20`, `\n`, `&amp;`) decodes to text with no shape's literal in it: that costs one decode
        // and one pass, not the regex pass that marks the shapes. A shape in the marked text's view has its literal in
        // this view too: marking only puts `[credential]` in place of a span.
        guard let raw, Shapes.holdsAnyLiteral(Data(raw)) else { return false }
        let marked = Shapes.redact(d, standIn: true)
        guard let v = ScrubNeedles.decodedView([UInt8](marked), maps: false)?.bytes else { return false }
        return Shapes.holdsAny(Data(v))
    }

    /// Every form as bytes: the text forms in UTF-8, plus the value in UTF-16 either way round (G6: Windows tools,
    /// .NET and Java serialisers, UTF-16 files).
    public static func byteForms(of v: String) -> Set<Data> {
        var out = Set(forms(of: v).map { Data($0.utf8) })
        let units = Array(v.utf16)
        out.insert(Data(units.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] }))
        out.insert(Data(units.flatMap { [UInt8($0 >> 8), UInt8($0 & 0xFF)] }))
        return out
    }

    /// Non-plain encoded forms (base64 whole/unpadded/3-alignment cores and hex) used to detect composed encodings.
    static func encodedForms(of v: String) -> Set<String> { encodedForms(ofBytes: Data(v.utf8)) }

    static func encodedForms(ofBytes raw: Data) -> Set<String> {
        var out: Set<String> = []
        let b64 = raw.base64EncodedString()
        for f in [b64, b64.trimmingCharacters(in: ["="])] where f.count >= 6 {
            out.insert(f); out.insert(Scrubber.urlSafe(f))
        }
        for k in 0...2 {
            let enc = Array((Data(count: k) + raw + Data(count: 2)).base64EncodedString())
            let core = String(enc.indices.filter { 6 * $0 >= 8 * k && 6 * $0 + 5 < 8 * (k + raw.count) }.map { enc[$0] })
            if core.count >= 6 { out.insert(core); out.insert(Scrubber.urlSafe(core)) }
        }
        let hexLow = raw.map { String(format: "%02x", $0) }.joined()
        if hexLow.count >= 8 {
            out.insert(hexLow)
            out.insert(hexLow.uppercased())
        }
        return out
    }

    static func forms(of v: String) -> Set<String> {
        let raw = Data(v.utf8)
        var out: Set<String> = [v]
        // The value with its letters folded either way: for a hex or base32 key the case is no defence, and a
        // reflecting upstream or a tool that upper-cases what it prints would otherwise slip past an exact match.
        out.insert(v.lowercased()); out.insert(v.uppercased())
        // Base64 of the value alone, and of the value inside a longer string (`Basic user:VALUE`): there the value
        // starts at byte offset 0, 1 or 2 of a 3-byte group, so only the characters whose 6 bits are all the value's
        // are fixed. Those cores are what any encoder emits, padded or not, standard or URL-safe.
        let b64 = raw.base64EncodedString()
        for f in [b64, b64.trimmingCharacters(in: ["="])] { out.insert(f); out.insert(Scrubber.urlSafe(f)) }
        for k in 0...2 {
            let enc = Array((Data(count: k) + raw + Data(count: 2)).base64EncodedString())
            let core = String(enc.indices.filter { 6 * $0 >= 8 * k && 6 * $0 + 5 < 8 * (k + raw.count) }.map { enc[$0] })
            if core.count >= 6 { out.insert(core); out.insert(Scrubber.urlSafe(core)) }
        }
        // Percent-encoding as URL encoders write it: RFC 3986 leaves `-._~` alone, JavaScript's encodeURIComponent
        // also `!'()*`, and either case of hex. A literal space may be `%20` or `+`.
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        for allowed in [unreserved, unreserved.union(CharacterSet(charactersIn: "!'()*")), .alphanumerics] {
            guard let p = v.addingPercentEncoding(withAllowedCharacters: allowed) else { continue }
            for f in [p, Scrubber.lowerHex(p)] { out.insert(f); out.insert(f.replacingOccurrences(of: "%20", with: "+")) }
        }
        // Inside JSON, once and twice (a JSON string holding JSON), with or without `\/`.
        // Each writer may write `/` as `\/` or leave it, whatever the other one does.
        for inner in [true, false] {
            let j = Scrubber.jsonEscaped(v, slash: inner)
            out.insert(j)
            for outer in [true, false] { out.insert(Scrubber.jsonEscaped(j, slash: outer)) }
        }
        // G6: JSON with every character, or every one but letters and digits, as \uXXXX (in either case of hex).
        for all in [true, false] {
            for fmt in ["\\u%04x", "\\u%04X"] {
                let e = v.unicodeScalars.map { u in all || !u.properties.isAlphabetic && !("0"..."9").contains(u)
                    ? String(u).utf16.map { String(format: fmt, $0) }.joined() : String(u) }.joined()
                if e != v { out.insert(e) }
            }
        }
        // G6: HTML, as templates and serialisers escape it: named, decimal and hex entities, and every character but
        // letters and digits as a numeric entity.
        let named: [Character: String] = ["&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;"]
        for (apos, slash) in [("&#39;", "/"), ("&#x27;", "&#x2F;"), ("&#39;", "&#47;"), ("&apos;", "/")] {
            let e = v.map { c in c == "'" ? apos : c == "/" ? slash : named[c] ?? String(c) }.joined()
            if e != v { out.insert(e) }
        }
        for fmt in ["&#%d;", "&#x%x;", "&#x%X;"] {
            let e = v.unicodeScalars.map { u in u.properties.isAlphabetic || ("0"..."9").contains(u) ? String(u) : String(format: fmt, u.value) }.joined()
            if e != v { out.insert(e) }
        }
        out.insert(raw.map { String(format: "%02x", $0) }.joined())
        out.insert(raw.map { String(format: "%02X", $0) }.joined())
        return out
    }

    /// The forms of a value written one byte a character, in a set that is not UTF-8: as it is, inside JSON and HTML with those
    /// bytes left alone, and percent-encoded. What writes the character itself (`\\u00e9`, `&#233;`) is a form of the value.
    static func forms(ofBytes b: [UInt8]) -> Set<[UInt8]> {
        let read = String(String.UnicodeScalarView(b.map { Unicode.Scalar($0) }))
        var out = Set(forms(of: read).filter { f in f.utf8.contains { $0 >= 0x80 } && f.unicodeScalars.allSatisfy { $0.value < 0x100 } }
            .map { $0.unicodeScalars.map { UInt8($0.value) } })
        for left in ["-._~", "-._~!'()*", ""] { for format in ["%%%02X", "%%%02x"] {
            let p = b.map { c in c < 0x80 && (Unicode.Scalar(c).properties.isAlphabetic || (0x30...0x39).contains(c) || left.utf8.contains(c)) ? String(Unicode.Scalar(c)) : String(format: format, c) }
            out.insert(Array(p.joined().utf8)); out.insert(Array(p.map { $0 == "%20" ? "+" : $0 }.joined().utf8))
        } }
        return out
    }

    static func urlSafe(_ s: String) -> String {
        s.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
    }

    static func lowerHex(_ s: String) -> String {
        var out = "", rest = Substring(s)
        while let i = rest.firstIndex(of: "%"), rest.distance(from: i, to: rest.endIndex) >= 3 {
            // Separate steps: String + Substring + String is ambiguous to older Swift (Xcode 16 on GitHub's runner).
            out += rest[..<i]
            out += "%"
            out += rest[rest.index(after: i)..<rest.index(i, offsetBy: 3)].lowercased()
            rest = rest[rest.index(i, offsetBy: 3)...]
        }
        return out + rest
    }

    static func jsonEscaped(_ s: String, slash: Bool = true) -> String {
        var out = ""
        for u in s.unicodeScalars {
            switch u {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "/" where slash: out += "\\/"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case _ where u.value < 0x20: out += String(format: "\\u%04x", u.value)
            default: out.unicodeScalars.append(u)
            }
        }
        return out
    }

    /// `d` with every value in it marked, and nothing else changed: for a check that must see the text as it goes out.
    public func valuesMarked(_ d: Data) -> Data {
        var hits: [ScrubNeedles.Hit] = []
        table.find(d, into: &hits)
        return table.mark(d, hits, whole: true)?.text ?? table.replace(d) ?? d
    }

    /// Feed a chunk; returns what is safe to emit now.
    public func feed(_ chunk: Data) -> Data {
        var out = Data()
        feed(chunk) { out.append($0) }
        return out
    }

    /// The same, handed over in pieces: the NULs of a long run come in blocks of 64 KiB, however many there are, so a
    /// small compressed answer that holds gigabytes of them does not have to fit in memory.
    public func feed(_ chunk: Data, emit: (Data) -> Void) {
        lock.lock(); defer { lock.unlock() }
        if !chunk.isEmpty { quiet = 0 }
        let (out, runs) = feedLocked(chunk)
        Scrubber.write(out, runs, emit)
    }

    private static let zeroBlock = Data(count: 1 << 16)
    private static func write(_ d: Data, _ runs: [ZeroRun], _ emit: (Data) -> Void) {
        var at = 0
        for r in runs {
            if r.at > at { emit(d[(d.startIndex + at)..<(d.startIndex + r.at)]); at = r.at }
            var left = r.more
            while left > 0 { let n = min(left, zeroBlock.count); emit(zeroBlock.prefix(n)); left -= n }
        }
        if at < d.count { emit(at == 0 ? d : d[(d.startIndex + at)...]) }
    }

    /// The chunk at the end of `pending`, a run of more than `ZeroRun.keep` NULs shortened to that and counted.
    private func absorb(_ chunk: Data) {
        chunk.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let base = raw.baseAddress else { return }
            var i = 0
            var have = 0
            while have < ZeroRun.keep, have < pending.count, pending[pending.endIndex - 1 - have] == 0 { have += 1 }
            while i < raw.count {
                guard let z = memchr(base + i, 0, raw.count - i) else { pending.append(contentsOf: raw[i...]); return }
                let k = base.distance(to: UnsafeRawPointer(z))
                if k > i { pending.append(contentsOf: raw[i..<k]); have = 0 }
                var j = k
                while j < raw.count, raw[j] == 0 { j += 1 }
                let room = min(j - k, ZeroRun.keep - have)
                pending.append(Data(count: room)); have += room
                if j - k > room {
                    let more = j - k - room
                    if let l = zeros.last, l.at > pending.count - ZeroRun.keep { zeros[zeros.count - 1].more += more }
                    else { zeros.append(ZeroRun(at: pending.count - ZeroRun.keep / 2, more: more)) }
                }
                i = j
            }
        }
    }

    /// The first `cut` bytes of `pending`, marked as in `m`, taken out of it with the NULs that belong there.
    private func take(_ cut: Int, _ m: ScrubNeedles.Marked) -> (Data, [ZeroRun]) {
        let out = Data(m.text.prefix(ScrubNeedles.marked(cut, m.edits)))
        if !standIn {
            let b = [UInt8](behind + out), c = [UInt8](came + pending.prefix(cut))
            behind = Data(b[table.wrapStart(b[...])...]); came = Data(c[table.wrapStart(c[...])...])
        }
        pending = Data(pending.suffix(from: pending.startIndex + cut))
        var runs = Array(zeros.prefix { $0.at <= cut })
        zeros = zeros.dropFirst(runs.count).map { ZeroRun(at: $0.at - cut, more: $0.more) }
        ZeroRun.move(&runs, m.edits.prefix { $0.end <= cut }.map { ($0.start, $0.end, $0.mark.count) })
        hits = hits.filter { $0.start >= cut }.map { ScrubNeedles.Hit(which: $0.which, start: $0.start - cut) }
        return (out, runs)
    }

    private func stop() -> (Data, [ZeroRun]) {
        stopped = true; pending = Data(); zeros = []; behind = Data(); came = Data(); hits = []
        return (Data(), [])
    }

    /// `pending` with every value in it marked; nil when the stream has to stop. What stood in it at the last look is not
    /// looked through again, but for a form that was not all there yet.
    private func look(whole: Bool, view: [UInt8]? = nil, flat: ScrubNeedles.Flat? = nil) -> ScrubNeedles.Marked? {
        let from = max(0, min(checked, pending.count) - hold)
        hits.removeAll { $0.start >= from }
        table.find(pending, from: from, into: &hits)
        guard let m = table.mark(pending, hits, whole: whole, view: view, flat: flat) else { markedValue = true; return nil }
        if !m.edits.isEmpty { markedValue = true; heldRun = 0 }
        // C62: a value spread over a long run of NULs is no text to mark: the stream stops there (SPEC 7.5).
        if standIn, zeros.contains(where: { z in m.edits.contains { $0.start < z.at && $0.end > z.at } }) { return nil }
        return m.read && withholdDecoded ? nil : m
    }

    /// RT-08 (CLI): what can go out while the program is quiet (call it on a short timer, 250 ms): everything up to what
    /// could be a value on its way (`ScrubNeedles.ready`). A prompt goes; an unfinished last word waits for what follows.
    /// What went out is remembered (`behind`), so a value finished after that still stops the stream.
    public func flushIdle() -> Data {
        lock.lock(); defer { lock.unlock() }
        guard !stopped, !shapes else { return Data() }
        quiet += 1
        var first = Data()
        if pending.count > checked { nextAt = 0; let (out, runs) = feedLocked(Data()); Scrubber.write(out, runs) { first.append($0) } }
        guard !stopped, !pending.isEmpty else { return first }
        guard let m = look(whole: true), !finishedAcross() else { _ = stop(); return first }
        let r = ready(m, lineEnd: lineSafe ? pending.lastIndex(of: 0x0A).map { $0 - pending.startIndex + 1 } ?? 0 : 0, idle: true)
        guard r > 0 else { return first }
        let (out, runs) = take(r, m)
        (heldRun, checked, nextAt) = (0, pending.count, 0)
        Scrubber.write(out, runs) { first.append($0) }
        return first
    }

    /// `ScrubNeedles.ready` for `pending` as `m` marks it. Hex or base64 of a value inside another key's value counts as what
    /// it is: the other one's may go on around it, on the next line.
    private func ready(_ m: ScrubNeedles.Marked, lineEnd: Int, idle: Bool) -> Int {
        var (text, edits) = (m.text, m.edits)
        if edits.contains(where: \.inner) { edits.removeAll(where: \.inner); text = ScrubNeedles.apply(edits, to: pending) }
        let r = ScrubNeedles.raw(table.ready([UInt8](text), lineEnd: ScrubNeedles.marked(lineEnd, edits), idle: idle, settled: idle && quiet >= Scrubber.quietTicks, behind: behind), edits)
        return m.edits.first { $0.start < r && $0.end > r }?.start ?? r
    }

    /// SPEC 7.5: a long text that has to be held is looked at again only when it has grown by an eighth. So the work stays
    /// in proportion to its length, however small the pieces are in which it comes.
    private func feedLocked(_ chunk: Data) -> (Data, [ZeroRun]) {
        if !stopped, pending.count + chunk.count < nextAt { absorb(chunk); return (Data(), []) }
        let out = pass(chunk)
        checked = pending.count
        nextAt = checked > 2 * max(hold, table.wrapHold, 512) ? checked + checked / 8 : 0
        return out
    }

    private func pass(_ chunk: Data) -> (Data, [ZeroRun]) {
        if stopped { return (Data(), []) }
        // NULs ahead of the first character a reader sees go out as they are (SPEC 7.5): a sparse file or a disk image
        // is mostly NUL, and nothing in it can start a value.
        if pending.isEmpty, ScrubNeedles.allNUL(chunk) { return (chunk, []) }
        let old = pending.count
        absorb(chunk)
        // SPEC 7.5: a numeric entity padded with 32 or more zeros cuts the stream where it stands. Nothing writes HTML that way but an
        // upstream spreading a value past every hold; none of what is held goes out.
        if ScrubNeedles.collapseZeros(pending) != nil { return stop() }
        let view = standInView(pending)
        let flat = ScrubNeedles.flat([UInt8](pending))
        if privateKey(pending, view: view, flat: flat) { markedShape = true; return stop() }
        guard let m = look(whole: false, view: view, flat: flat) else { return stop() }
        if !came.isEmpty, old < table.wrapEnd(pending), finishedAcross() { return stop() }
        let lineEnd = (!standIn && lineSafe) ? pending.lastIndex(of: 0x0A).map { $0 - pending.startIndex + 1 } ?? 0 : 0
        var (cut, padded) = table.decodedCut(pending, at: max(pending.count - hold, lineEnd), lineEnd: lineEnd)
        if padded { return stop() }
        // RT-08 (CLI): a run scrubber keeps `wrapHold` bytes back, whole lines included, so a value encoded and wrapped
        // across lines is still whole in `pending` when the composed check runs. `flushIdle` releases the rest.
        if !standIn, table.wrapHold > 0 {
            cut = min(cut, table.wrapStart([UInt8](pending)[...]))
            // Finished lines still go out at once when the text does not end in what could be such a value.
            if lineEnd > cut {
                cut = max(cut, ready(m, lineEnd: lineEnd, idle: false))
            }
        }
        // Never cut inside an escape: one split there reads as other characters on both sides.
        if cut > 0, cut < pending.count, pending.startIndex == 0 {
            let p = pending
            for k in stride(from: cut - 1, through: max(0, cut - ScrubNeedles.longestEscape), by: -1) where p[k] == 0x26 || p[k] == 0x25 || p[k] == 0x5C {
                let tail = p[k..<min(p.count, k + ScrubNeedles.longestEscape + 1)]
                let end: Int? = p[k] == 0x26 ? tail.firstIndex(of: 0x3B).map { $0 + 1 } : k + (p[k] == 0x5C ? 6 : (k + 2 < p.count && p[k + 1] == 0x32 && p[k + 2] == 0x35 ? 5 : 3))
                if let end, end > cut { cut = k }
                break
            }
        }
        // Nor inside a value. Every one that starts before the cut is known whole: the hold is as long as the longest.
        if let e = m.edits.first(where: { $0.start < cut && $0.end > cut }) { cut = e.start }
        // C32: judged on what is about to go out. The tail behind the cut may be the start of a value, and its characters
        // must not decide whether text before it reads as a whole token.
        if standIn, cut > 0 {
            let ahead = Data(m.text.prefix(ScrubNeedles.marked(cut, m.edits)))
            if escapedShape(ahead, view: ahead.count <= m.seen ? m.view : standInView(ahead)) { markedShape = true; return stop() }
        }
        // A shape is only matched whole: hold back an unfinished key block or the token the cut would split, up to
        // 1 MB. Measured at the cut, not the buffer's end (M1): even when a single chunk exceeds 1 MiB, inspect its
        // trailing 1 MiB window so a token straddling the chunk boundary is never emitted in halves (HIGH-09).
        if shapes, cut > 0 {
            let end = ScrubNeedles.marked(cut, m.edits), start = max(0, end - 1 << 20)
            let r = Shapes.safeCut(m.text[(m.text.startIndex + start)..<(m.text.startIndex + end)], held: start == 0 ? heldRun : 0)
            heldRun = r.run && start == 0 && end < 1 << 20 ? start + r.cut : 0
            cut = start + r.cut == end ? cut : ScrubNeedles.raw(start + r.cut, m.edits)
        }
        guard cut > 0 else { return (Data(), []) }
        heldRun = 0
        return redacted(take(cut, m))
    }

    /// Whether what is held finishes a value whose start went out already (RT-08, CLI).
    private func finishedAcross() -> Bool {
        guard !came.isEmpty, !pending.isEmpty else { return false }
        // As it came: a value that went out marked may be the start of a longer one, or hold the start of another.
        let both = came + pending.prefix(table.wrapEnd(pending))
        var hits: [ScrubNeedles.Hit] = []
        table.find(both, into: &hits)
        let m = table.mark(both, hits, whole: true)
        guard m == nil || m!.edits.contains(where: { $0.start < came.count && $0.end > came.count }) else { return false }
        markedValue = true
        return true
    }

    private func redacted(_ t: (Data, [ZeroRun])) -> (Data, [ZeroRun]) {
        guard shapes else { return t }
        var runs = t.1
        let r = Shapes.redact(t.0, standIn: standIn, zeros: &runs)
        if r != t.0 { markedShape = true }
        return (r, runs)
    }

    /// The held-back tail, at end of stream.
    public func finish() -> Data {
        var out = Data()
        finish { out.append($0) }
        return out
    }

    /// The same, handed over in pieces, as `feed(_:emit:)` does.
    public func finish(emit: (Data) -> Void) {
        lock.lock(); defer { lock.unlock() }
        let (out, runs) = finishLocked()
        Scrubber.write(out, runs, emit)
    }

    private func finishLocked() -> (Data, [ZeroRun]) {
        if stopped { return (Data(), []) }
        let view = standInView(pending)
        let flat = ScrubNeedles.flat([UInt8](pending))
        if privateKey(pending, view: view, flat: flat) { markedShape = true; return stop() }
        guard let m = look(whole: true, view: view, flat: flat), !finishedAcross() else { return stop() }
        if escapedShape(m.text, view: m.view) { markedShape = true; return stop() }
        // A private key cut off before its END line: what comes before it is marked as usual, the rest is the key's.
        if shapes, let begin = Shapes.openKeyBlockStart(m.text) {
            markedShape = true
            let (out, runs) = redacted(take(ScrubNeedles.raw(begin, m.edits), m))
            pending = Data(); zeros = []
            return (out + Shapes.compiled[0].0, runs)
        }
        return redacted(take(pending.count, m))
    }
}
