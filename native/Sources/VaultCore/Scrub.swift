import Foundation

/// Every form of every secret, built once and shared by any number of scrubbers (P4: the gate builds this once, not
/// twice per request). Needles are bucketed by their first two bytes, so one pass over a buffer finds every match (P3).
public final class ScrubNeedles: @unchecked Sendable {
    /// (bytes to find, replacement), longest first: an encoding that contains the raw value is replaced whole.
    let needles: [([UInt8], [UInt8])]
    /// Each value itself and its letters folded either way, for the decoded view; and the longest of them.
    let plain: [([UInt8], [UInt8])]
    /// Non-plain encoded forms (base64 standard/URL-safe whole, unpadded, 3-alignment cores, and hex >= 8 bytes)
    /// checked on decoded / CRLF-unwrapped views to close composed-encoding bypasses (RT-08).
    let encodedPlain: [[UInt8]]
    let encodedPresent: [Bool]
    let longestPlain: Int
    let hold: Int
    /// No needle spans a newline, so whole lines can go out at once: a long-running program's last line is not stuck.
    let lineSafe: Bool
    /// RT-08 (CLI): what a run scrubber keeps back: the longest form wrapped at one character a line with CRLF (3x),
    /// so an encoding split across lines is seen whole by the composed check before any of it goes out.
    let wrapHold: Int
    /// For each two-byte start, the needles that begin with it, in priority order; `present` answers "any?" quickly.
    let buckets: [UInt16: [Int]]
    let present: [Bool]

    public init(secrets: [(name: String, value: String)]) {
        var list: [([UInt8], [UInt8])] = []
        var raw: [([UInt8], [UInt8])] = []
        var encSeen = Set<[UInt8]>()
        var encList: [[UInt8]] = []
        for (name, value) in secrets where value.count >= 4 {
            let mark = Array("[secret \(name)]".utf8)
            for v in Set([value, value.lowercased(), value.uppercased()]) { raw.append((Array(v.utf8), mark)) }
            for form in Scrubber.byteForms(of: value) where form.count >= 2 { list.append(([UInt8](form), mark)) }
            for ef in Scrubber.encodedForms(of: value) where ef.count >= 6 {
                let b = Array(ef.utf8)
                if encSeen.insert(b).inserted { encList.append(b) }
            }
        }
        plain = raw.sorted { $0.0.count > $1.0.count }
        encodedPlain = encList.sorted { $0.count > $1.count }
        var ep = [Bool](repeating: false, count: 65536)
        for e in encodedPlain where e.count >= 2 { ep[Int(UInt16(e[0]) << 8 | UInt16(e[1]))] = true }
        encodedPresent = ep
        longestPlain = plain.first?.0.count ?? 0
        needles = list.enumerated().sorted { $0.element.0.count != $1.element.0.count ? $0.element.0.count > $1.element.0.count : $0.offset < $1.offset }.map(\.element)
        hold = max(0, (needles.map(\.0.count).max() ?? 1) - 1)
        lineSafe = !needles.contains { $0.0.contains(0x0A) }
        let longestForm = max(needles.first?.0.count ?? 0, encodedPlain.first?.count ?? 0, longestPlain)
        wrapHold = longestForm == 0 ? 0 : 3 * longestForm + 4
        var b: [UInt16: [Int]] = [:]
        var p = [Bool](repeating: false, count: 65536)
        for (i, n) in needles.enumerated() {
            let k = UInt16(n.0[0]) << 8 | UInt16(n.0[1])
            b[k, default: []].append(i); p[Int(k)] = true
        }
        buckets = b; present = p
        var pp = [Bool](repeating: false, count: 65536)
        for n in plain where n.0.count >= 2 { pp[Int(UInt16(n.0[0]) << 8 | UInt16(n.0[1]))] = true }
        plainPresent = pp
        var seen = Set<[UInt8]>(), f: [[UInt8]] = []
        for n in needles {
            let low = n.0.map { $0 >= 0x41 && $0 <= 0x5A ? $0 | 0x20 : $0 }
            if seen.insert(low).inserted { f.append(low) }
        }
        folded = f
        var fb: [UInt16: [Int]] = [:], fp = [Bool](repeating: false, count: 65536)
        for (i, n) in f.enumerated() { let k = UInt16(n[0]) << 8 | UInt16(n[1]); fb[k, default: []].append(i); fp[Int(k)] = true }
        foldedBuckets = fb; foldedPresent = fp
    }

    /// Every needle with its ASCII capitals folded, once, without duplicates: what `holdsSecretIgnoringCase` looks for.
    /// Folding them per call cost every response header the whole table again (F sweep, 2026-12-09).
    let folded: [[UInt8]]
    /// For each two-byte start, the folded needles that begin with it.
    let foldedBuckets: [UInt16: [Int]]
    let foldedPresent: [Bool]

    /// Whether a value stands in `text` in any of its forms, in any ASCII letter case.
    func holdsFolded(_ text: [UInt8]) -> Bool {
        guard text.count >= 2 else { return false }
        let hay = text.map { $0 >= 0x41 && $0 <= 0x5A ? $0 | 0x20 : $0 }
        return hay.withUnsafeBufferPointer { q in
            for i in 0..<(q.count - 1) {
                let k = UInt16(q[i]) << 8 | UInt16(q[i + 1])
                guard foldedPresent[Int(k)] else { continue }
                for n in foldedBuckets[k]! where folded[n].count <= q.count - i {
                    if folded[n].withUnsafeBufferPointer({ memcmp(q.baseAddress! + i, $0.baseAddress!, $0.count) == 0 }) { return true }
                }
            }
            return false
        }
    }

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
        for _ in 0..<8 {
            if holdsFolded(view) { return true }
            guard let next = ScrubNeedles.decodedView(view, maps: false)?.bytes else { return false }
            view = next
        }
        return true
    }

    /// For the decoded view: the two-byte starts of the raw values, so one pass says whether any could be there.
    let plainPresent: [Bool]

    /// Whether any raw value occurs in `v`: one pass over two-byte starts, a compare only where one matches.
    func holdsPlain(_ v: [UInt8]) -> Bool {
        guard v.count >= 2 else { return false }
        return v.withUnsafeBufferPointer { q in
            var k = UInt16(q[0])
            for i in 1..<q.count {
                k = k << 8 | UInt16(q[i])
                guard plainPresent[Int(k)] else { continue }
                let at = i - 1
                for n in plain where n.0.count <= q.count - at && n.0[0] == q[at] && n.0[1] == q[i] {
                    if n.0.withUnsafeBufferPointer({ memcmp(q.baseAddress! + at, $0.baseAddress!, n.0.count) == 0 }) { return true }
                }
            }
            return false
        }
    }

    /// Whether any base64/hex encoded form occurs in `v` (used on decoded or CRLF-unwrapped views).
    func holdsEncoded(_ v: [UInt8]) -> Bool {
        guard !encodedPlain.isEmpty, v.count >= 6 else { return false }
        return v.withUnsafeBufferPointer { q in
            var k = UInt16(q[0])
            for i in 1..<q.count {
                k = k << 8 | UInt16(q[i])
                guard encodedPresent[Int(k)] else { continue }
                let at = i - 1
                for n in encodedPlain where n.count <= q.count - at && n[0] == q[at] && n[1] == q[i] {
                    if n.withUnsafeBufferPointer({ memcmp(q.baseAddress! + at, $0.baseAddress!, n.count) == 0 }) { return true }
                }
            }
            return false
        }
    }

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

    /// RT-08 (CLI): whether `seg` (the stream's tail from some position) could be the start of a value in any form once
    /// more bytes arrive: its decoded, line-break-free view is a proper prefix of a needle, a raw value or an encoded form.
    func couldStartMatch(_ seg: [UInt8]) -> Bool {
        var v = seg
        if ScrubNeedles.mayEscape(Data(v)), let d = ScrubNeedles.decodedView(v, maps: false)?.bytes { v = d }
        if let f = ScrubNeedles.stripMIMEBreaks(v) { v = f }
        guard let first = v.first else { return false }
        func starts(_ n: [UInt8]) -> Bool { n.count > v.count && n[0] == first && n.starts(with: v) }
        for n in needles where starts(n.0) { return true }
        for n in plain where starts(n.0) { return true }
        for n in encodedPlain where starts(n) { return true }
        return false
    }

    /// Checks for composed encodings (JSON-escaped `\/`, URL-encoded `%2B`/`%2F`/`%3D`, or MIME `\r\n`-wrapped base64/hex).
    func holdsComposedEncoded(_ d: Data, decodedView dv: [UInt8]?) -> Bool {
        guard !encodedPlain.isEmpty else { return false }
        if let dv {
            if holdsEncoded(dv) { return true }
            if let flat = ScrubNeedles.stripMIMEBreaks(dv), holdsEncoded(flat) { return true }
        }
        if d.contains(0x0A) || d.contains(0x0D) || d.contains(0x5C) {
            if let flat = ScrubNeedles.stripMIMEBreaks([UInt8](d)), holdsEncoded(flat) { return true }
        }
        return false
    }

    /// Every needle replaced, with the result the old one-needle-at-a-time loop gave: needles in priority order, each
    /// left to right, an occurrence skipped when it overlaps one already taken.
    /// `from`: where a new match can start. A needle is at most hold + 1 bytes, so one that starts more than `hold`
    /// bytes before the newest chunk lies wholly in text an earlier call already scanned.
    func replace(_ d: Data, from: Int = 0) -> Data? {
        let n = d.count
        guard n >= 2, !needles.isEmpty, from < n - 1 else { return nil }
        var hits: [(prio: Int, start: Int)] = []
        d.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let p = raw.bindMemory(to: UInt8.self)
            for i in from..<(n - 1) {
                let k = Int(p[i]) << 8 | Int(p[i + 1])
                guard present[k], let list = buckets[UInt16(k)] else { continue }
                for idx in list {
                    let nb = needles[idx].0
                    guard i + nb.count <= n else { continue }
                    if nb.withUnsafeBufferPointer({ memcmp(p.baseAddress! + i, $0.baseAddress!, nb.count) }) == 0 { hits.append((idx, i)) }
                }
            }
        }
        guard !hits.isEmpty else { return nil }
        hits.sort { $0.prio != $1.prio ? $0.prio < $1.prio : $0.start < $1.start }
        var covered = [Bool](repeating: false, count: n)
        var taken: [(start: Int, prio: Int)] = []
        for h in hits {
            let len = needles[h.prio].0.count
            if covered[h.start..<(h.start + len)].contains(true) { continue }
            for j in h.start..<(h.start + len) { covered[j] = true }
            taken.append((h.start, h.prio))
        }
        taken.sort { $0.start < $1.start }
        var out = Data(capacity: n)
        var at = 0
        d.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            for t in taken {
                out.append(contentsOf: raw[at..<t.start])
                out.append(contentsOf: needles[t.prio].1)
                at = t.start + needles[t.prio].0.count
            }
            out.append(contentsOf: raw[at..<n])
        }
        return out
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
    static func decodeEntities(_ b: [UInt8], maps: Bool = true) -> (bytes: [UInt8], from: [Int], to: [Int])? {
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
                } else if body.count <= 8, let n = ScrubNeedles.namedEntities[body.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 32 : $0 }] { cp = UInt32(n) }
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
                if h.count == 4, let u = Unicode.Scalar(h.reduce(0) { $0 << 4 | $1 }) {
                    for byte in String(Character(u)).utf8 { out.append(byte); if maps { from.append(i); to.append(i + 6) } }
                    i += 6; any = true; continue
                }
            }
            // A plain backslash escape (\\/, \\_, \\\\) reads as the character after it.
            if b[i] == 0x5C, i + 1 < b.count {
                if b[i + 1] != 0 { out.append(b[i + 1]); if maps { from.append(i); to.append(i + 2) } }
                i += 2; any = true; continue
            }
            if b[i] == 0x25, i + 2 < b.count, let hi = hexValue(b[i + 1]), let lo = hexValue(b[i + 2]) {
                // A second round: %25XX reads as %XX, then as the byte.
                var n = UInt8(hi << 4 | lo), end = i + 3
                if n == 0x25, i + 4 < b.count, let h2 = hexValue(b[i + 3]), let l2 = hexValue(b[i + 4]) { n = UInt8(h2 << 4 | l2); end = i + 5 }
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

    /// SPEC 7.5: the decoded view, two rounds (`&amp;#97;` and `&#38;#x61;` read as `a`), each byte mapped back to the
    /// original bytes it came from. nil when nothing decodes.
    static func decodedView(_ b: [UInt8], maps: Bool = true) -> (bytes: [UInt8], from: [Int], to: [Int])? {
        guard let one = decodeEntities(b, maps: maps) else { return nil }
        guard let two = decodeEntities(one.bytes, maps: maps) else { return one }
        return maps ? (two.bytes, two.from.map { one.from[$0] }, two.to.map { one.to[$0 - 1] }) : (two.bytes, [], [])
    }

    /// Review finding (3): a value written with HTML entities, padded or only partly encoded, matched in the decoded
    /// text and replaced in the original. The fixed forms cannot cover every mix of encoded characters.
    func replaceDecoded(_ d: Data) -> Data? {
        let b = [UInt8](d)
        // Bytes only first: the maps back to the original are built only when a value is there to replace.
        guard !plain.isEmpty, let quick = ScrubNeedles.decodedView(b, maps: false)?.bytes,
              holdsPlain(quick),
              let (dec, from, to) = ScrubNeedles.decodedView(b) else { return nil }
        var taken: [(start: Int, end: Int, mark: [UInt8])] = []
        var covered = [Bool](repeating: false, count: dec.count)
        for (needle, mark) in plain {
            var i = 0
            while i + needle.count <= dec.count {
                if dec[i] == needle[0], !covered[i], dec[i..<(i + needle.count)].elementsEqual(needle),
                   !covered[i..<(i + needle.count)].contains(true) {
                    for j in i..<(i + needle.count) { covered[j] = true }
                    taken.append((from[i], to[i + needle.count - 1], mark))
                    i += needle.count
                } else { i += 1 }
            }
        }
        guard !taken.isEmpty else { return nil }
        taken.sort { $0.start < $1.start }
        var out = Data(capacity: b.count), at = 0
        for t in taken where t.start >= at {
            out.append(contentsOf: b[at..<t.start]); out.append(contentsOf: t.mark); at = t.end
        }
        out.append(contentsOf: b[at...])
        return out
    }

    /// SPEC 7.5: when a 1 MiB tail must go out anyway, whether 8 characters of a value come in a row in what a reader
    /// would see. The stream is then cut instead.
    func runsOfAValue(_ d: Data, after sent: [UInt8]) -> Bool {
        let b = [UInt8](d), view = sent + (ScrubNeedles.decodedView(b, maps: false)?.bytes ?? b)
        for (needle, _) in plain where needle.count >= 8 {
            for k in 0...(needle.count - 8) {
                let w = needle[k..<(k + 8)]
                if view.count >= 8, (0...(view.count - 8)).contains(where: { view[$0] == w.first! && view[$0..<($0 + 8)].elementsEqual(w) }) { return true }
            }
        }
        return false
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

    /// Review finding (5): where a cut may fall so the held tail still holds twice the longest value in decoded
    /// characters (an entity counts as one), up to 1 MB. Without entities in the tail this is the plain hold.
    func decodedCut(_ d: Data, at cut: Int) -> Int {
        // No escape or NUL behind the cut: the raw hold reads as itself, so it already holds enough.
        guard longestPlain > 0, ScrubNeedles.mayEscape(d), cut >= d.count || ScrubNeedles.mayEscape(d[(d.startIndex + max(0, cut))...]) else { return cut }
        let b = [UInt8](d)
        let entityChar = { (c: UInt8) in c == 0x23 || (c >= 0x30 && c <= 0x39) || ((c | 0x20) >= 0x61 && (c | 0x20) <= 0x7A) }
        // An entity not finished yet at the end counts as one character, and the cut never falls inside it.
        var end = b.count, tail = 0
        if let amp = b.lastIndex(of: 0x26), b[(amp + 1)...].allSatisfy(entityChar) { end = amp; tail = 1 }
        let need = 2 * longestPlain - tail
        // Only the last stretch matters: decode a window that holds the needed characters with room to spare (an
        // escape is at most 32 bytes over two rounds), and the whole text only when NULs spread them wider.
        func charStarts(from lo: Int) -> [Int] {
            var out: [Int] = []
            if let (_, from, _) = ScrubNeedles.decodedView(Array(b[lo..<end])) {
                for f in from where out.last != f { out.append(lo + f) }
            } else { out = Array(lo..<end) }
            return out
        }
        var starts = charStarts(from: max(0, end - 32 * (need + 16)))
        if starts.count <= need + 8, end > 32 * (need + 16) { starts = charStarts(from: 0) }
        // NULs ahead of the first character the reader sees may go out.
        let at = need <= 0 ? end : (starts.count > need ? starts[starts.count - need] : (starts.first ?? end))
        return min(cut, max(at, b.count - (1 << 20)))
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
    private var sent: [UInt8] = []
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
    private func privateKey(_ d: Data, view v: [UInt8]?) -> Bool {
        guard standIn else { return false }
        if Shapes.holdsPrivateKeyHeader(d) { return true }
        if (d.contains(0x0A) || d.contains(0x0D)), Shapes.holdsPrivateKeyHeader(Data([UInt8](d).filter { $0 != 0x0A && $0 != 0x0D })) { return true }
        guard let v else { return false }
        if Shapes.holdsPrivateKeyHeader(Data(v)) { return true }
        if let flat = ScrubNeedles.stripMIMEBreaks(v), Shapes.holdsPrivateKeyHeader(Data(flat)) { return true }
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
    static func encodedForms(of v: String) -> Set<String> {
        let raw = Data(v.utf8)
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
        var j = v
        for _ in 0..<2 {
            j = Scrubber.jsonEscaped(j)
            out.insert(j); out.insert(j.replacingOccurrences(of: "\\/", with: "/"))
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

    static func jsonEscaped(_ s: String) -> String {
        var out = ""
        for u in s.unicodeScalars {
            switch u {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "/": out += "\\/"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case _ where u.value < 0x20: out += String(format: "\\u%04x", u.value)
            default: out.unicodeScalars.append(u)
            }
        }
        return out
    }

    /// Feed a chunk; returns what is safe to emit now.
    public func feed(_ chunk: Data) -> Data {
        lock.lock(); defer { lock.unlock() }
        return feedLocked(chunk)
    }

    /// RT-08 (CLI): what can go out while the program is quiet (call it on a short timer, 250 ms): the held tail up to the
    /// first position that could still start a value in any form, wrapped or escaped. Bytes that might be the start of
    /// one stay held until more arrive or the stream ends, so latency is bounded without releasing half an encoding.
    public func flushIdle() -> Data {
        lock.lock(); defer { lock.unlock() }
        guard !stopped, !shapes else { return Data() }
        var first = Data()
        if pending.count > checked { nextAt = 0; first = feedLocked(Data()) }
        guard !stopped, !pending.isEmpty else { return first }
        let p = [UInt8](pending)
        let window = max(table.wrapHold, hold + 1)
        var r = p.count
        for i in max(0, p.count - window)..<p.count {
            // Never split an escape (`%XX`, `\uXXXX`, an entity): one split there reads as other characters on both sides.
            if (p[i] == 0x25 || p[i] == 0x5C || p[i] == 0x26), i >= p.count - 16 { r = i; break }
            // A line break never starts a value; the text after it is judged at its own position.
            if p[i] == 0x0A || p[i] == 0x0D { continue }
            if table.couldStartMatch(Array(p[i...])) { r = i; break }
        }
        guard r > 0 else { return first }
        let out = Data(p[0..<r])
        pending = Data(p[r...])
        (heldRun, checked, nextAt) = (0, pending.count, 0)
        if ScrubNeedles.mayEscape(out) {
            let o = [UInt8](out)
            sent = Array((sent + (ScrubNeedles.decodedView(o, maps: false)?.bytes ?? o)).suffix(64))
        } else { sent = Array((sent + out.suffix(64)).suffix(64)) }
        return first + out
    }

    /// SPEC 7.5: a long text that has to be held is looked at again only when it has grown by an eighth. So the work stays
    /// in proportion to its length, however small the pieces are in which it comes.
    private func feedLocked(_ chunk: Data) -> Data {
        if !stopped, pending.count + chunk.count < nextAt { pending.append(chunk); return Data() }
        let out = pass(chunk)
        checked = pending.count
        nextAt = checked > 2 * max(hold, table.wrapHold, 512) ? checked + checked / 8 : 0
        return out
    }

    private func pass(_ chunk: Data) -> Data {
        // NULs ahead of the first character a reader sees go out as they are (SPEC 7.5): a sparse file or a disk image
        // is mostly NUL, and nothing in it can start a value.
        if !stopped, pending.isEmpty, ScrubNeedles.allNUL(chunk) { return chunk }
        let from = max(0, checked - hold)
        pending.append(chunk)
        // SPEC 7.5: a numeric entity padded with 32 or more zeros cuts the stream where it stands. Nothing writes HTML that way but an
        // upstream spreading a value past every hold; none of what is held goes out.
        if !stopped, ScrubNeedles.collapseZeros(pending) != nil { stopped = true; pending = Data(); return Data() }
        var view = stopped ? nil : standInView(pending)
        if !stopped, privateKey(pending, view: view) { stopped = true; markedShape = true; pending = Data(); return Data() }
        if let r = table.replace(pending, from: min(from, pending.count)) { pending = r; markedValue = true; heldRun = 0; view = standInView(pending) }
        if let r = table.replaceDecoded(pending) {
            if withholdDecoded { stopped = true; markedValue = true; pending = Data(); return Data() }
            pending = r; markedValue = true; heldRun = 0; view = standInView(pending)
        }
        if !stopped {
            let dv = view ?? (ScrubNeedles.mayEscape(pending) ? ScrubNeedles.decodedView([UInt8](pending), maps: false)?.bytes : nil)
            if table.holdsComposedEncoded(pending, decodedView: dv) {
                stopped = true; markedValue = true; pending = Data(); return Data()
            }
        }
        if !stopped, escapedShape(pending, view: view) { stopped = true; markedShape = true; pending = Data(); return Data() }
        let lineEnd = (!standIn && lineSafe) ? pending.lastIndex(of: 0x0A).map { $0 - pending.startIndex + 1 } ?? 0 : 0
        var cut = max(pending.count - hold, lineEnd)
        cut = max(table.decodedCut(pending, at: cut), lineEnd)
        // RT-08 (CLI): a run scrubber keeps `wrapHold` bytes back, whole lines included, so a value encoded and wrapped
        // across lines is still whole in `pending` when the composed check runs. `flushIdle` releases what cannot start one.
        if !standIn, table.wrapHold > 0 {
            cut = min(cut, max(0, pending.count - table.wrapHold))
            // Finished lines still go out at once when nothing in them could start a value in any form: only the lines
            // from the first such position on are held for the wrapped check.
            if lineEnd > cut, !stopped {
                let p = [UInt8](pending)
                var first = lineEnd
                for i in cut..<lineEnd where p[i] != 0x0A && p[i] != 0x0D {
                    if p[i] == 0x25 || p[i] == 0x5C || p[i] == 0x26 || table.couldStartMatch(Array(p[i...])) { first = i; break }
                }
                if let nl = p[cut..<first].lastIndex(of: 0x0A) { cut = nl + 1 }
            }
        }
        if stopped { pending = Data(); return Data() }
        // Never cut inside an escape: one split there reads as other characters on both sides. Padding is collapsed,
        // so an entity, %XX, %25XX or \\uXXXX is at most 16 bytes.
        if cut > 0, cut < pending.count, pending.startIndex == 0 {
            let p = pending
            for k in stride(from: cut - 1, through: max(0, cut - 16), by: -1) where p[k] == 0x26 || p[k] == 0x25 || p[k] == 0x5C {
                let tail = p[k..<min(p.count, k + 17)]
                let end: Int? = p[k] == 0x26 ? tail.firstIndex(of: 0x3B).map { $0 + 1 } : k + (p[k] == 0x5C ? 6 : (k + 2 < p.count && p[k + 1] == 0x32 && p[k + 2] == 0x35 ? 5 : 3))
                if let end, end > cut { cut = k }
                break
            }
        }
        if pending.count - cut >= 1 << 20, table.runsOfAValue(pending, after: sent) { stopped = true; pending = Data(); return Data() }
        // A shape is only matched whole: hold back an unfinished key block or the token the cut would split, up to
        // 1 MB. Measured at the cut, not the buffer's end (M1): even when a single chunk exceeds 1 MiB, inspect its
        // trailing 1 MiB window so a token straddling the chunk boundary is never emitted in halves (HIGH-09).
        if shapes, cut > 0 {
            let win = min(cut, 1 << 20)
            let start = cut - win
            let slice = pending[(pending.startIndex + start)..<(pending.startIndex + cut)]
            let r = Shapes.safeCut(slice, held: start == 0 ? heldRun : 0)
            let nextCut = start + r.cut
            heldRun = (r.run && start == 0 && cut < (1 << 20)) ? nextCut : 0
            cut = nextCut
        }
        guard cut > 0 else { return Data() }
        heldRun = 0
        let out = Data(pending.prefix(cut))
        pending = Data(pending.suffix(from: pending.startIndex + cut))
        // What a reader saw of the last bytes out, so a run of a value across the cut is still seen (SPEC 7.5).
        if ScrubNeedles.mayEscape(out) {
            let o = [UInt8](out)
            sent = Array((sent + (ScrubNeedles.decodedView(o, maps: false)?.bytes ?? o)).suffix(64))
        } else { sent = Array((sent + out.suffix(64)).suffix(64)) }
        return redacted(out)
    }

    private func redacted(_ d: Data) -> Data {
        guard shapes else { return d }
        let r = Shapes.redact(d, standIn: standIn)
        if r != d { markedShape = true }
        return r
    }

    /// The held-back tail, at end of stream.
    public func finish() -> Data {
        lock.lock(); defer { lock.unlock() }
        if stopped { return Data() }
        if privateKey(pending, view: standInView(pending)) { stopped = true; markedShape = true; pending = Data(); return Data() }
        replaceAll()
        if let r = table.replaceDecoded(pending) {
            if withholdDecoded { stopped = true; markedValue = true; pending = Data(); return Data() }
            pending = r; markedValue = true
        }
        let finView = standInView(pending) ?? (ScrubNeedles.mayEscape(pending) ? ScrubNeedles.decodedView([UInt8](pending), maps: false)?.bytes : nil)
        if table.holdsComposedEncoded(pending, decodedView: finView) {
            stopped = true; markedValue = true; pending = Data(); return Data()
        }
        if escapedShape(pending, view: standInView(pending)) { stopped = true; markedShape = true; pending = Data(); return Data() }
        defer { pending = Data() }
        // A private key cut off before its END line: what comes before it is marked as usual, the rest is the key's.
        if shapes, let begin = Shapes.openKeyBlockStart(pending) {
            markedShape = true
            return redacted(pending.prefix(begin)) + Shapes.compiled[0].0
        }
        return redacted(pending)
    }

    private func replaceAll() {
        if let r = table.replace(pending) { pending = r; markedValue = true }
    }
}
