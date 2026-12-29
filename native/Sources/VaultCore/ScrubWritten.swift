import Foundation

/// Strings looked for in every way `EscapeReader` reads the text, all at once: one bit for each byte of each string
/// (Shift-And), moved along every reading whatever matches. So the work follows the text and the length of the strings,
/// never how much of one a caller guessed right (SPEC 7.5, C65).
final class BitTable: @unchecked Sendable {
    let words: Int
    /// No string goes from one word into the next: 8 bytes or a few more each, as many to a word as fit.
    let apart: Bool
    fileprivate let mask: UnsafeMutablePointer<UInt64>, starts: UnsafeMutablePointer<UInt64>, ends: UnsafeMutablePointer<UInt64>, breaks: UnsafeMutablePointer<UInt64>
    fileprivate private(set) var whichEnds: [Int: Int] = [:]

    /// `encoded`: which strings are encodings of values, so line breaks inside them are dropped too.
    init(_ list: [(bytes: ArraySlice<UInt8>, encoded: Bool)], apart: Bool = false) {
        self.apart = apart
        var places: [Int] = [], at = 0
        for s in list {
            if apart, (at & 63) + s.bytes.count > 64 { at = (at | 63) + 1 }
            places.append(at); at += s.bytes.count
        }
        // Whole groups of four words, which `move` takes at once.
        let W = max(1, apart ? (at + 255) / 256 * 4 : (at + 63) / 64)
        words = W
        func zeros(_ n: Int) -> UnsafeMutablePointer<UInt64> { let p = UnsafeMutablePointer<UInt64>.allocate(capacity: n); p.initialize(repeating: 0, count: n); return p }
        (mask, starts, ends, breaks) = (zeros(256 * W), zeros(W), zeros(W), zeros(W))
        for (k, s) in list.enumerated() where !s.bytes.isEmpty {
            var at = places[k]
            starts[at >> 6] |= 1 << UInt64(at & 63)
            for c in s.bytes {
                mask[Int(c) * W + (at >> 6)] |= 1 << UInt64(at & 63)
                if s.encoded { breaks[at >> 6] |= 1 << UInt64(at & 63) }
                at += 1
            }
            ends[(at - 1) >> 6] |= 1 << UInt64((at - 1) & 63)
            whichEnds[at - 1] = k
        }
    }

    deinit { mask.deallocate(); starts.deallocate(); ends.deallocate(); breaks.deallocate() }
}

/// The bits of a `BitTable` on their way through one text.
final class BitTrack {
    private let t: BitTable, reader: EscapeReader
    private static let rows = 64
    private let ring: UnsafeMutablePointer<UInt64>, tmp: UnsafeMutablePointer<UInt64>
    private var far: [Int: [UInt64]] = [:], readings: [EscapeReader.Reading] = [], high = 0
    /// What ended so far: which string, and where. `opens`: with the letter of an escape, which ends no whole string.
    private(set) var hits: [(which: Int, end: Int, opens: Bool)] = []

    init(_ t: BitTable, _ reader: EscapeReader) {
        (self.t, self.reader) = (t, reader)
        ring = .allocate(capacity: BitTrack.rows * t.words); ring.initialize(repeating: 0, count: BitTrack.rows * t.words)
        tmp = .allocate(capacity: t.words); tmp.initialize(repeating: 0, count: t.words)
    }

    deinit { ring.deallocate(); tmp.deallocate() }

    func dropHits() { hits.removeAll(keepingCapacity: true) }

    /// Forgets what was read before `i`, the next place in turn: reading goes on somewhere else.
    func clear(at i: Int) {
        far = [:]
        for k in stride(from: i, through: min(high, i + BitTrack.rows - 1), by: 1) { row(k).update(repeating: 0, count: t.words) }
    }

    private func row(_ i: Int) -> UnsafeMutablePointer<UInt64> { ring + (i % BitTrack.rows) * t.words }

    /// The bits at `from`, moved over the byte `c`, added to those at `to`; what ends there is reported.
    private func move(_ from: UnsafeMutablePointer<UInt64>, _ c: Int, _ to: UnsafeMutablePointer<UInt64>, end: Int, opens: Bool = false) {
        let W = t.words, m = t.mask + c * W, s = t.starts, e = t.ends
        var done: UInt64 = 0, w = 0
        if t.apart {
            var all = SIMD4<UInt64>.zero
            while w < W {
                func four(_ p: UnsafeMutablePointer<UInt64>) -> SIMD4<UInt64> { UnsafeRawPointer(p + w).loadUnaligned(as: SIMD4<UInt64>.self) }
                let v = (four(from) &<< 1 | four(s)) & four(m)
                all |= v & four(e)
                UnsafeMutableRawPointer(to + w).storeBytes(of: four(to) | v, as: SIMD4<UInt64>.self)
                w += 4
            }
            done = all[0] | all[1] | all[2] | all[3]
        } else {
            var carry: UInt64 = 0
            while w < W {
                let f = from[w], v = (f << 1 | carry | s[w]) & m[w]
                carry = f >> 63
                done |= v & e[w]
                to[w] |= v
                w += 1
            }
        }
        guard done != 0 else { return }
        var carry: UInt64 = 0
        for w in 0..<W {
            var v = (from[w] << 1 | carry | s[w]) & m[w] & e[w]
            carry = t.apart ? 0 : from[w] >> 63
            while v != 0 { hits.append((t.whichEnds[w * 64 + v.trailingZeroBitCount]!, end, opens)); v &= v - 1 }
        }
    }

    /// The bits at `from` as they are, for a NUL, or only those inside an encoding, for a line break.
    private func keep(_ from: UnsafeMutablePointer<UInt64>, _ to: UnsafeMutablePointer<UInt64>, all: Bool) {
        var w = 0
        while w < t.words { to[w] |= all ? from[w] : from[w] & t.breaks[w]; w += 1 }
    }

    /// Everything that can be read at `i`, whose bits are complete once every place before it was read. Answers where the
    /// longest of the readings ends.
    func read(_ i: Int) -> Int {
        let W = t.words, c = reader.p[i], here = row(i)
        var last = i + 1
        if !far.isEmpty, let f = far.removeValue(forKey: i) { for w in 0..<W { here[w] |= f[w] } }
        if !EscapeReader.opens[Int(c)] {
            let to = row(i + 1)
            if c == 0 { keep(here, to, all: true) } else {
                move(here, Int(c), to, end: i + 1)
                if c == 0x0A || c == 0x0D { keep(here, to, all: false) }
            }
        } else {
            reader.readings(i, into: &readings)
            for k in 0..<readings.count {
                let r = readings[k]
                last = max(last, r.end)
                if r.end - i < BitTrack.rows { take(r, i, here, row(r.end)); continue }
                var other = far.removeValue(forKey: r.end) ?? [UInt64](repeating: 0, count: W)
                other.withUnsafeMutableBufferPointer { take(r, i, here, $0.baseAddress!) }
                far[r.end] = other
            }
        }
        high = max(high, last)
        here.update(repeating: 0, count: W)
        return last
    }

    private func take(_ r: EscapeReader.Reading, _ i: Int, _ here: UnsafeMutablePointer<UInt64>, _ to: UnsafeMutablePointer<UInt64>) {
        let W = t.words
        if r.count == 1 {
            if r.bytes == 0 { keep(here, to, all: true); return }
            move(here, Int(r.bytes), to, end: r.end, opens: r.opens)
            if reader.lineBreak(i, r) { keep(here, to, all: false) }
            return
        }
        // A character of several bytes: no string ends inside one.
        tmp.update(from: here, count: W)
        for k in 0..<(r.count - 1) {
            let m = t.mask + Int(UInt8(truncatingIfNeeded: r.bytes >> (8 * UInt32(k)))) * W
            var carry: UInt64 = 0
            for w in 0..<W { let f = tmp[w]; tmp[w] = (f << 1 | carry | t.starts[w]) & m[w]; carry = t.apart ? 0 : f >> 63 }
        }
        move(tmp, Int(UInt8(truncatingIfNeeded: r.bytes >> (8 * UInt32(r.count - 1)))), to, end: r.end)
    }
}

/// Values, and their encodings, looked for in every way the text can be read. First the first 8 bytes of all of them, near
/// an escape with `BitTrack` and elsewhere by their hash. Then, only where those stand, the whole of it, over as much text
/// as it can take whatever is there. So the time can tell that 8 characters are right, and nothing about those after them.
/// Nobody finds 8 characters of a random key by trying. Of a password made of words somebody might, so there the first look
/// takes 32 characters, which is nearly always the whole of it (`ScrubNeedles.guessable`).
struct WrittenFinder {
    let list: [[UInt8]]
    /// The first bytes, 8 or a few more so that no character is cut in two, and which strings start with them.
    private var heads: [(bytes: ArraySlice<UInt8>, encoded: Bool, which: [Int])] = []
    private let table: BitTable, plainHeads: FormFinder
    private let encodedFrom: Int
    private static let head = 8
    private let longestHead: Int

    /// The strings of `encoded` are encodings of values: line breaks inside them are dropped too. `guessable` answers for
    /// each string of both lists whether its value could be found by trying.
    init(plain: [[UInt8]], encoded: [[UInt8]], guessable: [Bool]) {
        list = plain + encoded
        encodedFrom = plain.count
        var at: [[UInt8]: Int] = [:]
        for (i, n) in list.enumerated() {
            // 32 characters are 64 in hex, all that fits in one word of the table.
            var k = min(n.count, !guessable[i] ? WrittenFinder.head : i < plain.count ? 32 : 64)
            while k < n.count, n[k] & 0xC0 == 0x80 { k += 1 }
            let key = [i < plain.count ? 0 : 1] + n.prefix(k)
            if let h = at[key] { heads[h].which.append(i) } else { at[key] = heads.count; heads.append((n.prefix(k), i >= plain.count, [i])) }
        }
        table = BitTable(heads.map { ($0.bytes, $0.encoded) }, apart: true)
        plainHeads = FormFinder(heads.map { Array($0.bytes) })
        longestHead = heads.map(\.bytes.count).max() ?? 0
    }

    /// Every string read whole in `reader`'s text: which one, and where it ends. One that stands there with no escape in
    /// its first characters and is no longer than those is left out: `FormFinder` finds it.
    func find(_ reader: EscapeReader) -> [(which: Int, end: Int)] {
        let p = reader.p, n = p.count
        guard !list.isEmpty, n > 1 else { return [] }
        var from: [Int: [Int]] = [:], out: [(which: Int, end: Int)] = []
        func note(_ h: Int, _ at: Int) {
            for w in heads[h].which where list[w].count > heads[h].bytes.count && from[w]?.last != at { from[w, default: []].append(at) }
        }
        plainHeads.each(UnsafeRawBufferPointer(p)) { note($0, $1); return true }
        // The places a head can have come from: as many as its escapes can take, NULs not counted.
        let span = longestHead * WrittenFinder.widest
        var recent = [Int](repeating: 0, count: span), seen = 0, free = 0
        let track = BitTrack(table, reader)
        var i = 0, next = -1, busyTo = 0
        while i < n {
            if i >= busyTo {
                if next < i {
                    next = i
                    while next < n, !WrittenFinder.stops[Int(p[next])] { next += 1 }
                }
                if next >= n { break }
                if next - i >= longestHead { track.clear(at: i); i = next - longestHead + 1; seen = 0 }
                busyTo = next + 1
            }
            free = max(free, Int(reader.afterNUL[i]))
            if i >= free || seen == 0 { recent[seen % span] = i; seen += 1 }
            let end = track.read(i)
            if WrittenFinder.stops[Int(p[i])] { busyTo = max(busyTo, end + longestHead) }
            if !track.hits.isEmpty {
                for h in track.hits {
                    for w in heads[h.which].which where !h.opens && list[w].count == heads[h.which].bytes.count { out.append((w, h.end)) }
                    note(h.which, seen <= span ? recent[0] : recent[seen % span])
                }
                track.dropHits()
            }
            i += 1
        }
        for w in from.keys.sorted() {
            let track = BitTrack(BitTable([(list[w][...], w >= encodedFrom)]), reader)
            var left = 0, i = 0, free = 0
            func go(to end: Int) {
                while i < end, left > 0 {
                    free = max(free, Int(reader.afterNUL[i]))
                    if i >= free { left -= 1 }
                    _ = track.read(i)
                    i += 1
                }
            }
            for at in from[w]!.sorted() {
                go(to: at)
                if i < at { track.clear(at: i); i = at }
                left = list[w].count * WrittenFinder.widest + span
            }
            go(to: n)
            out += track.hits.filter { !$0.opens }.map { (w, $0.end) }
        }
        return out
    }

    /// The most bytes one character takes, NULs not counted: the longest escape, its first character escaped too.
    private static let widest = 2 * ScrubNeedles.longestEscape
    /// What `BitTrack` reads in another way than as the byte it is.
    private static let stops: [Bool] = { var t = EscapeReader.opens; t[0] = true; t[0x0A] = true; t[0x0D] = true; return t }()
}

extension ScrubNeedles {
    /// Whether somebody might find `v` by trying: it is short, or its characters don't change between capitals, small letters,
    /// digits and the rest as often as in a random key (about half of the time or more).
    static func guessable(_ v: [UInt8]) -> Bool {
        func kind(_ c: UInt8) -> Int { c >= 0x30 && c <= 0x39 ? 0 : c >= 0x41 && c <= 0x5A ? 1 : c >= 0x61 && c <= 0x7A ? 2 : 3 }
        guard v.count >= 20 else { return true }
        return 10 * zip(v, v.dropFirst()).count { kind($0) != kind($1) } < 3 * v.count
    }

    /// A value, or an encoding of one (`encoded`), and where it stands.
    struct Found { var start: Int; var end: Int; var owner: Int32; var mark: [UInt8]; var encoded = false }

    /// Every value, and every hex and base64 of one, that `b` holds when it is read from each place on.
    func readWritten(_ b: [UInt8]) -> [Found] {
        guard !written.list.isEmpty, ScrubNeedles.mayEscape(b) else { return [] }
        return b.withUnsafeBufferPointer { p in
            let reader = EscapeReader(p)
            var out: [Found] = []
            for h in written.find(reader) {
                let n = written.list[h.which], encoded = h.which >= plain.count
                var s = h.end - 1
                while s >= 0, !reader.reads(n, from: s, to: h.end, breaks: encoded) { s -= 1 }
                guard s >= 0 else { continue }
                // The first character may be an escape that starts a little earlier.
                for q in stride(from: s - 1, through: max(0, s - ScrubNeedles.longestEscape), by: -1) where EscapeReader.opens[Int(p[q])] && reader.reads(n, from: q, to: h.end, breaks: encoded) { s = q }
                out.append(encoded ? Found(start: s, end: h.end, owner: encodedOwner[h.which - plain.count], mark: [], encoded: true)
                    : Found(start: s, end: h.end, owner: plainOwner[h.which], mark: plain[h.which].1))
            }
            return out
        }
    }
}
