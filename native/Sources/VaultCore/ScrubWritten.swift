import Foundation

/// Strings looked for in every way `EscapeReader` reads the text, all at once: one bit for each byte of each string
/// (Shift-And), moved along every reading whatever matches. So the work follows the text and the length of the strings,
/// never how much of one a caller guessed right (SPEC 7.5, C65).
struct BitTable {
    let words: Int
    fileprivate var mask: [UInt64], starts: [UInt64], ends: [UInt64], breaks: [UInt64], whichEnds: [Int: Int] = [:]

    /// `encoded`: which strings are encodings of values, so line breaks inside them are dropped too.
    init(_ list: [(bytes: ArraySlice<UInt8>, encoded: Bool)]) {
        let W = max(1, (list.reduce(0) { $0 + $1.bytes.count } + 63) / 64)
        words = W
        mask = [UInt64](repeating: 0, count: 256 * W)
        starts = [UInt64](repeating: 0, count: W)
        ends = starts; breaks = starts
        var at = 0
        for (k, s) in list.enumerated() where !s.bytes.isEmpty {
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
}

/// The bits of a `BitTable` on their way through one text.
final class BitTrack {
    private let t: BitTable
    private static let rows = 64
    private var ring: [UInt64], far: [Int: [UInt64]] = [:], tmp: [UInt64], readings: [EscapeReader.Reading] = []
    /// What ended so far: which string, and where.
    var hits: [(which: Int, end: Int)] = []

    init(_ t: BitTable) {
        self.t = t
        ring = [UInt64](repeating: 0, count: BitTrack.rows * t.words)
        tmp = [UInt64](repeating: 0, count: t.words)
    }

    func clear() {
        far = [:]
        ring = [UInt64](repeating: 0, count: ring.count)
    }

    /// The bits at `from`, moved over the byte `c`, added to those at `to`; what ends there is reported.
    private func move(_ from: UnsafePointer<UInt64>, _ c: Int, _ to: UnsafeMutablePointer<UInt64>, end: Int) {
        var carry: UInt64 = 0, done: UInt64 = 0, w = 0
        let W = t.words, row = c * W
        t.mask.withUnsafeBufferPointer { m in t.starts.withUnsafeBufferPointer { s in t.ends.withUnsafeBufferPointer { e in
            while w < W {
                let f = from[w], v = (f << 1 | carry | s[w]) & m[row + w]
                carry = f >> 63
                done |= v & e[w]
                to[w] |= v
                w += 1
            }
        } } }
        guard done != 0 else { return }
        for w in 0..<W {
            var v = to[w] & t.ends[w]
            while v != 0 { hits.append((t.whichEnds[w * 64 + v.trailingZeroBitCount]!, end)); v &= v - 1 }
        }
    }

    /// The bits at `from` as they are, for a NUL, or only those inside an encoding, for a line break.
    private func keep(_ from: UnsafePointer<UInt64>, _ to: UnsafeMutablePointer<UInt64>, all: Bool) {
        var w = 0
        while w < t.words { to[w] |= all ? from[w] : from[w] & t.breaks[w]; w += 1 }
    }

    /// Everything that can be read at `i`, whose bits are complete once every place before it was read. Answers where the
    /// longest of the readings ends.
    func read(_ i: Int, _ reader: EscapeReader) -> Int {
        let W = t.words, R = BitTrack.rows, c = reader.p[i]
        return ring.withUnsafeMutableBufferPointer { r in
            let ring = r.baseAddress!, row = ring + (i % R) * W
            var last = i + 1, w = 0
            if !far.isEmpty, let f = far.removeValue(forKey: i) { for w in 0..<W { row[w] |= f[w] } }
            if !EscapeReader.opens[Int(c)] {
                let to = ring + ((i + 1) % R) * W
                if c == 0 { keep(row, to, all: true) } else {
                    move(row, Int(c), to, end: i + 1)
                    if c == 0x0A || c == 0x0D { keep(row, to, all: false) }
                }
            } else {
                reader.readings(i, into: &readings)
                for r in readings {
                    last = max(last, r.end)
                    if r.end - i < R { take(r, i, reader, row, ring + (r.end % R) * W); continue }
                    var other = far.removeValue(forKey: r.end) ?? [UInt64](repeating: 0, count: W)
                    other.withUnsafeMutableBufferPointer { take(r, i, reader, row, $0.baseAddress!) }
                    far[r.end] = other
                }
            }
            while w < W { row[w] = 0; w += 1 }
            return last
        }
    }

    private func take(_ r: EscapeReader.Reading, _ i: Int, _ reader: EscapeReader, _ row: UnsafePointer<UInt64>, _ to: UnsafeMutablePointer<UInt64>) {
        let W = t.words
        if r.count == 1 {
            if r.bytes == 0 { keep(row, to, all: true); return }
            move(row, Int(r.bytes), to, end: r.end)
            if reader.lineBreak(i, r) { keep(row, to, all: false) }
            return
        }
        // A character of several bytes: no string ends inside one.
        for w in 0..<W { tmp[w] = row[w] }
        for k in 0..<(r.count - 1) {
            let m = Int(UInt8(truncatingIfNeeded: r.bytes >> (8 * UInt32(k)))) * W
            var carry: UInt64 = 0
            for w in 0..<W { let f = tmp[w]; tmp[w] = (f << 1 | carry | t.starts[w]) & t.mask[m + w]; carry = f >> 63 }
        }
        let from = tmp
        from.withUnsafeBufferPointer { move($0.baseAddress!, Int(UInt8(truncatingIfNeeded: r.bytes >> (8 * UInt32(r.count - 1)))), to, end: r.end) }
    }
}

/// Values, and their encodings, looked for in every way the text can be read. First the first 8 bytes of all of them, near
/// an escape with `BitTrack` and elsewhere by their hash. Then, only where those stand, the whole of it, over as much text
/// as it can take whatever is there. So the time can tell that 8 characters are right, as `FormFinder`'s can, and nothing
/// about those after them.
struct WrittenFinder {
    let list: [[UInt8]]
    /// The first bytes, 8 or a few more so that no character is cut in two, and which strings start with them.
    private var heads: [(bytes: ArraySlice<UInt8>, encoded: Bool, which: [Int])] = []
    private let table: BitTable, plainHeads: FormFinder
    private let encodedFrom: Int
    private static let head = 8, longestHead = 11

    /// The strings of `encoded` are encodings of values: line breaks inside them are dropped too.
    init(plain: [[UInt8]], encoded: [[UInt8]]) {
        list = plain + encoded
        encodedFrom = plain.count
        var at: [[UInt8]: Int] = [:]
        for (i, n) in list.enumerated() {
            var k = min(n.count, WrittenFinder.head)
            while k < n.count, n[k] & 0xC0 == 0x80, k < WrittenFinder.longestHead { k += 1 }
            let key = [i < plain.count ? 0 : 1] + n.prefix(k)
            if let h = at[key] { heads[h].which.append(i) } else { at[key] = heads.count; heads.append((n.prefix(k), i >= plain.count, [i])) }
        }
        table = BitTable(heads.map { ($0.bytes, $0.encoded) })
        plainHeads = FormFinder(heads.map { $0.bytes.count >= WrittenFinder.head ? Array($0.bytes.prefix(WrittenFinder.head)) : [] })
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
        let span = WrittenFinder.longestHead * WrittenFinder.widest
        var recent = [Int](repeating: 0, count: span), seen = 0, free = 0
        let track = BitTrack(table)
        var i = 0, next = -1, busyTo = 0
        while i < n {
            if i >= busyTo {
                if next < i {
                    next = i
                    while next < n, !WrittenFinder.stops[Int(p[next])] { next += 1 }
                }
                if next >= n { break }
                if next - i >= WrittenFinder.longestHead { track.clear(); i = next - WrittenFinder.longestHead + 1; seen = 0 }
                busyTo = next + 1
            }
            free = max(free, Int(reader.afterNUL[i]))
            if i >= free || seen == 0 { recent[seen % span] = i; seen += 1 }
            let end = track.read(i, reader)
            if WrittenFinder.stops[Int(p[i])] { busyTo = max(busyTo, end + WrittenFinder.longestHead) }
            if !track.hits.isEmpty {
                for h in track.hits {
                    for w in heads[h.which].which where list[w].count == heads[h.which].bytes.count { out.append((w, h.end)) }
                    note(h.which, seen <= span ? recent[0] : recent[seen % span])
                }
                track.hits.removeAll(keepingCapacity: true)
            }
            i += 1
        }
        for w in from.keys.sorted() {
            let track = BitTrack(BitTable([(list[w][...], w >= encodedFrom)]))
            var left = 0, i = 0, free = 0
            func go(to end: Int) {
                while i < end, left > 0 {
                    free = max(free, Int(reader.afterNUL[i]))
                    if i >= free { left -= 1 }
                    _ = track.read(i, reader)
                    i += 1
                }
            }
            for at in from[w]!.sorted() {
                go(to: at)
                if i < at { track.clear(); i = at }
                left = list[w].count * WrittenFinder.widest + span
            }
            go(to: n)
            out += track.hits.map { (w, $0.end) }
        }
        return out
    }

    /// The most bytes one character takes, NULs not counted: the longest escape, its first character escaped too.
    private static let widest = 2 * ScrubNeedles.longestEscape
    /// What `BitTrack` reads in another way than as the byte it is.
    private static let stops: [Bool] = { var t = EscapeReader.opens; t[0] = true; t[0x0A] = true; t[0x0D] = true; return t }()
}

extension ScrubNeedles {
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
