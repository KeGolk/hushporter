import Foundation

/// SPEC 7.5: a value written with escapes, read from its own first character on, whatever stands before it.
///
/// The decoded view undoes every escape from the left. That misses a value when an escape the text before it left open
/// (`%4`, `\u00`) takes its first characters, and when the value holds `&`, `\` or `%` of its own and is undone once too
/// often. Here every place can be the start of a value, and each character counts in every way a reader can take it: as it
/// stands, as an escape, or as an escape whose own characters are escaped. NULs in between are dropped, as a reader does.
struct EscapeReader {
    let p: UnsafeBufferPointer<UInt8>
    /// For each place, the end of the NULs that start there, raw or written as an escape; the place itself when none does.
    let afterNUL: [Int32]

    /// One way to read what starts at a place: the bytes it stands for (at most 4, the first one lowest), and where it ends.
    /// `opens`: it is the letter of an escape that is there whole, the `x` of `\x71`. No string ends with it: what comes before
    /// `\x71` would be a guess at all but the last letter of a value that ends in `x`, and get an answer (SPEC 7.5).
    struct Reading { var bytes: UInt32; var count: Int; var end: Int; var opens = false }

    static let opens: [Bool] = {
        var t = [Bool](repeating: false, count: 256)
        t[0x26] = true; t[0x25] = true; t[0x5C] = true
        return t
    }()

    init(_ p: UnsafeBufferPointer<UInt8>) {
        self.p = p
        var after = [Int32](repeating: 0, count: p.count + 1)
        after[p.count] = Int32(p.count)
        after.withUnsafeMutableBufferPointer { a in
            for i in stride(from: p.count - 1, through: 0, by: -1) {
                let e = EscapeReader.nul(p, i)
                a[i] = e == i ? Int32(i) : a[e]
            }
        }
        afterNUL = after
    }

    private static func hex(_ c: UInt8) -> UInt32? {
        switch c {
        case 0x30...0x39: UInt32(c - 0x30)
        case 0x41...0x46: UInt32(c - 0x37)
        case 0x61...0x66: UInt32(c - 0x57)
        default: nil
        }
    }

    /// The end of the one NUL that starts at `i`: raw, or written `%00`, `\x00`, `\u0000`, `&#0;` or `&#x0;`, or a backslash
    /// before a raw one. `i` when none does.
    private static func nul(_ p: UnsafeBufferPointer<UInt8>, _ i: Int) -> Int {
        let n = p.count
        func zeros(_ k: Int, _ c: Int) -> Bool {
            guard k + c <= n else { return false }
            for j in k..<(k + c) where p[j] != 0x30 { return false }
            return true
        }
        switch p[i] {
        case 0: return i + 1
        case 0x25: return zeros(i + 1, 2) ? i + 3 : i
        case 0x5C:
            guard i + 1 < n else { return i }
            if p[i + 1] == 0 { return i + 2 }
            if p[i + 1] | 0x20 == 0x78, zeros(i + 2, 2) { return i + 4 }
            if p[i + 1] | 0x20 == 0x75, zeros(i + 2, 4) { return i + 6 }
            return i
        case 0x26:
            guard i + 3 < n, p[i + 1] == 0x23 else { return i }
            let z = p[i + 2] | 0x20 == 0x78 ? i + 3 : i + 2
            var k = z
            while k < n, k - z < 40, p[k] == 0x30 { k += 1 }
            return k > z && k < n && p[k] == 0x3B ? k + 1 : i
        default: return i
        }
    }

    /// The characters an escape is written with stand for themselves at depth 1. At depth 2 each may be escaped once, and the
    /// NULs before it are dropped.
    private func chars(_ i: Int, _ depth: Int, _ emit: (UInt8, Int) -> Void) {
        guard i < p.count else { return }
        guard depth > 1 else { emit(p[i], i + 1); return }
        let at = Int(afterNUL[i])
        if at < p.count { literal(at, emit) }
        // The first byte of a written NUL may still be a character of its own.
        if at != i, p[i] != 0 { emit(p[i], i + 1) }
    }

    private func literal(_ i: Int, _ emit: (UInt8, Int) -> Void) {
        emit(p[i], i + 1)
        guard EscapeReader.opens[Int(p[i])] else { return }
        escapes(p[i], i + 1, 1) { r in if r.count == 1, r.bytes != 0 { emit(UInt8(r.bytes), r.end) } }
    }

    /// Every escape that the character `c`, which ends at `at`, begins, its other characters read at `depth`.
    private func escapes(_ c: UInt8, _ at: Int, _ depth: Int, _ emit: (Reading) -> Void) {
        switch c {
        case 0x25: number(at, depth, 2, 0) { emit(Reading(bytes: $0, count: 1, end: $1)) }
        case 0x5C:
            chars(at, depth) { d, next in
                var whole = false
                if d | 0x20 == 0x78 { number(next, depth, 2, 0) { whole = true; emit(Reading(bytes: $0, count: 1, end: $1)) } }
                if d | 0x20 == 0x75 { number(next, depth, 4, 0) { v, end in
                    whole = true
                    guard v >> 10 == 0x36 else { scalar(v, end, emit); return }
                    // The first half of a character: the second one is the next escape (`\ud83d\ude00`).
                    chars(end, depth) { c, at in
                        guard c == 0x5C else { return }
                        chars(at, depth) { u, at in
                            guard u | 0x20 == 0x75 else { return }
                            number(at, depth, 4, 0) { low, end in
                                if low >> 10 == 0x37 { scalar(0x10000 + ((v & 0x3FF) << 10) + (low & 0x3FF), end, emit) }
                            }
                        }
                    }
                } }
                // A backslash before any other character, or before a letter that makes no whole escape.
                emit(Reading(bytes: UInt32(d), count: 1, end: next, opens: whole))
            }
        case 0x26:
            chars(at, depth) { d, next in
                if d == 0x23 {
                    chars(next, depth) { x, then in if x | 0x20 == 0x78 { digits(then, depth, 16, 0, 0, emit) } }
                    digits(next, depth, 10, 0, 0, emit)
                } else if (d | 0x20) >= 0x61, (d | 0x20) <= 0x7A { name(next, depth, [d], emit) }
            }
        default: break
        }
    }

    private func number(_ i: Int, _ depth: Int, _ left: Int, _ value: UInt32, _ emit: (UInt32, Int) -> Void) {
        chars(i, depth) { c, at in
            guard let h = EscapeReader.hex(c) else { return }
            if left == 1 { emit(value << 4 | h, at) } else { number(at, depth, left - 1, value << 4 | h, emit) }
        }
    }

    private func scalar(_ v: UInt32, _ end: Int, _ emit: (Reading) -> Void) {
        if v < 0x80 { emit(Reading(bytes: v, count: 1, end: end)); return }
        guard let u = Unicode.Scalar(v) else { return }
        var bytes: UInt32 = 0, n = 0
        for b in String(Character(u)).utf8 { bytes |= UInt32(b) << (8 * UInt32(n)); n += 1 }
        emit(Reading(bytes: bytes, count: n, end: end))
    }

    /// The digits of `&#`, up to the `;`. One whose number is no character stays as it stands (SPEC 7.5). 32 zeros or more in
    /// front never get here (`collapseZeros`).
    private func digits(_ i: Int, _ depth: Int, _ radix: UInt32, _ value: UInt32, _ n: Int, _ emit: (Reading) -> Void) {
        guard n <= 40 else { return }
        chars(i, depth) { c, at in
            if c == 0x3B, n > 0 { scalar(value, at, emit); return }
            guard let h = EscapeReader.hex(c), h < radix, value <= 0x10FFFF else { return }
            digits(at, depth, radix, value * radix + h, n + 1, emit)
        }
    }

    private func name(_ i: Int, _ depth: Int, _ so: [UInt8], _ emit: (Reading) -> Void) {
        chars(i, depth) { c, at in
            if c == 0x3B {
                if let v = ScrubNeedles.named(so[...]) { scalar(v, at, emit) }
            } else if so.count < 8, (c | 0x20) >= 0x61 && (c | 0x20) <= 0x7A || (0x30...0x39).contains(c) { name(at, depth, so + [c], emit) }
        }
    }

    /// Every way to read what starts at `i`: the byte itself, and every escape. A NUL comes as `bytes` 0: it is dropped.
    func readings(_ i: Int, into out: inout [Reading]) {
        out.removeAll(keepingCapacity: true)
        let c = p[i], n = p.count
        out.append(Reading(bytes: UInt32(c), count: 1, end: i + 1))
        guard EscapeReader.opens[Int(c)], i + 1 < n else { return }
        // The common ones, with nothing escaped inside them.
        if c == 0x25, i + 2 < n, let h = EscapeReader.hex(p[i + 1]), let l = EscapeReader.hex(p[i + 2]) {
            let v = UInt8(h << 4 | l)
            if !EscapeReader.opens[Int(v)] { out.append(Reading(bytes: UInt32(v), count: 1, end: i + 3)); return }
        }
        let d = p[i + 1]
        let open = d == 0 || EscapeReader.opens[Int(d)]
        if c == 0x5C, !open, d | 0x20 != 0x78, d | 0x20 != 0x75 { out.append(Reading(bytes: UInt32(d), count: 1, end: i + 2)); return }
        if c == 0x26, !open, d != 0x23, !((d | 0x20) >= 0x61 && (d | 0x20) <= 0x7A) { return }
        func add(_ r: Reading) {
            for k in 1..<max(1, out.count) where out[k].end == r.end && out[k].bytes == r.bytes && out[k].count == r.count && out[k].opens == r.opens { return }
            out.append(r)
        }
        let z = EscapeReader.nul(p, i)
        if z != i { add(Reading(bytes: 0, count: 1, end: z)) }
        escapes(c, i + 1, 2, add)
        // This escape may itself stand for the character that begins the next one (`%5Cu0061`, `&amp;#97;`).
        escapes(c, i + 1, 1) { r in
            if r.count == 1, r.bytes < 0x80, EscapeReader.opens[Int(r.bytes)] { escapes(UInt8(r.bytes), r.end, 2, add) }
        }
    }

    /// Whether `r`, which starts at `i`, is a line break of a wrapped encoding: CR, LF, or either written `\r`, `\n`.
    func lineBreak(_ i: Int, _ r: Reading) -> Bool {
        guard r.count == 1 else { return false }
        return r.bytes == 0x0A || r.bytes == 0x0D || (r.bytes == 0x6E || r.bytes == 0x72) && p[i] != UInt8(r.bytes)
    }

    /// Whether `n` can be read from `start` to exactly `end`.
    func reads(_ n: [UInt8], from start: Int, to end: Int, breaks: Bool) -> Bool {
        var at: [[Int]] = [[start], [], [], [], []], rs: [Reading] = [], seen = Set<Int>()
        for k in 0..<n.count {
            var here = at.removeFirst()
            at.append([])
            guard !here.isEmpty || at.contains(where: { !$0.isEmpty }) else { return false }
            var i = 0
            seen.removeAll(keepingCapacity: true)
            seen.formUnion(here)
            while i < here.count {
                let q = here[i]
                i += 1
                guard q < end else { continue }
                readings(q, into: &rs)
                for r in rs where r.end <= end {
                    if k > 0, r.count == 1, r.bytes == 0 || breaks && lineBreak(q, r), seen.insert(r.end).inserted { here.append(r.end) }
                    guard k + r.count <= n.count else { continue }
                    var same = true
                    for j in 0..<r.count where n[k + j] != UInt8(truncatingIfNeeded: r.bytes >> (8 * UInt32(j))) { same = false }
                    guard same else { continue }
                    if k + r.count == n.count { if r.end == end, !r.opens { return true } }
                    else if !at[r.count - 1].contains(r.end) { at[r.count - 1].append(r.end) }
                }
            }
        }
        return false
    }
}
