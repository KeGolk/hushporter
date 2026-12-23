import Foundation

/// SPEC 7.5: strings looked for together in work that follows the text. One look for each place at a hash of the first 8
/// bytes (all of a shorter string), then a hash of the whole length, and a comparison only when that fits. So the time does
/// not say how much of a string somebody guessed right; comparing byte by byte did. Where the first 8 fit, a few more looks
/// (`fits`) come before the list is asked: without them 8 right characters took 1 ms longer on 23.
struct FormFinder {
    let list: [[UInt8]]
    private static let mul = UInt64.random(in: .min ... .max) | 1
    private var wide = [UInt64](repeating: 0, count: 1024)
    private var long: [UInt64: [Int]] = [:]
    private var hashes: [UInt64] = []
    /// The looks of `fits`, 1024 words each in `more`: which lengths have one, and where it starts. 16 and 32 stand for all
    /// strings that long or longer.
    private var more: [UInt64] = [], ends8: [(length: Int, at: Int)] = [], ends16: [(length: Int, at: Int)] = [], at16 = -1, at32 = -1
    private var short: [(length: Int, bits: [UInt64], at: [UInt64: [Int]])] = []

    /// `list` in the order in which strings that start at one place are reported. Those under 2 bytes are left out.
    init(_ list: [[UInt8]]) {
        self.list = list
        for (i, n) in list.enumerated() {
            guard n.count < 8 else {
                let (k, h) = n.withUnsafeBytes { (FormFinder.load($0.baseAddress!), FormFinder.hash($0.baseAddress!, n.count)) }
                hashes.append(h); FormFinder.set(&wide, k); long[k, default: []].append(i)
                look(n)
                continue
            }
            hashes.append(0)
            guard n.count >= 2 else { continue }
            var k: UInt64 = 0
            for (j, c) in n.enumerated() { k |= UInt64(c) << (8 * UInt64(j)) }
            var s = short.firstIndex { $0.length == n.count } ?? short.count
            if s == short.count { short.append((n.count, [UInt64](repeating: 0, count: 1024), [:])); s = short.count - 1 }
            FormFinder.set(&short[s].bits, k); short[s].at[k, default: []].append(i)
        }
    }

    /// Adds `n`, of 8 bytes or more, to the looks of `fits`.
    private mutating func look(_ n: [UInt8]) {
        func room() -> Int { more += [UInt64](repeating: 0, count: 1024); return more.count - 1024 }
        func set(_ at: Int, _ k: UInt64) { let h = Int((k &* FormFinder.mul) >> 48); more[at + (h >> 6)] |= 1 << UInt64(h & 63) }
        func end(_ list: inout [(length: Int, at: Int)]) -> Int {
            if let e = list.first(where: { $0.length == n.count }) { return e.at }
            list.append((n.count, room())); return list.last!.at
        }
        n.withUnsafeBytes { b in
            let p = b.baseAddress!, a = FormFinder.fold(FormFinder.load(p))
            if n.count < 16 { set(end(&ends8), a ^ FormFinder.load(p + n.count - 8)); return }
            let two = a ^ FormFinder.load(p + 8), c = FormFinder.fold(two)
            if at16 < 0 { at16 = room() }
            set(at16, two)
            if n.count < 32 { set(end(&ends16), FormFinder.fold(c ^ FormFinder.load(p + n.count - 16)) ^ FormFinder.load(p + n.count - 8)); return }
            if at32 < 0 { at32 = room() }
            set(at32, FormFinder.fold(c ^ FormFinder.load(p + 16)) ^ FormFinder.load(p + 24))
        }
    }

    /// Whether a string of the list may stand at `p`, whose first 8 bytes fit one: a look at the whole of those under 32
    /// bytes, and at the first 32 of the others.
    private func fits(_ p: UnsafeRawPointer, _ left: Int, _ m: UnsafePointer<UInt64>) -> Bool {
        let a = FormFinder.fold(FormFinder.load(p))
        for e in ends8 where e.length <= left && FormFinder.has(m + e.at, a ^ FormFinder.load(p + e.length - 8)) { return true }
        guard at16 >= 0, left >= 16 else { return false }
        let two = a ^ FormFinder.load(p + 8)
        guard FormFinder.has(m + at16, two) else { return false }
        let c = FormFinder.fold(two)
        for e in ends16 where e.length <= left && FormFinder.has(m + e.at, FormFinder.fold(c ^ FormFinder.load(p + e.length - 16)) ^ FormFinder.load(p + e.length - 8)) { return true }
        return at32 >= 0 && left >= 32 && FormFinder.has(m + at32, FormFinder.fold(c ^ FormFinder.load(p + 16)) ^ FormFinder.load(p + 24))
    }

    private static func fold(_ k: UInt64) -> UInt64 { let h = k &* mul; return h ^ h >> 32 }
    private static func load(_ p: UnsafeRawPointer) -> UInt64 { UInt64(littleEndian: p.loadUnaligned(as: UInt64.self)) }
    private static func set(_ bits: inout [UInt64], _ k: UInt64) {
        let h = Int((k &* mul) >> 48)
        bits[h >> 6] |= 1 << UInt64(h & 63)
    }
    private static func has(_ bits: UnsafePointer<UInt64>, _ k: UInt64) -> Bool {
        let h = Int((k &* mul) >> 48)
        return bits[h >> 6] >> UInt64(h & 63) & 1 != 0
    }
    private static func hash(_ p: UnsafeRawPointer, _ n: Int) -> UInt64 {
        var h = UInt64(n), i = 0
        while i + 8 <= n { h = (h ^ load(p + i)) &* mul; h ^= h >> 29; i += 8 }
        h = (h ^ load(p + n - 8)) &* mul
        return h ^ h >> 32
    }

    /// Every string that stands in `p` from `from` on, in the order of the places. `hit` answers whether to go on.
    func each(_ p: UnsafeRawBufferPointer, from: Int = 0, _ hit: (_ which: Int, _ at: Int) -> Bool) {
        guard let base = p.baseAddress, !list.isEmpty else { return }
        let n = p.count, last = n - 8
        wide.withUnsafeBufferPointer { w in more.withUnsafeBufferPointer { m in
            var i = max(0, from)
            while i < n {
                var k: UInt64 = 0
                if i <= last {
                    k = FormFinder.load(base + i)
                    if FormFinder.has(w.baseAddress!, k), fits(base + i, n - i, m.baseAddress!), let some = long[k] {
                        for x in some where list[x].count <= n - i {
                            let c = list[x].count
                            if FormFinder.hash(base + i, c) == hashes[x], list[x].withUnsafeBytes({ memcmp(base + i, $0.baseAddress!, c) == 0 }), !hit(x, i) { return }
                        }
                    }
                } else {
                    for j in i..<n { k |= UInt64(p[j]) << (8 * UInt64(j - i)) }
                }
                for s in short where s.length <= n - i {
                    let m = k & ((1 << UInt64(8 * s.length)) - 1)
                    guard s.bits.withUnsafeBufferPointer({ FormFinder.has($0.baseAddress!, m) }), let some = s.at[m] else { continue }
                    for x in some where !hit(x, i) { return }
                }
                i += 1
            }
        } }
    }

    func any(in b: [UInt8]) -> Bool {
        var yes = false
        b.withUnsafeBytes { each($0) { _, _ in yes = true; return false } }
        return yes
    }
}
