import Foundation

/// SPEC 7.5: strings looked for together in work that follows the text. One look for each place at a hash of the first 8
/// bytes (all of a shorter string), then a hash of the whole length, and a comparison only when that fits. So the time does
/// not say how much of a string somebody guessed right; comparing byte by byte did.
struct FormFinder {
    let list: [[UInt8]]
    private static let mul = UInt64.random(in: .min ... .max) | 1
    private var wide = [UInt64](repeating: 0, count: 1024)
    private var long: [UInt64: [Int]] = [:]
    private var hashes: [UInt64] = []
    private var short: [(length: Int, bits: [UInt64], at: [UInt64: [Int]])] = []

    /// `list` in the order in which strings that start at one place are reported. Those under 2 bytes are left out.
    init(_ list: [[UInt8]]) {
        self.list = list
        for (i, n) in list.enumerated() {
            guard n.count < 8 else {
                let (k, h) = n.withUnsafeBytes { (FormFinder.load($0.baseAddress!), FormFinder.hash($0.baseAddress!, n.count)) }
                hashes.append(h); FormFinder.set(&wide, k); long[k, default: []].append(i)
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
        wide.withUnsafeBufferPointer { w in
            var i = max(0, from)
            while i < n {
                var k: UInt64 = 0
                if i <= last {
                    k = FormFinder.load(base + i)
                    if FormFinder.has(w.baseAddress!, k), let some = long[k] {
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
        }
    }

    func any(in b: [UInt8]) -> Bool {
        var yes = false
        b.withUnsafeBytes { each($0) { _, _ in yes = true; return false } }
        return yes
    }
}
