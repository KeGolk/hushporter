import Foundation

/// S23: which vault values a file holds, in any form the scrubber knows (raw, base64 at every alignment, percent,
/// JSON-escaped, hex). Answers key names only, never where or what. One pass over the bytes, so a 500 MB agent store
/// costs seconds, not one pass per form.
public struct Scan: Sendable {
    let needles: [(name: String, form: [UInt8])]
    /// Needles by their first `k` bytes, and a bit per hashed prefix to skip the dictionary on almost every byte.
    let byPrefix: [UInt64: [Int]]
    let bits: [UInt64]
    static let k = 6
    static let mask: UInt64 = (1 << (8 * UInt64(k))) - 1
    static let bitCount = 1 << 22

    public init(secrets: [(name: String, value: String)]) {
        needles = secrets.filter { !KeyShape.tooShort($0.value) }.flatMap { s in
            Scrubber.byteForms(of: s.value).map { (name: s.name, form: [UInt8]($0)) }
        }.filter { $0.form.count >= Scan.k }
        var by: [UInt64: [Int]] = [:]
        var b = [UInt64](repeating: 0, count: Scan.bitCount / 64)
        for (i, n) in needles.enumerated() {
            let p = n.form.prefix(Scan.k).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            by[p, default: []].append(i)
            let h = Scan.hash(p); b[h >> 6] |= 1 << UInt64(h & 63)
        }
        byPrefix = by; bits = b
    }

    static func hash(_ p: UInt64) -> Int { Int(truncatingIfNeeded: (p &* 0x9E37_79B9_7F4A_7C15) >> 42) }

    public var keyCount: Int { Set(needles.map(\.name)).count }

    public func names(in data: Data) -> [String] {
        var found = Set<String>()
        data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let b = raw.bindMemory(to: UInt8.self)
            guard b.count >= Scan.k else { return }
            var w: UInt64 = 0
            for i in 0..<b.count {
                w = ((w << 8) | UInt64(b[i])) & Scan.mask
                guard i >= Scan.k - 1 else { continue }
                let h = Scan.hash(w)
                guard bits[h >> 6] & (1 << UInt64(h & 63)) != 0, let idx = byPrefix[w] else { continue }
                let start = i - Scan.k + 1
                for j in idx {
                    let n = needles[j]
                    guard !found.contains(n.name), start + n.form.count <= b.count else { continue }
                    var same = true
                    for (o, c) in n.form.enumerated() where b[start + o] != c { same = false; break }
                    if same { found.insert(n.name) }
                }
            }
        }
        return found.sorted()
    }
}
