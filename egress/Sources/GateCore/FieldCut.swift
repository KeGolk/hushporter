import Foundation

/// Stand-in 7.5, withheld fields: in a response to a request that carried a key with `withhold_fields`, after the scrub,
/// the string value of each named JSON member becomes `[credential]`, its quotes kept. The body is never parsed, so text
/// that is not quite JSON (an event stream, JSON in a log line) is cut too: every `"` may open a member, which is a
/// name of 1 to 400 characters or two-character escapes (`\uXXXX` counts as one), its closing quote, up to 256 of space,
/// tab, CR or LF, a colon, up to 256 more, and the quote that opens the value. The name matches with `\uXXXX` undone and
/// A to Z in either case; any other escape, or a character outside A-Z a-z 0-9 _ -, does not match. The value runs to
/// its first unescaped quote, which goes out; one that never closes is cut to the end. A stream holds back from any `"`
/// that could still open such a member, and drops a withheld value as it arrives.
final class FieldCut {
    private let names: Set<[UInt8]>
    private var pending: [UInt8] = []
    /// Inside a withheld value: dropping bytes up to its closing quote; `escaped` after a backslash.
    private var dropping = false
    private var escaped = false
    /// Whether any value was cut (a `credential-withheld` notice).
    private(set) var cut = false
    static let mark = Array("[credential]".utf8)

    init(names: [String]) { self.names = Set(names.map { Array($0.lowercased().utf8) }) }

    private enum Head { case no, incomplete, member(valueAt: Int) }

    /// Reads a member head from the quote at `i`: where its value's opening quote is, if it names a withheld field.
    private func head(_ b: [UInt8], _ i: Int) -> Head {
        var j = i + 1, units = 0, name: [UInt8] = [], plain = true
        while true {
            guard j < b.count else { return .incomplete }
            let c = b[j]
            if c == 0x22 { break }
            if c == 0x5C {
                guard j + 1 < b.count else { return .incomplete }
                if b[j + 1] == 0x75 {
                    guard j + 5 < b.count else { return .incomplete }
                    if let v = UInt8(String(decoding: b[(j + 2)...(j + 5)], as: UTF8.self), radix: 16), b[j + 2] == 0x30, b[j + 3] == 0x30 { name.append(v) } else { plain = false }
                    j += 6
                } else { plain = false; j += 2 }
            } else { name.append(c); j += 1 }
            units += 1
            if units > 400 { return .no }
        }
        guard units >= 1 else { return .no }
        j += 1
        func spaces() -> Bool? {
            var n = 0
            while j < b.count, [0x20, 0x09, 0x0D, 0x0A].contains(b[j]) { j += 1; n += 1; if n > 256 { return false } }
            return j < b.count ? true : nil
        }
        guard let a = spaces() else { return .incomplete }
        guard a, b[j] == 0x3A else { return .no }
        j += 1
        guard let c = spaces() else { return .incomplete }
        guard c, b[j] == 0x22 else { return .no }
        let ok = name.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x5F || $0 == 0x2D }
        guard plain, ok, names.contains(name.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 32 : $0 }) else { return .no }
        return .member(valueAt: j)
    }

    /// What can go out now. `end`: no more bytes will come, so a head still open is not a member.
    private func run(end: Bool) -> Data {
        var out: [UInt8] = [], i = 0
        let b = pending
        while i < b.count {
            if dropping {
                let c = b[i]
                if escaped { escaped = false } else if c == 0x5C { escaped = true } else if c == 0x22 { dropping = false; out.append(c) }
                i += 1
                continue
            }
            guard b[i] == 0x22 else { out.append(b[i]); i += 1; continue }
            switch head(b, i) {
            case .no: out.append(b[i]); i += 1
            case .incomplete:
                if end { out.append(b[i]); i += 1; continue }
                pending = Array(b[i...])
                return Data(out)
            case .member(let v):
                out.append(contentsOf: b[i...v])
                out.append(contentsOf: FieldCut.mark)
                cut = true
                dropping = true
                i = v + 1
            }
        }
        pending = []
        return Data(out)
    }

    func feed(_ d: Data) -> Data {
        pending.append(contentsOf: d)
        return run(end: false)
    }

    func finish() -> Data { run(end: true) }
}
