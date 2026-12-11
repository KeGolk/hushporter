import CryptoKit
import Foundation

/// Stand-in 9: how the gate hands its receipt head (the line count and the link over the last line, never a value)
/// back to the broker on its stdout. The broker's line filter takes every line with this prefix out of the output and
/// keeps the head in the keychain, outside the log, so a log cut at the end no longer matches it.
public enum ReceiptHeadLine {
    /// Starts with a record separator, as the rotation lines do: no ordinary gate output contains one.
    public static let prefix = "\u{1E}hushporter-receipts-head "

    public static func line(count: Int, last: String) -> String { prefix + #"{"count":\#(count),"last":"\#(last)"}"# + "\n" }

    /// nil for an ordinary line. A line with the prefix is never shown, even when it does not parse (`.some(nil)`).
    public static func parse(_ line: Data) -> (count: Int, last: String)?? {
        let p = Data(prefix.utf8)
        guard line.starts(with: p) else { return nil }
        guard let j = try? JSONSerialization.jsonObject(with: line.dropFirst(p.count)) as? [String: Any],
              let n = j["count"] as? Int, n >= 0, let l = j["last"] as? String, valid(l) else { return .some(nil) }
        return .some((n, l))
    }

    /// `start`, or 64 lowercase hex digits.
    public static func valid(_ last: String) -> Bool {
        last == "start" || (last.utf8.count == 64 && last.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
    }

    /// The line the broker adds to the gate's stdin: the receipt key and, once the gate has written a line, the head
    /// it kept. Parsed by GateCore's `Intake.split`.
    public static func intake(key: Data, head: (count: Int, last: String)?) -> String {
        let hex = key.map { String(format: "%02x", $0) }.joined()
        let h = head.map { #","head":{"count":\#($0.count),"last":"\#($0.last)"}"# } ?? ""
        return #"{"receipts":{"key_hex":"\#(hex)"\#(h)}}"#
    }
}

/// Stand-in 9: the gate's check of its receipt log, for `hushporter receipts reset`, which cannot use GateCore. The
/// rules are the gate's (`Receipts` with `headMayLag`): every line holds its `n` and its HMAC `prev` under the key, a
/// log may run past the head if the head matches the line it names, and an unterminated last line past the head is a
/// write a crash cut. ReceiptIntakeTests in egress hold the two to the same verdicts.
public enum ReceiptChain {
    /// nil when the log verifies; else the line where it breaks.
    public static func broken(_ data: Data, key: Data, head: (count: Int, last: String)?) -> Int? {
        let k = SymmetricKey(data: key)
        var prev = "start", count = 0, atHead: String? = head?.count == 0 ? "start" : nil
        let segments = data.split(separator: 0x0A, omittingEmptySubsequences: false)
        for (i, line) in segments.enumerated() where !line.isEmpty {
            if i == segments.count - 1, count >= (head?.count ?? 0) { break }
            guard let e = try? JSONSerialization.jsonObject(with: line) as? [String: Any], e["prev"] as? String == prev,
                  let n = e["n"] as? Int, n == count else { return count }
            prev = HMAC<SHA256>.authenticationCode(for: Data(line), using: k).map { String(format: "%02x", $0) }.joined()
            count += 1
            if count == head?.count { atHead = prev }
        }
        if let head, !(head.count <= count && atHead == head.last) { return min(head.count, count) }
        return nil
    }
}
