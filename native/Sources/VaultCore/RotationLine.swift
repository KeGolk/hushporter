import Foundation

/// S11: how the gate hands a rotated refresh token back to the broker on its stdout. The broker's line filter
/// removes every line with this prefix, so it never reaches a terminal or an agent, and stores the value.
public enum RotationLine {
    /// Starts with a record separator, which no ordinary gate output contains.
    public static let prefix = "\u{1E}hushporter-rotate "

    /// nil for an ordinary line. A line with the prefix is never shown, even when it does not parse.
    public static func parse(_ line: Data) -> (name: String, value: String)?? {
        let p = Data(prefix.utf8)
        guard line.starts(with: p) else { return nil }
        guard let j = try? JSONSerialization.jsonObject(with: line.dropFirst(p.count)) as? [String: String],
              let n = j["name"], let v = j["value"], !v.isEmpty else { return .some(nil) }
        return .some((n, v))
    }
}
