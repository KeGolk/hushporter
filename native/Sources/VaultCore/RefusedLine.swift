import Foundation

/// Pass step 2 (SPEC 8.2, three refusals): one framed line on the gate's stdout per refusal it writes a receipt for,
/// so the broker's line filter can tell the menu bar app's pass holder. Only the broker asks for these
/// (`--refuse-lines`) and its filter takes every one out of the output. A forged line can only end a pass sooner.
public enum RefusedLine {
    /// Starts with a record separator, as the other framed lines do: no ordinary gate output contains one.
    public static let prefix = "\u{1E}hushporter-refused "

    /// The consumer goes out only when it is one the pass socket takes (PassRequest.isConsumer); otherwise empty.
    public static func line(consumer: String) -> String {
        let c = PassRequest.isConsumer(consumer) ? consumer : ""
        let d = (try? JSONSerialization.data(withJSONObject: ["consumer": c], options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data("{}".utf8)
        return prefix + String(decoding: d, as: UTF8.self) + "\n"
    }

    /// nil for an ordinary line. A framed line is `.some(consumer)`, or `.some(nil)` when it names no usable consumer:
    /// still a strike, bound to nobody, and never shown.
    public static func parse(_ line: Data) -> String?? {
        let p = Data(prefix.utf8)
        guard line.starts(with: p) else { return nil }
        guard let j = try? JSONSerialization.jsonObject(with: line.dropFirst(p.count)) as? [String: Any],
              let c = j["consumer"] as? String, PassRequest.isConsumer(c) else { return .some(nil) }
        return .some(c)
    }
}
