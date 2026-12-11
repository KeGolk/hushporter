import Foundation

/// S33: text an agent or another program controls (a command, a prompt, a path, a reason), made safe to show in a
/// panel or on the approval page. Bidi overrides can make `rm -rf /` read as something harmless and zero-width
/// characters can hide words, so invisible formatting is dropped; control characters are shown as their visible
/// symbols (a newline as ␊, escape as ␛) so nothing is pushed out of view.
public enum Display {
    public static func safe(_ s: String) -> String {
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars {
            let v = u.value
            if v < 0x20 { out.append(Unicode.Scalar(0x2400 + v)!) }           // C0: ␀ to ␟
            else if v == 0x7F { out.append("\u{2421}") }                       // DEL: ␡
            else if (0x80...0x9F).contains(v) || v == 0x2028 || v == 0x2029 { out.append("\u{FFFD}") }
            else if invisible(u) { continue }
            else { out.append(u) }
        }
        return String(out)
    }

    /// Format characters (bidi controls, zero-width, soft hyphen, tag characters, BOM), variation selectors and the
    /// fillers that draw as blank space.
    static func invisible(_ u: Unicode.Scalar) -> Bool {
        let v = u.value
        return u.properties.generalCategory == .format
            || (0xFE00...0xFE0F).contains(v) || (0xE0100...0xE01EF).contains(v)
            || [0x115F, 0x1160, 0x3164, 0xFFA0].contains(v)
    }
}
