/// Text for a check that has to read what another program will read, byte by byte.
///
/// Swift compares whole visible characters: an ASCII sign with a combining mark after it is one character that equals no
/// ASCII sign, and a carriage return with a line feed equals neither. So `contains("=")`, `split(separator: "\n")`,
/// `hasPrefix("--")` and a regular expression that ends on such a sign all miss it, and psql, sqlite3, git and a shell
/// do not (2026-12-22). Never show or run the result: only look at it.
public enum FlatText {
    /// The same ASCII, each character on its own. A carriage return before a line feed goes. Every character outside
    /// ASCII becomes one plain letter, as those programs' lexers take it: to them no such character is a space, a quote
    /// or an operator.
    public static func of(_ s: String) -> String {
        if s.utf8.allSatisfy({ $0 < 0x80 && $0 != 0x0D }) { return s }
        var out = String.UnicodeScalarView(), returns = 0
        for u in s.unicodeScalars {
            if u == "\r" { returns += 1; continue }
            if u != "\n" { for _ in 0..<returns { out.append("\r") } }
            returns = 0
            out.append(u.isASCII ? u : "\u{E9}")
        }
        for _ in 0..<returns { out.append("\r") }
        return String(out)
    }
}
