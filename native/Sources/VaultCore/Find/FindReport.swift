import Foundation

/// What `hushporter find` prints (spec section 7): one line per finding and a summary. Names, places, kinds and the short
/// fingerprint; never a value, and no length of one.
public enum FindReport {
    /// `~/.npmrc` for a path under the home folder, the path itself for any other.
    public static func display(_ path: String) -> String { path.hasPrefix("/") ? path : "~/" + path }

    static func statusWord(_ s: SecretFinding.Status) -> String {
        switch s {
        case .new: "new"
        case .testKey: "test key"
        case .protected: "protected"
        case .shortLived: "short lived"
        }
    }

    /// `~/.npmrc:3  npm token  NPM_TOKEN  new  f3a9c21e`
    public static func line(_ f: SecretFinding) -> String {
        "\(display(f.path)):\(f.line)  \(f.kind)  \(f.name ?? "-")  \(statusWord(f.status))  \(f.shortFingerprint ?? "-")"
    }

    /// `12 new, 1 test key, 2 protected`: only the kinds that are there, and "0 new" when nothing is.
    public static func summary(_ fs: [SecretFinding]) -> String {
        let order: [SecretFinding.Status] = [.new, .testKey, .shortLived, .protected]
        let parts = order.compactMap { st -> String? in
            let n = fs.filter { $0.status == st }.count
            return n > 0 || st == .new ? "\(n) \(statusWord(st))" : nil
        }
        return parts.joined(separator: ", ")
    }

    /// What was looked at, for the line under the summary.
    public static func scanned(_ s: FindStats) -> String {
        var out = "scanned \(s.files) files"
        let extra = [(s.tooLarge, "over 2 MB"), (s.binary, "binary"), (s.unreadable, "unreadable"), (s.skipped, "not regular files")].filter { $0.0 > 0 }
        if !extra.isEmpty { out += " (" + extra.map { "\($0.0) \($0.1)" }.joined(separator: ", ") + " left out)" }
        if s.budgetReached { out += "; stopped at the scan budget, so some files were not read" }
        return out
    }

    /// 1 when anything new was found, for scripts.
    public static func exitCode(_ fs: [SecretFinding]) -> Int32 { fs.contains { $0.status == .new } ? 1 : 0 }

    /// The `--json` form: findings with display paths, the summary counts and the scan counts.
    public static func json(_ fs: [SecretFinding], _ stats: FindStats) throws -> Data {
        struct Out: Encodable {
            var findings: [SecretFinding]
            var summary: [String: Int]
            var scanned: FindStats
        }
        var shown = fs
        for i in shown.indices { shown[i].path = display(shown[i].path) }
        var counts: [String: Int] = [:]
        for st in [SecretFinding.Status.new, .testKey, .shortLived, .protected] { counts[st.rawValue] = fs.filter { $0.status == st }.count }
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes, .prettyPrinted]
        return try enc.encode(Out(findings: shown, summary: counts, scanned: stats))
    }
}
