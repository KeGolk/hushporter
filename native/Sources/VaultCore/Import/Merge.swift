import Foundation

/// Duplicates and merging (import spec section 4). Batches come in source order: direct reads first, then files with
/// dates, then files without; that order breaks ties between undated passwords.
public enum ImportMerge {
    public struct Result: Equatable, Sendable {
        /// Items to write: new ones, and existing ones that gained URLs, tags or history.
        public var put: [VaultItem] = []
        public var duplicatesMerged = 0
        /// Imports where sources disagreed on a password; the loser went into history.
        public var hadAnotherPassword = 0
        /// Imported passwords that differ from one already in the vault; kept as history unless `replaceExisting`.
        public var wouldChangeExisting = 0
        public var skipped: [String: Int] = [:]
    }

    public static func merge(_ batches: [ImportBatch], into vault: [VaultItem], replaceExisting: Bool = false) -> Result {
        var out = Result()
        for b in batches { for (k, v) in b.skipped { out.skipped[k, default: 0] += v } }

        // 1. Within the import: group logins that are the same account.
        var groups: [String: [(VaultItem, Bool, Int)]] = [:], order: [String] = []
        var others: [VaultItem] = []
        for (rank, b) in batches.enumerated() {
            for item in b.items {
                guard item.type == .login, let key = key(item) else { others.append(item); continue }
                if groups[key] == nil { order.append(key) }
                groups[key, default: []].append((item, b.dated, rank))
            }
        }
        var imported: [VaultItem] = []
        for key in order {
            let g = groups[key]!
            // The winner: a dated source beats an undated one, the later change wins, then the earlier source.
            let sorted = g.sorted { a, b in
                if a.1 != b.1 { return a.1 }
                if a.1 && b.1 && a.0.changed != b.0.changed { return a.0.changed > b.0.changed }
                return a.2 < b.2
            }
            var winner = sorted[0].0
            for (other, _, _) in sorted.dropFirst() {
                out.duplicatesMerged += 1
                if let pw = password(other), let mine = password(winner), pw != mine, let f = winner.field(.password) {
                    out.hadAnotherPassword += 1
                    winner.history.append(FieldVersion(field: f.id, value: pw, until: other.changed))
                }
                join(&winner, other)
            }
            imported.append(winner)
        }

        // 2. Against the vault: the same source id updates; the same account joins; the vault's password stays unless
        //    the user flipped the switch on the review panel.
        let byKey = Dictionary(vault.compactMap { v in key(v).map { ($0, v) } }, uniquingKeysWith: { a, _ in a })
        let bySource = Dictionary(vault.compactMap { v in v.source.flatMap { s in s.sourceId.map { ("\(s.app)|\($0)", v) } } },
                                  uniquingKeysWith: { a, _ in a })
        for item in imported + others {
            let match = item.source.flatMap { s in s.sourceId.flatMap { bySource["\(s.app)|\($0)"] } } ?? (item.type == .login ? key(item).flatMap { byKey[$0] } : nil)
            guard var existing = match else { out.put.append(item); continue }
            out.duplicatesMerged += 1
            if item.type == .login, let new = password(item), let old = password(existing), new != old, let f = existing.field(.password) {
                out.wouldChangeExisting += 1
                if replaceExisting { existing.set(f.id, new, now: item.changed) }
                else { existing.history.append(FieldVersion(field: f.id, value: new, until: item.changed)) }
            }
            join(&existing, item)
            out.put.append(existing)
        }
        return out
    }

    /// Same account: the normalised host and the username (case-insensitive when it looks like an email). Logins with
    /// no URL match on title and username.
    static func key(_ i: VaultItem) -> String? {
        var user = i.field(.username).map { String(decoding: $0.value, as: UTF8.self) } ?? ""
        if user.contains("@") { user = user.lowercased() }
        if let host = i.urls.first.flatMap(ImportURL.key) { return "h|\(host)|\(user)" }
        return "t|\(i.title.lowercased())|\(user)"
    }

    /// A sealed browser password (still encrypted, review time only) is unknown, so it never counts as different.
    static func password(_ i: VaultItem) -> Data? {
        i.field(.password).flatMap { $0.value.isEmpty || Chromium.isSealed($0.value) ? nil : $0.value }
    }

    /// URLs and tags joined, notes joined under a "From <app>:" line when they differ, the earliest creation date.
    static func join(_ into: inout VaultItem, _ other: VaultItem) {
        for u in other.urls where !into.urls.contains(u) { into.urls.append(u) }
        for t in other.tags where !into.tags.contains(t) { into.tags.append(t) }
        into.created = min(into.created, other.created)
        into.favourite = into.favourite || other.favourite
        if let n = other.field(.notes)?.value, !n.isEmpty, let i = into.fields.firstIndex(where: { $0.purpose == .notes }) {
            let mine = into.fields[i].value
            if mine.isEmpty { into.fields[i].value = n }
            else if mine != n, mine.range(of: n) == nil {
                into.fields[i].value = mine + Data("\n\nFrom \(other.source?.app ?? "import"):\n".utf8) + n
            }
        }
        // The one-time code survives whichever source won: a browser row has no code field at all.
        if let o = other.field(.otp), !o.value.isEmpty {
            if let i = into.fields.firstIndex(where: { $0.purpose == .otp }) { if into.fields[i].value.isEmpty { into.fields[i].value = o.value } }
            else { into.fields.append(o) }
        }
        for f in other.fields where f.purpose == nil && !into.fields.contains(where: { $0.label == f.label && $0.value == f.value }) {
            into.fields.append(f)
        }
    }
}
