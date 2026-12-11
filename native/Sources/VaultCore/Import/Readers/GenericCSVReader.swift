import Foundation

/// Any CSV with logins in it (spec section 2.8). Never chosen by detection: the engine falls back to it when no
/// named format matches. Columns come from, in this order, a mapping the caller gives, header names we know (a table of
/// synonyms in English, Serbian, German, French and Spanish, ignoring case, spaces and punctuation), or what the cells
/// look like: a website, an email address, a long random-looking string, a one-time code. The result, a `ColumnReport`,
/// goes to the review; a mapping worked out from cells is a guess and the engine does not store on a guess.
struct GenericCSVReader: ImportReader {
    var catalogID: String { "generic-csv" }
    var format: ImportFormat { .genericCSV }
    func detects(name: String?, head: Data) -> Bool { false }

    func read(_ data: Data, _ ctx: ReadContext) throws -> ImportBatch {
        let rows = try csvRows(data, ctx.limits)
        var b = ImportBatch(format: .genericCSV, dated: false)
        guard !rows.isEmpty else { throw ImportError.unknownFormat }
        let plan: Plan
        if let m = ctx.mapping { plan = Self.plan(from: m, header: rows[0]) }
        else if let g = ColumnGuesser.guess(rows) { plan = g }
        else { throw ImportError.unknownFormat }
        guard rows.count - (plan.hasHeader ? 1 : 0) <= ctx.limits.maxItems else { throw ImportError.tooLarge }
        b.columns = plan.report
        var byTarget: [ImportColumn: Int] = [:]
        for (i, t) in plan.target.sorted(by: { $0.key < $1.key }) where t != .skip && byTarget[t] == nil { byTarget[t] = i }
        for r in rows.dropFirst(plan.hasHeader ? 1 : 0) {
            func v(_ c: ImportColumn) -> String? { byTarget[c].flatMap { $0 < r.count && !r[$0].isEmpty ? r[$0] : nil } }
            guard v(.password) != nil || v(.username) != nil else { b.skip("empty row"); continue }
            var item = ImportParse.login(title: v(.title), url: v(.url), username: v(.username), password: v(.password), otp: v(.otp),
                                         notes: v(.notes), format: .genericCSV, now: ctx.now)
            item.tags = [v(.folder), v(.tags)].compactMap { $0 }.flatMap { $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) } }
            b.items.append(item)
        }
        return b
    }

    /// Which column is what, and the report that says so.
    struct Plan {
        var hasHeader: Bool
        var basis: ColumnReport.Basis
        var target: [Int: ImportColumn]
        var confidence: [Int: Int] = [:]
        var names: [Int: String] = [:]
        var report: ColumnReport {
            ColumnReport(hasHeader: hasHeader, basis: basis, columns: target.filter { $0.value != .skip }.sorted { $0.key < $1.key }.map {
                .init(number: $0.key + 1, name: names[$0.key], target: $0.value, confidence: confidence[$0.key] ?? 100)
            })
        }
    }

    /// A mapping the caller made: by header name, or by column number as `#3` (then the first row is data).
    static func plan(from mapping: [String: ImportColumn], header: [String]) -> Plan {
        let headerless = mapping.keys.contains { $0.hasPrefix("#") }
        var target: [Int: ImportColumn] = [:], names: [Int: String] = [:]
        let lower = header.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
        for (key, t) in mapping.sorted(by: { $0.key < $1.key }) {
            if key.hasPrefix("#") {
                if let n = Int(key.dropFirst()), n >= 1 { target[n - 1] = t }
            } else if let i = lower.firstIndex(of: key.trimmingCharacters(in: .whitespaces).lowercased()), target[i] == nil {
                target[i] = t; names[i] = lower[i]
            }
        }
        // Two columns for one target: the leftmost keeps it.
        var seen = Set<ImportColumn>()
        for i in target.keys.sorted() { if target[i] != .skip, !seen.insert(target[i]!).inserted { target[i] = .skip } }
        return Plan(hasHeader: !headerless, basis: .header, target: target, names: names)
    }
}

/// Works out columns from the cells. Deterministic and value-blind in what it reports: the result holds column
/// numbers, targets and percentages, plus a header's text only when that text is a name we know.
enum ColumnGuesser {
    static let sampleRows = 200

    static func guess(_ rows: [[String]]) -> GenericCSVReader.Plan? {
        guard let first = rows.first, first.count >= 2 else { return nil }
        let hits = first.map(ImportColumn.guess)
        let hasHeader = hits.contains { $0 != .skip } || (rows.count >= 2 && !first.contains(where: Shape.looksLikeData))
        let data = Array(rows.dropFirst(hasHeader ? 1 : 0).prefix(sampleRows))
        guard !data.isEmpty else { return nil }

        var plan = GenericCSVReader.Plan(hasHeader: hasHeader, basis: .header, target: [:])
        if hasHeader {
            for (i, h) in hits.enumerated() where h != .skip && !plan.target.values.contains(h) {
                plan.target[i] = h; plan.names[i] = first[i].trimmingCharacters(in: .whitespaces)
            }
            // A header that names the password column is the old behaviour exactly: no guessing beside it.
            if plan.target.values.contains(.password) { return plan }
        }
        plan.basis = .content
        func taken(_ t: ImportColumn) -> Bool { plan.target.values.contains(t) }
        func free(_ i: Int) -> Bool { plan.target[i] == nil }
        func cells(_ i: Int) -> [String] { data.compactMap { i < $0.count && !$0[i].isEmpty ? $0[i] : nil } }
        /// Share of a column's filled cells that satisfy `p`, in percent; 0 when fewer than a quarter of the rows are filled.
        func share(_ i: Int, _ p: (String) -> Bool) -> Int {
            let c = cells(i)
            guard !c.isEmpty, c.count * 4 >= data.count else { return 0 }
            return c.filter(p).count * 100 / c.count
        }
        func assign(_ t: ImportColumn, _ i: Int, _ pct: Int) { plan.target[i] = t; plan.confidence[i] = pct }
        func best(_ ok: (Int) -> Bool, score: (Int) -> Int) -> Int? {
            (0..<first.count).filter(ok).max { (score($0), $0) < (score($1), $1) }
        }

        if !taken(.otp), let i = best({ free($0) && share($0, Shape.looksLikeCode) >= 80 }, score: { share($0, Shape.looksLikeCode) }) {
            assign(.otp, i, share(i, Shape.looksLikeCode))
        }
        if !taken(.url), let i = best({ free($0) && share($0, Shape.looksLikeURL) >= 60 }, score: { share($0, Shape.looksLikeURL) }) {
            assign(.url, i, share(i, Shape.looksLikeURL))
        }
        if !taken(.username), let i = best({ free($0) && share($0, Shape.looksLikeEmail) >= 60 }, score: { share($0, Shape.looksLikeEmail) }) {
            assign(.username, i, share(i, Shape.looksLikeEmail))
        }
        // The password is the free column whose cells look most like random secrets: long, mixed, no spaces.
        func strength(_ i: Int) -> Int { cells(i).reduce(0) { $0 + min($1.count, 32) * Shape.classes($1) } / max(cells(i).count, 1) }
        if !taken(.password), let i = best({ free($0) && share($0, Shape.looksRandom) >= 60 }, score: strength) {
            assign(.password, i, share(i, Shape.looksRandom))
        }
        guard taken(.password) else { return nil }

        func noteish(_ i: Int) -> Bool { let c = cells(i); return !c.isEmpty && (c.contains { $0.contains("\n") } || c.reduce(0) { $0 + $1.count } / c.count > 40) }
        let urlColumn = plan.target.first { $0.value == .url }?.key
        if !taken(.username) {
            let pool = (0..<first.count).filter { free($0) && !noteish($0) && !cells($0).isEmpty }
            let after = pool.first { i in urlColumn.map { i > $0 } ?? false } ?? pool.first
            if let i = after { assign(.username, i, 50) }
        }
        if !taken(.title), let i = (0..<first.count).first(where: { free($0) && !noteish($0) && !cells($0).isEmpty }) { assign(.title, i, 50) }
        if !taken(.notes), let i = (0..<first.count).first(where: { free($0) && noteish($0) }) { assign(.notes, i, 50) }
        return plan
    }
}

/// What a cell looks like. Hand-written scans, no regular expressions: this runs in the sandboxed helper, where
/// Foundation's lazily loaded data is not always there.
enum Shape {
    static func looksLikeEmail(_ s: String) -> Bool {
        guard !s.contains(where: \.isWhitespace) else { return false }
        let parts = s.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, let dot = parts[1].lastIndex(of: "."), dot != parts[1].startIndex else { return false }
        return parts[1][parts[1].index(after: dot)...].count >= 2
    }

    static func looksLikeURL(_ s: String) -> Bool {
        guard !s.contains(where: \.isWhitespace), s.count <= 2048 else { return false }
        if let r = s.range(of: "://") { return !s[..<r.lowerBound].isEmpty && s[..<r.lowerBound].allSatisfy { $0.isLetter || $0 == "+" || $0 == "." || $0 == "-" } }
        guard !s.contains("@") else { return false }
        let host = s.prefix { $0 != "/" && $0 != "?" && $0 != "#" }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, labels.allSatisfy({ !$0.isEmpty }) else { return false }
        let tld = labels.last!.prefix { $0 != ":" }
        return tld.count >= 2 && tld.allSatisfy(\.isLetter) && host.allSatisfy { $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == ":" }
    }

    /// An `otpauth://` URI, or a base32 secret of 16 or more characters.
    static func looksLikeCode(_ s: String) -> Bool {
        if s.lowercased().hasPrefix("otpauth://") { return true }
        let t = s.replacingOccurrences(of: " ", with: "")
        return t.count >= 16 && t.allSatisfy { "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".contains($0) }
    }

    /// How many of lower case, upper case, digit and other (a symbol, or a letter from another alphabet's caseless script).
    static func classes(_ s: String) -> Int {
        var lower = false, upper = false, digit = false, other = false
        for c in s {
            if c.isNumber { digit = true } else if c.isLowercase { lower = true } else if c.isUppercase { upper = true } else { other = true }
        }
        return [lower, upper, digit, other].filter { $0 }.count
    }

    /// Eight or more characters, no spaces, not an address, a digit or a symbol in it, two or more kinds of character.
    static func looksRandom(_ s: String) -> Bool {
        guard s.count >= 8, s.count <= 256, !s.contains(where: \.isWhitespace), !looksLikeURL(s), !looksLikeEmail(s), !looksLikeCode(s) else { return false }
        return classes(s) >= 2 && s.contains { $0.isNumber || !($0.isLetter) }
    }

    static func looksLikeData(_ s: String) -> Bool { looksLikeURL(s) || looksLikeEmail(s) || looksRandom(s) || looksLikeCode(s) }
}
