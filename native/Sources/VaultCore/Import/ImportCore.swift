import Foundation

/// P21 import, I1, the pure part (`specs/import-spec.md` sections 2 to 4 and 6). Parsers turn an export's bytes into
/// store items; nothing here touches the disk, the keychain or the network, so the whole folder can later run inside
/// the sandboxed helper. Counts and format names are the only things any caller may log.
public struct ImportLimits: Sendable {
    public var maxBytes = 512 * 1024 * 1024
    public var maxItems = 200_000
    public var maxJSONDepth = 64
    public init() {}
}

public enum ImportError: Error, Equatable, CustomStringConvertible {
    /// The one message the user sees for any bad input: nothing is imported.
    case unreadable(String)
    case tooLarge
    case unknownFormat
    /// A message the helper process already wrote for the user.
    case reader(String)

    public var description: String {
        switch self {
        case .unreadable(let why): "This file could not be read (\(why)). Nothing was imported."
        case .tooLarge: "This file is over the import limit. Nothing was imported."
        case .unknownFormat: "This file is not an export Hushporter knows. Nothing was imported."
        case .reader(let message): message
        }
    }
}

/// What one source gave: the items, and counts of what was left out and why (shown on the review panel).
public struct ImportBatch: Equatable, Sendable {
    public var format: ImportFormat
    public var items: [VaultItem] = []
    public var skipped: [String: Int] = [:]
    /// Attachment bytes by `StoreChange.fileKey(item, attachment)`, written in the same transaction as the items.
    public var files: [String: Data] = [:]
    /// True when the source has change dates, which decides which password wins in the merger (spec section 4).
    public var dated: Bool
    /// Set by the generic CSV reader: which column became what, and whether that came from header names or a guess
    /// from the cells. The review shows it; a guess from content is never stored until the user accepts it.
    public var columns: ColumnReport?
    public init(format: ImportFormat, dated: Bool) { self.format = format; self.dated = dated }
    mutating func skip(_ why: String) { skipped[why, default: 0] += 1 }
}

public enum ImportFormat: String, Codable, Sendable, CaseIterable {
    case appleCSV, chromeCSV, firefoxCSV, bitwardenCSV, bitwardenJSON, onePUX, genericCSV, chromiumDirect
    case onePasswordCSV, keepassxcCSV, protonPassJSON

    /// The source app's name for the item's `source` record and the review panel.
    public var app: String {
        switch self {
        case .appleCSV: "Apple Passwords"
        case .chromeCSV, .chromiumDirect: "Chrome"
        case .firefoxCSV: "Firefox"
        case .bitwardenCSV, .bitwardenJSON: "Bitwarden"
        case .onePUX, .onePasswordCSV: "1Password"
        case .keepassxcCSV: "KeePassXC"
        case .protonPassJSON: "Proton Pass"
        case .genericCSV: "CSV file"
        }
    }
}

/// Detection runs through the reader registry (`ImportReaders`): each reader looks at the file name and the first
/// bytes, and a file is recognised by its first line, never by its name alone.
public enum ImportDetect {
    /// What detection needs to see: the first megabyte, or a whole ZIP, whose directory sits at its end (a 1PUX).
    public static func head(_ data: Data) -> Data { data.starts(with: [0x50, 0x4B, 0x03, 0x04]) ? data : data.prefix(1 << 20) }

    public static func format(of data: Data, name: String? = nil) -> ImportFormat? { ImportReaders.detect(name: name, head: data) }

    /// The first line of a CSV as lower-cased, trimmed column names; nil when the head is not CSV.
    static func csvHeader(_ data: Data) -> [String]? {
        guard let rows = try? CSV.parse(data.prefix(4096) + Data("\n".utf8), maxRows: 1), let header = rows.first else { return nil }
        return header.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
    }
}

/// RFC 4180 with what real exports add: a UTF-8 byte-order mark, CRLF or LF, quoted fields holding newlines and
/// doubled quotes. A quote left open at the end, or a row longer than any sane export, is unreadable, never guessed.
public enum CSV {
    public static func parse(_ data: Data, maxRows: Int = Int.max, maxFields: Int = 512) throws -> [[String]] {
        var bytes = [UInt8](data)
        if bytes.starts(with: [0xEF, 0xBB, 0xBF]) { bytes.removeFirst(3) }
        var rows: [[String]] = [], row: [String] = [], field: [UInt8] = []
        var quoted = false, i = 0
        // Where we are, for errors: a line and a column, never a value.
        var line = 1, lineStart = 0, quoteAt = (line: 1, column: 1), fieldAt = (line: 1, column: 1)
        func endField() throws {
            guard let s = String(bytes: field, encoding: .utf8) else { throw ImportError.unreadable("not UTF-8, line \(fieldAt.line), column \(fieldAt.column)") }
            row.append(s); field.removeAll(keepingCapacity: true)
            if row.count > maxFields { throw ImportError.unreadable("too many columns, line \(line)") }
        }
        func endRow() throws {
            try endField()
            if !(row.count == 1 && row[0].isEmpty) { rows.append(row) }
            row = []
        }
        while i < bytes.count {
            let b = bytes[i]
            if field.isEmpty && !quoted { fieldAt = (line, i - lineStart + 1) }
            if quoted {
                if b == 0x22 {
                    if i + 1 < bytes.count, bytes[i + 1] == 0x22 { field.append(0x22); i += 2; continue }
                    quoted = false
                } else { field.append(b) }
            } else {
                switch b {
                case 0x22 where field.isEmpty: quoted = true; quoteAt = (line, i - lineStart + 1)
                case 0x2C: try endField()
                case 0x0D where i + 1 < bytes.count && bytes[i + 1] == 0x0A: try endRow(); i += 1
                case 0x0A, 0x0D: try endRow()
                default: field.append(b)
                }
                if rows.count >= maxRows { return rows }
            }
            if bytes[i] == 0x0A || (bytes[i] == 0x0D && !(i + 1 < bytes.count && bytes[i + 1] == 0x0A)) { line += 1; lineStart = i + 1 }
            i += 1
        }
        guard !quoted else { throw ImportError.unreadable("a quoted field never ends, opened at line \(quoteAt.line), column \(quoteAt.column)") }
        if !field.isEmpty || !row.isEmpty { try endRow() }
        return rows
    }

    /// Rows as dictionaries keyed by the lower-cased header names.
    static func records(_ data: Data, limits: ImportLimits) throws -> [[String: String]] {
        guard data.count <= limits.maxBytes else { throw ImportError.tooLarge }
        let rows = try parse(data)
        guard let header = rows.first?.map({ $0.trimmingCharacters(in: .whitespaces).lowercased() }) else { return [] }
        guard rows.count - 1 <= limits.maxItems else { throw ImportError.tooLarge }
        return rows.dropFirst().map { r in
            var d: [String: String] = [:]
            for (k, v) in zip(header, r) where !v.isEmpty { d[k] = v }
            return d
        }
    }
}

/// The host as the merger compares it (spec section 4): lower case, no `www.`, port kept. Anything without a host
/// (an Android app id, a bare word) is kept as it is, lower-cased.
public enum ImportURL {
    public static func key(_ raw: String) -> String? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        let withScheme = s.contains("://") ? s : "https://" + s
        guard let c = URLComponents(string: withScheme), var host = c.host?.lowercased(), !host.isEmpty else { return s.lowercased() }
        if host.hasPrefix("www.") { host.removeFirst(4) }
        return c.port.map { "\(host):\($0)" } ?? host
    }

    /// The URL to store: https added when the export left the scheme off, so fill and health can read it.
    public static func stored(_ raw: String) -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return s.contains("://") || s.isEmpty ? s : "https://" + s
    }
}

/// One-time codes. Exports give an `otpauth://` URI (Apple, 1Password) or a bare base32 secret (Bitwarden, some CSVs).
/// Both are stored as an `otpauth://totp` URI; anything else is not a code and is not stored as one.
public enum OTP {
    public static func uri(_ raw: String, label: String) -> String? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.lowercased().hasPrefix("otpauth://") {
            // Read by hand, not with URLComponents: its parse gave nil inside the helper's sandbox and every code was dropped.
            let rest = s.dropFirst("otpauth://".count)
            let host = rest.prefix { $0 != "/" && $0 != "?" }.lowercased()
            let query = rest.split(separator: "?", maxSplits: 1).dropFirst().first ?? ""
            let secret = query.split(separator: "&").first { $0.lowercased().hasPrefix("secret=") }.map { String($0.dropFirst(7)) }
            guard ["totp", "hotp"].contains(host), let secret, isBase32(secret) else { return nil }
            return s
        }
        if s.lowercased().hasPrefix("steam://") { return nil }
        let secret = s.replacingOccurrences(of: " ", with: "").uppercased()
        guard isBase32(secret) else { return nil }
        var c = URLComponents()
        c.scheme = "otpauth"; c.host = "totp"; c.path = "/" + label
        c.queryItems = [URLQueryItem(name: "secret", value: secret)]
        return c.string
    }

    static func isBase32(_ s: String) -> Bool {
        let t = s.uppercased().trimmingCharacters(in: CharacterSet(charactersIn: "="))
        return t.count >= 16 && t.allSatisfy { "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".contains($0) }
    }
}
