import Foundation

/// What a reader is handed besides the bytes.
public struct ReadContext: Sendable {
    public var limits = ImportLimits()
    public var now = Date()
    /// Generic CSV only: the caller's mapping from header names to targets. Nil lets the reader work it out.
    public var mapping: [String: ImportColumn]?
    public init(limits: ImportLimits = ImportLimits(), now: Date = Date(), mapping: [String: ImportColumn]? = nil) {
        self.limits = limits; self.now = now; self.mapping = mapping
    }
}

/// One reader per export format (the table in `ImportReaders`). A reader looks at a file's name and first bytes to say
/// whether it is its format, and turns the whole file into the engine's item model. Both run in the sandboxed helper;
/// neither touches a disk, the keychain or the network. A reader's errors name the source, the line and the column,
/// and never a value from the file.
public protocol ImportReader: Sendable {
    var format: ImportFormat { get }
    /// The id of this format's row in `ImportCatalog`: one registry, two sides.
    var catalogID: String { get }
    /// True when the file looks like this format. `name` is the file's name when the caller has it (a hint, never the
    /// only evidence); `head` is the first bytes, up to a megabyte, or a whole ZIP.
    func detects(name: String?, head: Data) -> Bool
    func read(_ data: Data, _ context: ReadContext) throws -> ImportBatch
}

extension ImportReader {
    /// An error that says where in the file it went wrong. `ImportParse.parse` puts the source's name in front.
    func failure(_ what: String, line: Int? = nil, column: Int? = nil) -> ImportError {
        var at = ""
        if let line { at = ", line \(line)" + (column.map { ", column \($0)" } ?? "") }
        return .unreadable(what + at)
    }

    func csvRows(_ data: Data, _ limits: ImportLimits) throws -> [[String]] {
        guard data.count <= limits.maxBytes else { throw ImportError.tooLarge }
        return try CSV.parse(data)
    }
}

/// The registry the engine and the sandboxed helper both use. Order is detection order: the first reader that says yes
/// wins, so a reader whose signature is a subset of another's comes after it.
public enum ImportReaders {
    public static let all: [any ImportReader] = [
        OnePUXReader(), ProtonPassReader(), BitwardenJSONReader(),
        AppleCSVReader(), ChromeCSVReader(), FirefoxCSVReader(), BitwardenCSVReader(),
        OnePasswordCSVReader(), KeePassXCCSVReader(),
        GenericCSVReader(),
    ]

    /// The reader for a format. `chromiumDirect` has none: a browser's database is read with `Chromium`, not from a file.
    public static func reader(for format: ImportFormat) -> (any ImportReader)? { all.first { $0.format == format } }

    public static func detect(name: String?, head data: Data) -> ImportFormat? {
        // A ZIP is a 1PUX or nothing: its bytes are never read as text.
        if data.starts(with: [0x50, 0x4B, 0x03, 0x04]) { return OnePUXReader().detects(name: name, head: data) ? .onePUX : nil }
        return all.first { $0.detects(name: name, head: data) }?.format
    }
}

/// Which column of a CSV became what, for the review panel. Header names appear only where they matched a known
/// column name; for a guess from cells there are only column numbers, because the first row may be data.
public struct ColumnReport: Codable, Equatable, Sendable {
    public enum Basis: String, Codable, Sendable {
        /// Every mapped column was named by a header we know. Shown on the review, no extra step.
        case header
        /// At least one column was worked out from what its cells look like. Shown, and not stored until accepted.
        case content
    }
    public struct Column: Codable, Equatable, Sendable {
        /// 1-based, as a person counts columns.
        public var number: Int
        /// The header text, only for a header that matched a known name.
        public var name: String?
        public var target: ImportColumn
        /// Percent of the sampled rows that support the choice; 100 for a header we know.
        public var confidence: Int
        public init(number: Int, name: String?, target: ImportColumn, confidence: Int) {
            self.number = number; self.name = name; self.target = target; self.confidence = confidence
        }
    }
    public var hasHeader: Bool
    public var basis: Basis
    public var columns: [Column]
    public init(hasHeader: Bool, basis: Basis, columns: [Column]) { self.hasHeader = hasHeader; self.basis = basis; self.columns = columns }

    /// One line for the review panel: `columns guessed from content: 1 website, 2 username, 3 password`. No values.
    public var summary: String {
        let how = basis == .content ? "columns guessed from content" : "columns from the header"
        let parts = columns.sorted { $0.number < $1.number }.map { "\($0.number) \($0.target.label)" }
        return how + (hasHeader ? "" : ", no header row") + ": " + parts.joined(separator: ", ")
    }
}
