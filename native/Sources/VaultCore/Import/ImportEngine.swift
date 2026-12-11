import Darwin
import Foundation

/// The import folder and the honest cleanup of export files (import spec section 7).
public enum ImportFolder {
    /// `~/Library/Application Support/Hushporter/Import.noindex`: `.noindex` keeps Spotlight out [verify with mdfind],
    /// excluded from Time Machine, mode 0700.
    public static var defaultURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/Hushporter/Import.noindex", isDirectory: true)
    }

    @discardableResult
    public static func prepare(_ dir: URL = defaultURL) throws -> URL {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        var u = dir
        var v = URLResourceValues(); v.isExcludedFromBackup = true
        try u.setResourceValues(v)
        return dir
    }

    public struct Cleanup: Equatable, Sendable {
        public var deleted: Bool
        /// The file was in iCloud: iCloud keeps it in Recently Deleted for 30 days [verify]; the done panel says so.
        public var wasInICloud: Bool
        /// The file was outside our folder (dropped or chosen from elsewhere).
        public var wasOutsideFolder: Bool
    }

    public static func isInside(_ url: URL, _ folder: URL = defaultURL) -> Bool {
        url.standardizedFileURL.resolvingSymlinksInPath().path.hasPrefix(folder.standardizedFileURL.resolvingSymlinksInPath().path + "/")
    }

    /// Overwrite once with random bytes of the file's length, F_FULLFSYNC, truncate, unlink. Never the Trash. On APFS
    /// and SSDs this does not promise the old blocks are gone; FileVault is what makes them unreadable.
    public static func shred(_ url: URL, folder: URL = defaultURL) -> Cleanup {
        let icloud = (try? url.resourceValues(forKeys: [.isUbiquitousItemKey]))?.isUbiquitousItem ?? false
        let outside = !isInside(url, folder)
        let fd = open(url.path, O_WRONLY | O_NOFOLLOW)
        if fd >= 0 {
            var st = stat()
            if fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG {
                var left = Int(st.st_size)
                var chunk = [UInt8](repeating: 0, count: 64 * 1024)
                while left > 0 {
                    let n = min(left, chunk.count)
                    _ = SecRandomCopyBytes(kSecRandomDefault, n, &chunk)
                    guard write(fd, chunk, n) == n else { break }
                    left -= n
                }
                _ = fcntl(fd, F_FULLFSYNC)
                _ = ftruncate(fd, 0)
            }
            close(fd)
        }
        let gone = unlink(url.path) == 0 || !FileManager.default.fileExists(atPath: url.path)
        return Cleanup(deleted: gone, wasInICloud: icloud, wasOutsideFolder: outside)
    }
}

/// One place an import reads from.
public enum ImportInput {
    /// An export file: detected and parsed in the helper, and shredded at the end whatever happens.
    case file(URL)
    /// A source read with no file (a browser's own store, the linked Bitwarden). `preview` is what the review counts
    /// before the touch, nil when it can only be counted after it; `read` runs after the touch and gives the batch to
    /// write, or nil when the user said no (the macOS keychain prompt for a browser's Safe Storage key).
    case direct(app: String, preview: ImportBatch?, read: () throws -> ImportBatch?)
}

/// One import, with no UI in it: the panels pass `review` to the user and come back with the choices. Each file is
/// detected and parsed in the sandboxed helper, merged with the store's items, written in one transaction, and
/// shredded whether the user imports or cancels.
public enum ImportEngine {
    public struct Choices: Equatable, Sendable {
        public var replaceExisting = false
        /// Offers (from `ImportReview.apiKeys`) the user turned on, to become agent keys with `mode .ask`.
        public var agentKeys: [ImportReview.APIKeyOffer] = []
        /// The user saw the review's column mapping for a CSV whose columns were guessed from its cells, and accepted it.
        /// Without this a guessed mapping stores nothing.
        public var acceptGuessedColumns = false
        public init(replaceExisting: Bool = false, agentKeys: [ImportReview.APIKeyOffer] = [], acceptGuessedColumns: Bool = false) {
            self.replaceExisting = replaceExisting; self.agentKeys = agentKeys; self.acceptGuessedColumns = acceptGuessedColumns
        }
    }

    public struct Outcome: Equatable, Sendable {
        public var imported = 0
        public var byType: [ItemType: Int] = [:]
        public var cleanup: [Cleanup] = []
        public var agentKeys: [ImportReview.APIKeyOffer] = []
        public var cancelled = false
        /// The import stopped because a CSV's columns were a guess and the choices did not accept it. Nothing was stored.
        public var guessNotAccepted = false
        /// Direct sources the user did not let us read after the touch (the keychain prompt said Deny).
        public var notRead: [String] = []
        /// The review of what was written, with every value known: the done panel's counts and health.
        public var written: ImportReview?
        public typealias Cleanup = ImportFolder.Cleanup
        /// The CLI line (spec section 9): counts only, never names.
        public var summary: String {
            let files = "\(cleanup.filter(\.deleted).count) export file\(cleanup.count == 1 ? "" : "s") deleted"
            if cancelled { return "import cancelled; " + files }
            let parts = byType.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key.rawValue < $1.key.rawValue }
                .map { "\($0.value) \($0.key.rawValue)" }.joined(separator: ", ")
            return "imported \(imported) items (\(parts)); " + files + (notRead.isEmpty ? "" : "; not read: " + notRead.joined(separator: ", "))
        }
    }

    /// `password` is asked for only when a file turns out to be a password-protected Bitwarden export.
    public static func run(files: [URL], store: ItemStore, helper: URL, folder: URL = ImportFolder.defaultURL,
                           mapping: ((Data) -> [String: ImportColumn]?)? = nil, password: (() -> Data?)? = nil,
                           review: (ImportReview) -> Choices?) throws -> Outcome {
        try run(inputs: files.map(ImportInput.file), store: store, helper: helper, folder: folder, mapping: mapping,
                password: password, review: review)
    }

    /// `weak` scores one password (zxcvbn in the main process; nil leaves the weak count out). `keyNames` are the vault
    /// key names already taken, so an offered API key never gets one of them.
    public static func run(inputs: [ImportInput], store: ItemStore, helper: URL, folder: URL = ImportFolder.defaultURL,
                           mapping: ((Data) -> [String: ImportColumn]?)? = nil, password: (() -> Data?)? = nil,
                           weak: ((Data) -> Bool)? = nil, keyNames: Set<String> = [], review: (ImportReview) -> Choices?) throws -> Outcome {
        // Every file in our folder is shredded on the way out, whether the import lands, is cancelled or fails.
        let result = Result { try importAll(inputs, store: store, helper: helper, mapping: mapping, password: password, weak: weak, keyNames: keyNames, review: review) }
        let landed = (try? result.get()).map { !$0.cancelled } ?? false
        let cleanup = inputs.compactMap { i -> ImportFolder.Cleanup? in
            guard case .file(let f) = i else { return nil }
            // A file the user brought from elsewhere stays when nothing was imported: it may be their own backup.
            if !landed && !ImportFolder.isInside(f, folder) { return ImportFolder.Cleanup(deleted: false, wasInICloud: false, wasOutsideFolder: true) }
            return ImportFolder.shred(f, folder: folder)
        }
        var out = try result.get()
        out.cleanup = cleanup
        return out
    }

    static func importAll(_ inputs: [ImportInput], store: ItemStore, helper: URL, mapping: ((Data) -> [String: ImportColumn]?)?,
                          password: (() -> Data?)?, weak: ((Data) -> Bool)?, keyNames: Set<String>, review: (ImportReview) -> Choices?) throws -> Outcome {
        var out = Outcome()
        // (app, batch before the touch, how to read it after) in input order.
        var parts: [(app: String, preview: ImportBatch?, read: (() throws -> ImportBatch?)?)] = []
        for input in inputs {
            switch input {
            case .direct(let app, let preview, let read): parts.append((app, preview, read))
            case .file(let f):
                guard let b = try parseFile(f, helper: helper, mapping: mapping, password: password) else { out.cancelled = true; return out }
                parts.append((b.format.app, b, nil))
            }
        }
        let vault = try store.items()
        var shown = ImportReview(ImportMerge.merge(ordered(parts.compactMap(\.preview)), into: vault), existingKeyNames: keyNames, weak: weak)
        shown.sources = parts.compactMap { p in p.preview.map { .init(app: p.app, items: $0.items.count) } }
        shown.pending = parts.filter { $0.preview == nil }.map(\.app)
        shown.columnMaps = parts.compactMap { p in p.preview?.columns.map { .init(app: p.app, report: $0) } }
        guard let choices = review(shown) else { out.cancelled = true; return out }
        // A mapping worked out from the cells is a guess: the review showed it, and only an accepting answer stores it.
        if shown.hasGuessedColumns && !choices.acceptGuessedColumns { out.cancelled = true; out.guessNotAccepted = true; return out }

        // After the touch: the sources that could only be read now, and real values in place of sealed previews.
        var got: [(app: String, batch: ImportBatch)] = []
        for p in parts {
            guard let read = p.read else { got.append((p.app, p.preview!)); continue }
            if let b = try read() { got.append((p.app, b)) } else { out.notRead.append(p.app) }
        }
        let batches = ordered(got.map(\.batch))
        let merged = ImportMerge.merge(batches, into: vault, replaceExisting: choices.replaceExisting)
        var attached: [String: Data] = [:]
        for b in batches { attached.merge(b.files) { a, _ in a } }
        try store.commit(StoreChange(put: merged.put, addFiles: attached))
        var written = ImportReview(merged, existingKeyNames: keyNames, weak: weak)
        written.sources = got.map { .init(app: $0.app, items: $0.batch.items.count) }
        written.columnMaps = got.compactMap { g in g.batch.columns.map { .init(app: g.app, report: $0) } }
        out.written = written
        out.imported = merged.put.count
        out.byType = written.byType
        out.agentKeys = choices.agentKeys.filter { o in merged.put.contains { $0.id == o.item } }
        return out
    }

    /// One file through the helper. nil: the user cancelled the password a protected Bitwarden export asked for.
    static func parseFile(_ f: URL, helper: URL, mapping: ((Data) -> [String: ImportColumn]?)?, password: (() -> Data?)?) throws -> ImportBatch? {
        guard let bytes = FileManager.default.contents(atPath: f.path) else { throw ImportError.unreadable("the file is gone") }
        if BitwardenEncrypted.isPasswordProtected(bytes) {
            guard let pw = password?() else { return nil }
            guard let b = try ImportHelper.run(.bitwardenEncrypted(bytes: bytes, password: pw), helper: helper).batch else { throw ImportError.unknownFormat }
            return b
        }
        guard case .format(let detected) = try ImportHelper.run(.detectNamed(name: f.lastPathComponent, head: ImportDetect.head(bytes)), helper: helper) else { throw ImportError.unknownFormat }
        let format: ImportFormat
        var columns: [String: ImportColumn]?
        // No named format: a caller that allows generic CSVs gets one. Its header mapping, when the header names a
        // password column; otherwise the helper's own guess from the cells, which the review shows and the user accepts.
        if let detected { format = detected } else if let mapping { format = .genericCSV; columns = mapping(bytes) } else { throw ImportError.unknownFormat }
        guard let b = try ImportHelper.run(.parse(format: format, bytes: bytes, mapping: columns), helper: helper).batch else { throw ImportError.unknownFormat }
        return b
    }

    /// Source order for undated ties: direct reads and dated files, then undated ones (spec section 4). Stable.
    static func ordered(_ b: [ImportBatch]) -> [ImportBatch] {
        b.enumerated().sorted { ($0.element.dated ? 0 : 1, $0.offset) < ($1.element.dated ? 0 : 1, $1.offset) }.map(\.element)
    }
}
