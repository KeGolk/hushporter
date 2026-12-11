import Foundation

/// What the main process sends the sandboxed helper, and what comes back (import spec section 6). Bytes in, items
/// out; the helper never sees a key (Chromium values come back still encrypted) and never touches a file.
public enum ImportHelperRequest: Codable, Sendable {
    case parse(format: ImportFormat, bytes: Data, mapping: [String: ImportColumn]?)
    /// Bitwarden "Password protected": the password typed in our panel travels with the bytes.
    case bitwardenEncrypted(bytes: Data, password: Data)
    case chromium(db: Data, walBytes: Int)
    case detect(head: Data)
    /// `detect` with the file's name as a hint; the first bytes still decide.
    case detectNamed(name: String, head: Data)
    /// S72 scanner: search these files for secrets. Findings come back as byte ranges, never values. `key`: the scan key
    /// for fingerprints, which travels in and never out. `decoys`: SHA-256 hex of the planted decoys, which are skipped.
    case find(files: [FindFileWire], key: Data?, decoys: [String])
}

public enum ImportHelperReply: Codable, Sendable, Equatable {
    case batch(items: [VaultItem], skipped: [String: Int], files: [String: Data], dated: Bool, format: ImportFormat, columns: ColumnReport?)
    case chromiumRows([ChromiumRowWire])
    case format(ImportFormat?)
    case failure(String)
    case found([FindResultWire])

    public static func handle(_ r: ImportHelperRequest) throws -> ImportHelperReply {
        switch r {
        case .parse(let f, let bytes, let mapping): return .init(try ImportParse.parse(bytes, as: f, mapping: mapping))
        case .bitwardenEncrypted(let bytes, let pw): return .init(try ImportParse.parse(try BitwardenEncrypted.open(bytes, password: pw), as: .bitwardenJSON))
        case .chromium(let db, let wal): return .chromiumRows(try Chromium.rows(db: db, walBytes: wal).map(ChromiumRowWire.init))
        case .detect(let head): return .format(ImportDetect.format(of: head))
        case .detectNamed(let name, let head): return .format(ImportDetect.format(of: head, name: name))
        case .find(let files, let key, let decoys): return .found(try FindCore.run(files: files, key: key, decoys: decoys))
        }
    }

    init(_ b: ImportBatch) { self = .batch(items: b.items, skipped: b.skipped, files: b.files, dated: b.dated, format: b.format, columns: b.columns) }

    /// Back to a batch in the main process.
    public var batch: ImportBatch? {
        guard case .batch(let items, let skipped, let files, let dated, let format, let columns) = self else { return nil }
        var b = ImportBatch(format: format, dated: dated)
        b.items = items; b.skipped = skipped; b.files = files; b.columns = columns
        return b
    }
}

/// `Chromium.Row` across the process boundary.
public struct ChromiumRowWire: Codable, Sendable, Equatable {
    public var origin, action, username, realm: String
    public var password: Data
    public var created, modified: Int64
    public var neverSave: Bool
    public var note: Data?
    init(_ r: Chromium.Row) {
        origin = r.origin; action = r.action; username = r.username; realm = r.realm; password = r.password
        created = r.created; modified = r.modified; neverSave = r.neverSave; note = r.note
    }
    public var row: Chromium.Row {
        Chromium.Row(origin: origin, action: action, username: username, realm: realm, password: password, created: created,
                     modified: modified, neverSave: neverSave, note: note)
    }
}

/// The main process's side: start the helper, send one request, read one reply, with a time limit.
public enum ImportHelper {
    public static func run(_ request: ImportHelperRequest, helper: URL, timeout: TimeInterval = 150) throws -> ImportHelperReply {
        let enc = PropertyListEncoder()
        enc.outputFormat = .binary
        let input = try enc.encode(request)
        let p = Process()
        p.executableURL = helper
        p.environment = [:]
        let stdin = Pipe(), stdout = Pipe()
        p.standardInput = stdin; p.standardOutput = stdout; p.standardError = FileHandle.nullDevice
        try p.run()
        let timer = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
        defer { timer.cancel() }
        // Write on another thread: a large request would fill the pipe while the helper's reply fills the other.
        let writer = Thread { stdin.fileHandleForWriting.write(input); try? stdin.fileHandleForWriting.close() }
        writer.start()
        let out = stdout.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0, out.count >= 4 else { throw ImportError.unreadable("the reader stopped") }
        let n = Int(out.prefix(4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.bigEndian)
        guard out.count == 4 + n, let reply = try? PropertyListDecoder().decode(ImportHelperReply.self, from: out.dropFirst(4)) else {
            throw ImportError.unreadable("the reader's reply is broken")
        }
        if case .failure(let message) = reply { throw ImportError.reader(message) }
        return reply
    }
}
