import Foundation

/// One file the main process sends the sandboxed helper to be searched (spec section 8): the bytes and the path under the
/// home folder, which is all the helper needs to pick the file's parser. The helper opens nothing itself.
public struct FindFileWire: Codable, Sendable, Equatable {
    public var id: Int
    public var path: String
    /// Read the file as this catalog source although it sits elsewhere.
    public var source: String?
    public var bytes: Data

    public init(id: Int, path: String, source: String? = nil, bytes: Data) {
        self.id = id; self.path = path; self.source = source; self.bytes = bytes
    }
}

/// Why the helper did not search a file.
public enum FindSkip: String, Codable, Sendable { case tooLarge, binary }

/// What came back for one file: findings (ranges, kinds and names, never values) or the reason it was left out. A file with
/// nothing in it has no result.
public struct FindResultWire: Codable, Sendable, Equatable {
    public var id: Int
    public var findings: [SecretFinding]
    public var skipped: FindSkip?

    public init(id: Int, findings: [SecretFinding] = [], skipped: FindSkip? = nil) {
        self.id = id; self.findings = findings; self.skipped = skipped
    }
}

/// The helper's `.find` request: the limits of spec section 8 and the finder over each file in the batch.
public enum FindCore {
    /// One call: 64 MB and 4096 files at most. More is a mistake in the caller, not a file to skip.
    public static let maxBatchBytes = 64 << 20
    public static let maxBatchFiles = 4096
    /// A NUL byte in the first 8 KB means a binary file.
    public static let sniff = 8192

    public static func run(files: [FindFileWire], key: Data?, decoys: [String] = []) throws -> [FindResultWire] {
        guard files.count <= maxBatchFiles, files.reduce(0, { $0 + $1.bytes.count }) <= maxBatchBytes else {
            throw ImportError.reader("That batch of files is over the limit. Nothing was searched.")
        }
        var out: [FindResultWire] = []
        let hashes = Set(decoys)
        for f in files {
            if f.bytes.count > Finder.maxFile { out.append(FindResultWire(id: f.id, skipped: .tooLarge)); continue }
            if f.bytes.prefix(sniff).contains(0) { out.append(FindResultWire(id: f.id, skipped: .binary)); continue }
            let found = Finder.detect(path: f.path, data: f.bytes, source: f.source, key: key, decoys: hashes)
            if !found.isEmpty { out.append(FindResultWire(id: f.id, findings: found)) }
        }
        return out
    }
}
