import CryptoKit
import Foundation

/// Append-only use log: names, commands and outcomes. Never a secret value.
public enum Audit {
    public static var dir: URL {
        #if DEBUG
        // The leak check's own folder. Compiled out of release, so an installed build cannot be pointed elsewhere.
        if let t = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"] { return URL(fileURLWithPath: t, isDirectory: true) }
        #endif
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/state/hushporter", isDirectory: true)
    }

    /// 0.2 kept its log and lists in ~/.local/state/askpass: each entry moves once, unless one by that name is here.
    public static func moveLegacy(from old: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/state/askpass", isDirectory: true),
                                  to new: URL = dir) {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: old.path) else { return }
        try? fm.createDirectory(at: new, withIntermediateDirectories: true)
        for n in names where !fm.fileExists(atPath: new.appendingPathComponent(n).path) {
            try? fm.moveItem(at: old.appendingPathComponent(n), to: new.appendingPathComponent(n))
        }
        if (try? fm.contentsOfDirectory(atPath: old.path))?.isEmpty == true { try? fm.removeItem(at: old) }
    }

    public struct Entry: Codable, Sendable {
        public var at: Date
        public var kind: String      // askpass | run | store | forget | unlock | lock
        public var key: String?      // key name, never its value
        public var program: String?
        public var command: String?
        public var outcome: String   // allowed | refused | cancelled | failed
        public var reason: String?
        /// S18: SHA-256 of the line before this one, so an edited or removed line breaks the chain. Nil on lines
        /// written before 0.4.16.
        public var prev: String?
        /// On a `store` line (2026-11-24): how the key came in (`cli add`, `cli add, pasted`, `cli add, from a file`,
        /// `window`, `import`, `restore`, `generated`), and for the CLI the name of the program that ran it (`zsh`,
        /// `claude`). Never its arguments, never the value.
        public var via: String?
        public var parent: String?
        /// The use pass (docs/specs/pass-design.md) that answered instead of a panel: its id, nothing else.
        public var pass: String?

        /// `values`: the keys the caller already holds, taken out of what was typed (`Audit.typed`).
        public init(kind: String, key: String? = nil, program: String? = nil, command: String? = nil, outcome: String, reason: String? = nil,
                    via: String? = nil, parent: String? = nil, pass: String? = nil, values: [(String, String)] = []) {
            self.at = Date(); self.kind = kind; self.key = key; self.program = program.map { Audit.typed($0, values: values) }
            self.command = command.map { Audit.typed($0, values: values, limit: 400) }; self.outcome = outcome
            self.reason = reason.map { Audit.typed($0, values: values) }
            self.via = via; self.parent = parent; self.pass = pass
        }

        /// The `store` line for one key: the name, how it came in and who ran it, nothing else.
        public static func stored(_ name: String, replacing: Bool, via: String, parent: String?) -> Entry {
            Entry(kind: "store", key: name, outcome: "allowed", reason: (replacing ? "replaced" : "added") + " in \(via)",
                  via: via, parent: parent.map { String(($0 as NSString).lastPathComponent.prefix(64)) })
        }
    }

    /// Text someone typed, as the log may hold it: the values given, in any form `ScrubNeedles.logSafe` knows, and then
    /// known token shapes are masked, and only then is it cut. Cut first, a value would leave its start.
    public static func typed(_ s: String, values: [(String, String)] = [], limit: Int = .max) -> String {
        let v = values.isEmpty ? s : ScrubNeedles(secrets: values.map { (name: $0.0, value: $0.1) }).logSafe(s)
        return String(String(decoding: Shapes.redact(Data(v.utf8)), as: UTF8.self).prefix(limit))
    }

    /// S18: signs the chain's head with a key only the installed hushporter binary can read. Nil in the gate, the
    /// MCP server and development builds: their lines are chained, and the next signed write covers them.
    nonisolated(unsafe) public static var headSigner: (@Sendable (Data) -> Data?)?

    static var file: URL { dir.appendingPathComponent("audit.jsonl") }
    static var headFile: URL { dir.appendingPathComponent("audit.head") }

    /// The signed head: where the last signed line ends, that line's hash, and the signature over both.
    public struct Head: Codable, Equatable, Sendable {
        public var end: Int
        public var hash: String
        public var mac: String
        public static func message(end: Int, hash: String) -> Data { Data("hushporter-audit-head:\(end):\(hash)".utf8) }
    }

    public static func sha256(_ d: some DataProtocol) -> String { SHA256.hash(data: Data(d)).map { String(format: "%02x", $0) }.joined() }

    public static func log(_ e: Entry) {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        log(e, file: file, headFile: headFile)
    }

    static func log(_ e: Entry, file: URL, headFile: URL) {
        let fm = FileManager.default
        // One writer at a time across processes: the chain needs the true last line.
        // Never through a symbolic or hard link into another file (OwnFile): such a line is dropped.
        let fd = OwnFile.open(file.path, read: true)
        guard fd >= 0 else { return }
        defer { close(fd) }
        flock(fd, LOCK_EX)
        defer { flock(fd, LOCK_UN) }
        let h = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        let size = (try? h.seekToEnd()) ?? 0
        var e = e
        e.prev = lastLine(h, size: size).map(sha256) ?? "start"
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        guard var line = try? enc.encode(e) else { return }
        line.append(0x0A)
        guard (try? h.write(contentsOf: line)) != nil else { return }
        if let sign = headSigner {
            let end = Int(size) + line.count, hash = sha256(line)
            if let mac = sign(Head.message(end: end, hash: hash)), let d = try? JSONEncoder().encode(Head(end: end, hash: hash, mac: mac.map { String(format: "%02x", $0) }.joined())) {
                let tmp = headFile.appendingPathExtension("tmp")
                if fm.createFile(atPath: tmp.path, contents: d, attributes: [.posixPermissions: 0o600]) { _ = rename(tmp.path, headFile.path) }
            }
        }
    }

    /// Item 2c: the file's last `count` lines (without newlines), read from the end in growing steps, so the cost
    /// follows the lines asked for, not the file's size.
    public static func tailLines(_ h: FileHandle, count: Int) -> [Data] {
        guard count > 0, let size = try? h.seekToEnd(), size > 0 else { return [] }
        var back: UInt64 = min(size, 16384)
        while true {
            try? h.seek(toOffset: size - back)
            guard let d = try? h.read(upToCount: Int(back)) else { return [] }
            var parts = d.split(separator: 0x0A, omittingEmptySubsequences: true)
            if back < size { parts = Array(parts.dropFirst()) }   // the first piece may be the end of a longer line
            if parts.count >= count || back == size { return parts.suffix(count).map { Data($0) } }
            back = min(size, back * 4)
        }
    }

    /// The file's last line with its newline, read from the end.
    static func lastLine(_ h: FileHandle, size: UInt64) -> Data? {
        guard size > 0 else { return nil }
        var back: UInt64 = min(size, 4096)
        while true {
            try? h.seek(toOffset: size - back)
            guard let d = try? h.read(upToCount: Int(back)) else { return nil }
            let body = d.dropLast()   // the line's own newline
            if let nl = body.lastIndex(of: 0x0A) { return Data(d[(nl + 1)...]) }
            if back == size { return d }
            back = min(size, back * 4)
        }
    }

    public struct Verdict: Equatable, Sendable {
        public var lines = 0
        public var legacy = 0            // before the chain started (pre-0.4.16)
        public var brokenAt: Int?        // 1-based line whose prev does not match
        public var signedThrough: Int?   // last line the signed head covers
        public var headProblem: String?
        public var ok: Bool { brokenAt == nil && headProblem == nil }
    }

    /// Walks the chain and checks the head. `checkMac` answers whether a head's signature is ours.
    public static func verify(_ data: Data, head: Head?, checkMac: (Head) -> Bool) -> Verdict {
        var v = Verdict()
        var prev: Data?
        var offset = 0
        var chained = false
        var headSeen = false
        for raw in data.split(separator: 0x0A, omittingEmptySubsequences: false).dropLast() {
            let line = Data(raw) + [0x0A]
            v.lines += 1
            offset += line.count
            let p = (try? JSONDecoder().decode(PrevOnly.self, from: Data(raw)))?.prev
            if let p {
                chained = true
                let want = prev.map(sha256) ?? "start"
                if p != want, v.brokenAt == nil { v.brokenAt = v.lines }
            } else if chained, v.brokenAt == nil {
                v.brokenAt = v.lines   // an unchained line after the chain began was put there by hand
            } else if !chained { v.legacy += 1 }
            if let head, head.end == offset {
                headSeen = true
                v.signedThrough = v.lines
                if head.hash != sha256(line) { v.headProblem = "the signed head does not match line \(v.lines)" }
            }
            prev = line
        }
        if chained {
            if let head {
                if !checkMac(head) { v.headProblem = "the head's signature is not ours" }
                else if !headSeen { v.headProblem = head.end > offset ? "the log is shorter than its signed head: lines were removed" : "no line ends where the signed head says" }
            } else { v.headProblem = "the signed head is missing" }
        }
        return v
    }

    struct PrevOnly: Decodable { var prev: String? }
}
