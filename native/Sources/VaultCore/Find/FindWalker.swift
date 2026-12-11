import Darwin
import Foundation

/// What to scan. `quick`: the known places (spec 4.1), about five seconds. `folders`: the given folders and nothing else.
/// `everything`: the known places and then the whole home folder (spec 4.2).
public enum FindScope: Equatable, Sendable {
    case quick
    case folders([String])
    case everything
}

/// The most one scan reads: a number of files and of bytes. When it is reached the scan stops and says so.
public struct FindBudget: Equatable, Sendable {
    public var maxFiles: Int
    public var maxBytes: Int
    public init(maxFiles: Int, maxBytes: Int) { self.maxFiles = maxFiles; self.maxBytes = maxBytes }
    public static let quick = FindBudget(maxFiles: 2_000, maxBytes: 128 << 20)
    public static let wide = FindBudget(maxFiles: 500_000, maxBytes: 8 << 30)

    public static func `default`(for scope: FindScope) -> FindBudget { scope == .quick ? .quick : .wide }
}

/// What a scan looked at. Counts only.
public struct FindStats: Codable, Equatable, Sendable {
    public var files = 0
    public var bytes = 0
    /// Over 2 MB: not read.
    public var tooLarge = 0
    /// A NUL byte in the first 8 KB: searched by nobody.
    public var binary = 0
    /// Could not be opened or read.
    public var unreadable = 0
    /// Not a regular file (a device, a socket, a FIFO) or a symlink: never opened for reading.
    public var skipped = 0
    public var budgetReached = false
    public init() {}
}

/// The walker (spec section 8): regular files only, opened with `O_NOFOLLOW | O_NONBLOCK` so a symlink is never followed
/// and a FIFO never blocks, device files skipped, one file system, a budget per scan. It reads bytes and hands them to a
/// callback; it knows no secret and runs no regex. Every directory is entered through the descriptor of its parent with
/// `O_NOFOLLOW`, so a symlink cannot lead it out of the tree it was given.
public final class FindWalker {
    private let budget: FindBudget
    private let cat = FindCatalog.shared
    private(set) var stats = FindStats()
    private var stopped = false
    private var rootDev: dev_t = 0
    private var seen = Set<String>()
    private let visit: (_ rel: String, _ bytes: Data) -> Void
    private let skipDirs: Set<String>
    private let skipPaths: Set<String>

    /// Parsers the finder has; a catalog source with another parser (SQLite, git, the password managers) is not read here.
    static let readable: Set<String> = ["xml-lines", "dotenv", "shell", "ini", "properties", "npmrc", "netrc", "toml", "yaml-lines", "json",
                                        "jsonc", "git-credentials", "whole-file", "pem"]
    /// Extensions that are never text, so the walk does not open them.
    static let binaryExtensions: Set<String> = ["png", "jpg", "jpeg", "gif", "heic", "webp", "ico", "icns", "mp3", "m4a", "wav", "aac", "flac", "mp4",
        "mov", "m4v", "mkv", "avi", "zip", "gz", "tgz", "bz2", "xz", "7z", "rar", "dmg", "pkg", "iso", "so", "dylib", "o", "a", "class", "jar", "pyc",
        "woff", "woff2", "ttf", "otf", "pdf", "sqlite", "sqlite3", "db", "p12", "pfx", "jks", "keystore", "car", "nib", "psd", "ai"]

    public init(budget: FindBudget, visit: @escaping (_ rel: String, _ bytes: Data) -> Void) {
        self.budget = budget; self.visit = visit
        var dirs = Set(FindCatalog.shared.rules.walk.skipDirs)
        // `.gradle/caches` and the like are paths, not names.
        let paths = dirs.filter { $0.contains("/") }
        dirs.subtract(paths)
        skipDirs = dirs
        // Agent transcripts are F2's: they would flood the walk with what agents saw, not what a person left in a file.
        let stores = FindCatalog.shared.source(id: "agent-stores")?.paths ?? []
        skipPaths = Set(stores).union(paths)
    }

    /// Runs one scan of `home` and returns what it looked at.
    public func run(home: String, scope: FindScope) -> FindStats {
        guard let real = realPath(home), let root = openDir(at: AT_FDCWD, real) else { return stats }
        defer { close(root) }
        var st = stat()
        if fstat(root, &st) == 0 { rootDev = st.st_dev }
        switch scope {
        case .quick: knownPlaces(root)
        case .everything: knownPlaces(root); walk(root, prefix: "", depth: 0)
        case .folders(let list):
            for f in list where !stopped {
                guard let r = realPath(f) else { stats.unreadable += 1; continue }
                var s = stat()
                guard stat(r, &s) == 0 else { stats.unreadable += 1; continue }
                let prefix = r == real ? "" : (r.hasPrefix(real + "/") ? String(r.dropFirst(real.count + 1)) : r)
                if s.st_mode & S_IFMT == S_IFDIR {
                    guard let fd = openDir(at: AT_FDCWD, r) else { stats.unreadable += 1; continue }
                    var d = stat()
                    if fstat(fd, &d) == 0 { rootDev = d.st_dev }
                    walk(fd, prefix: prefix, depth: 0)
                    close(fd)
                } else {
                    let parent = (r as NSString).deletingLastPathComponent
                    guard let pfd = openDir(at: AT_FDCWD, parent) else { stats.unreadable += 1; continue }
                    readFile(pfd, name: (r as NSString).lastPathComponent, rel: prefix)
                    close(pfd)
                }
            }
        }
        return stats
    }

    // MARK: known places

    private func knownPlaces(_ root: Int32) {
        for s in cat.sources where s.group != "history" && Self.readable.contains(s.parser) {
            for p in s.paths where p != "**" {
                if stopped { return }
                expand(root, comps: p.split(separator: "/").map(String.init), prefix: "", isSSH: s.id == "ssh-keys")
            }
        }
    }

    /// The files a catalog pattern names, `*` expanded inside one path component.
    private func expand(_ dir: Int32, comps: [String], prefix: String, isSSH: Bool) {
        guard let head = comps.first, !stopped else { return }
        let rest = Array(comps.dropFirst())
        let names: [String]
        if head.contains("*") { names = listing(dir).filter { FindCatalog.wild(Array(head.utf8), Array($0.utf8)) }.sorted() } else { names = [head] }
        for n in names {
            let rel = prefix.isEmpty ? n : prefix + "/" + n
            if rest.isEmpty {
                if isSSH, n.hasSuffix(".pub") { continue }
                readFile(dir, name: n, rel: rel)
            } else if let fd = openDir(at: dir, n) {
                if sameDevice(fd) { expand(fd, comps: rest, prefix: rel, isSSH: isSSH) }
                close(fd)
            }
        }
    }

    // MARK: the whole folder

    private func walk(_ dir: Int32, prefix: String, depth: Int) {
        guard depth < 40, !stopped else { return }
        var files: [String] = [], codeDirs: [String] = [], otherDirs: [String] = []
        for n in listing(dir).sorted() {
            let rel = prefix.isEmpty ? n : prefix + "/" + n
            var st = stat()
            guard fstatat(dir, n, &st, AT_SYMLINK_NOFOLLOW) == 0 else { stats.unreadable += 1; continue }
            switch st.st_mode & S_IFMT {
            case S_IFREG: files.append(n)
            case S_IFDIR:
                if prefix.isEmpty, cat.rules.walk.skipHomeChildren.contains(n) { continue }
                if skipDirs.contains(n) || skipPaths.contains(rel) || st.st_dev != rootDev { continue }
                var g = stat()
                if fstatat(dir, n + "/.git", &g, AT_SYMLINK_NOFOLLOW) == 0 { codeDirs.append(n) } else { otherDirs.append(n) }
            default: stats.skipped += 1   // a symlink, FIFO, socket or device
            }
        }
        // A .git folder holds only its config here: the objects are git history, which is another source.
        let inGit = prefix == ".git" || prefix.hasSuffix("/.git")
        for n in files {
            if stopped { return }
            let rel = prefix.isEmpty ? n : prefix + "/" + n
            if inGit && n != "config" { continue }
            if skipPaths.contains(rel) { continue }
            let ext = n.contains(".") ? String(n.split(separator: ".").last ?? "").lowercased() : ""
            if Self.binaryExtensions.contains(ext) { continue }
            readFile(dir, name: n, rel: rel)
        }
        for n in codeDirs + otherDirs {
            if stopped { return }
            let rel = prefix.isEmpty ? n : prefix + "/" + n
            if inGit && n != "config" { continue }
            if let fd = openDir(at: dir, n) {
                walk(fd, prefix: rel, depth: depth + 1)
                close(fd)
            } else { stats.unreadable += 1 }
        }
    }

    // MARK: files and directories

    /// The names in a directory, without `.` and `..`. Names that are not valid UTF-8 are left out.
    private func listing(_ dir: Int32) -> [String] {
        let copy = dup(dir)
        guard copy >= 0, let d = fdopendir(copy) else { if copy >= 0 { close(copy) }; return [] }
        defer { closedir(d) }
        rewinddir(d)
        var out: [String] = []
        while let e = readdir(d) {
            let name = withUnsafePointer(to: &e.pointee.d_name) { $0.withMemoryRebound(to: UInt8.self, capacity: Int(NAME_MAX) + 1) { p in
                String(validatingCString: UnsafeRawPointer(p).assumingMemoryBound(to: CChar.self))
            } }
            if let name, name != ".", name != ".." { out.append(name) }
        }
        return out
    }

    private func openDir(at dir: Int32, _ name: String) -> Int32? {
        let fd = openat(dir, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        return fd >= 0 ? fd : nil
    }

    private func sameDevice(_ fd: Int32) -> Bool {
        var st = stat()
        return fstat(fd, &st) == 0 && st.st_dev == rootDev
    }

    private func realPath(_ p: String) -> String? {
        let expanded = (p as NSString).expandingTildeInPath
        guard let r = realpath(expanded, nil) else { return nil }
        defer { free(r) }
        return String(cString: r)
    }

    /// Reads one regular file, once per path: `O_NOFOLLOW` (a symlink fails), `O_NONBLOCK` (a FIFO cannot hold the scan),
    /// and the file type checked on the open descriptor, not on the name.
    private func readFile(_ dir: Int32, name: String, rel: String) {
        guard !seen.contains(rel) else { return }
        if stats.files >= budget.maxFiles || stats.bytes >= budget.maxBytes { stats.budgetReached = true; stopped = true; return }
        let fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            // ENOENT is a known place that is not there; ELOOP is a symlink we refuse; neither is an error to report.
            if errno != ENOENT && errno != ELOOP && errno != ENOTDIR { stats.unreadable += 1 } else if errno == ELOOP { stats.skipped += 1 }
            return
        }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0 else { stats.unreadable += 1; return }
        guard st.st_mode & S_IFMT == S_IFREG else { stats.skipped += 1; return }
        seen.insert(rel)
        if st.st_size > Finder.maxFile { stats.tooLarge += 1; return }
        if st.st_size == 0 { return }
        var data = Data(count: Int(st.st_size))
        var got = 0
        let ok = data.withUnsafeMutableBytes { (buf: UnsafeMutableRawBufferPointer) -> Bool in
            while got < buf.count {
                let n = read(fd, buf.baseAddress! + got, buf.count - got)
                if n < 0 { if errno == EINTR || errno == EAGAIN { continue }; return false }
                if n == 0 { break }
                got += n
            }
            return true
        }
        guard ok else { stats.unreadable += 1; return }
        data.removeSubrange(got...)
        stats.files += 1
        stats.bytes += got
        visit(rel, data)
    }
}

/// A scan: the walker feeding batches to a detector (the sandboxed helper in the CLI, `FindCore.run` in tests).
public enum FindScan {
    public struct Result: Sendable {
        public var findings: [SecretFinding]
        public var stats: FindStats
    }

    /// `detect` gets a batch of files and returns what it found. Batches stay under `batchBytes` and 256 files.
    public static func run(home: String, scope: FindScope, budget: FindBudget? = nil, key: Data?, batchBytes: Int = 16 << 20,
                           detect: @escaping ([FindFileWire]) throws -> [FindResultWire]) throws -> Result {
        var batch: [FindFileWire] = []
        var batchSize = 0
        var findings: [SecretFinding] = []
        var skipped = (tooLarge: 0, binary: 0)
        var failure: Error?
        var nextID = 0
        func flush() {
            guard failure == nil, !batch.isEmpty else { batch = []; batchSize = 0; return }
            do {
                for r in try detect(batch) {
                    findings += r.findings
                    switch r.skipped { case .tooLarge?: skipped.tooLarge += 1; case .binary?: skipped.binary += 1; case nil: break }
                }
            } catch { failure = error }
            batch = []; batchSize = 0
        }
        let walker = FindWalker(budget: budget ?? .default(for: scope)) { rel, bytes in
            batch.append(FindFileWire(id: nextID, path: rel, bytes: bytes)); nextID += 1
            batchSize += bytes.count
            if batchSize >= batchBytes || batch.count >= 256 { flush() }
        }
        var stats = walker.run(home: home, scope: scope)
        flush()
        if let failure { throw failure }
        stats.tooLarge += skipped.tooLarge
        stats.binary += skipped.binary
        findings.sort { ($0.path, $0.start) < ($1.path, $1.start) }
        return Result(findings: findings, stats: stats)
    }
}
