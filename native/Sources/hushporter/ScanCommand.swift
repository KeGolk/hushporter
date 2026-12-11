import Foundation
import VaultCore

/// `scan [--staged | --push | --agents] [PATH...]` (S23): which files hold a vault value, by key name. Values are read
/// into this process, matched in every scrubber form and dropped; only paths and names are printed. `--staged` reads the
/// index (pre-commit), `--push` the commits a push sends (pre-push, refs on stdin), `--agents` the stores where agent
/// tools keep transcripts and state. `--install-hook` writes both git hooks. `--if-unlocked` skips quietly when the
/// vault is locked instead of asking (the mod's check after an agent edits a file).
@MainActor
enum ScanCommand {
    static let hookMark = "# hushporter scan hook"
    static let maxFile = 50 << 20
    /// Agent stores (Cursor's state.vscdb) can pass 1 GB; they are mapped, not read.
    static let maxStore = 4 << 30

    /// Where agent tools keep transcripts, state and paste caches (N3, research E): Claude Code, Codex, Cursor, Gemini.
    static var agentStores: [String] {
        let h = FileManager.default.homeDirectoryForCurrentUser.path
        return ["\(h)/.claude/projects", "\(h)/.claude/history.jsonl", "\(h)/.codex/sessions", "\(h)/.codex/history.jsonl",
                "\(h)/.codex/state_5.sqlite", "\(h)/Library/Application Support/Cursor/User/globalStorage/state.vscdb",
                "\(h)/Library/Application Support/Cursor/User/workspaceStorage", "\(h)/.cursor/projects", "\(h)/.gemini/tmp"]
            .filter { FileManager.default.fileExists(atPath: $0) }
    }

    static func run(_ args: [String]) -> Never {
        if args.first == "--install-hook" { installHook() }
        let staged = args.contains("--staged"), push = args.contains("--push"), agents = args.contains("--agents")
        let quiet = args.contains("--if-unlocked"), stdin = args.contains("--stdin")
        let paths = args.filter { !$0.hasPrefix("--") } + (agents ? agentStores : [])
        guard staged || push || stdin || !paths.isEmpty else { fail("usage: hushporter scan PATH... | --staged | --push | --agents | --install-hook", code: 64) }
        if Session.current() == nil {
            guard !quiet else { exit(0) }
            guard ConfirmFlow.present(symbol: "magnifyingglass", title: "Unlock your vault to scan?",
                                      subtitle: "Hushporter looks for your keys in these files and reports file and key names only.",
                                      rows: [("Scan", staged ? "files staged for commit in \(FileManager.default.currentDirectoryPath)"
                                                    : push ? "commits being pushed from \(FileManager.default.currentDirectoryPath)" : paths.joined(separator: ", "))],
                                      action: "Scan with Touch ID", reason: "scan files for your keys") else { fail("cancelled", code: 77) }
            try? Session.open(hours: Store.policy().settings.unlockHours)
            Audit.log(.init(kind: "unlock", outcome: "allowed", reason: "scan"))
        }
        // The Mac and Bitwarden passwords are left out: a scan says whether a file holds a value, so it would answer
        // guesses at a short password. API keys are too long to guess that way.
        let skip: Set<String> = [MacPassword.account, Sources.bitwardenMaster]
        let names = Keychain.accounts().filter { !skip.contains($0) }
        let scan = Scan(secrets: names.compactMap { n in Store.value(n).map { (name: n, value: $0) } })
        var files = 0
        var hits: [(String, [String])] = []
        let look = { (path: String, data: Data) in
            files += 1
            let n = scan.names(in: data)
            if !n.isEmpty { hits.append((path, n)) }
        }
        // The mod's check before an agent's edit lands: the new text arrives on stdin, never in a file or argv.
        if stdin { look("the edit", FileHandle.standardInput.readDataToEndOfFile()) }
        if staged { stagedFiles(look) }
        if push { pushedFiles(look) }
        for p in paths { walk((p as NSString).expandingTildeInPath, cap: agents ? maxStore : maxFile, look) }
        for (p, n) in hits { print("\(p): \(n.joined(separator: ", "))") }
        if quiet && hits.isEmpty { exit(0) }
        let plural = { (n: Int, w: String) in "\(n) \(w)\(n == 1 ? "" : "s")" }
        let summary = hits.isEmpty ? "clean" : "\(plural(hits.count, "file")) \(hits.count == 1 ? "holds" : "hold") vault values"
        print("\(summary): \(plural(files, "file")) checked for \(plural(scan.keyCount, "key")) (Mac and Bitwarden passwords not included)")
        Audit.log(.init(kind: "scan", outcome: hits.isEmpty ? "allowed" : "refused",
                        reason: "\(files) files" + (hits.isEmpty ? "" : "; found " + Set(hits.flatMap(\.1)).sorted().joined(separator: ", "))))
        if staged && !hits.isEmpty { print("commit stopped: unstage those files or remove the values, then commit again") }
        if push && !hits.isEmpty { print("push stopped: those files hold vault values in commits being pushed; rewrite those commits before pushing") }
        exit(hits.isEmpty ? 0 : 1)
    }

    /// Regular files only; `.git` folders and symlinks are not followed.
    static func walk(_ path: String, cap: Int, _ look: (String, Data) -> Void) {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir) else { fail("no such file: \(path)", code: 66) }
        if !isDir.boolValue { if let d = read(path, cap: cap) { look(path, d) }; return }
        let e = FileManager.default.enumerator(at: URL(fileURLWithPath: path), includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        while let u = e?.nextObject() as? URL {
            if u.lastPathComponent == ".git" { e?.skipDescendants(); continue }
            let v = try? u.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard v?.isRegularFile == true, v?.isSymbolicLink != true, let d = read(u.path, cap: cap) else { continue }
            look(u.path, d)
        }
    }

    static func read(_ path: String, cap: Int) -> Data? {
        guard let size = (try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int, size <= cap else { return nil }
        return try? Data(contentsOf: URL(fileURLWithPath: path), options: .alwaysMapped)
    }

    /// pre-push: stdin lines `LOCAL_REF LOCAL_SHA REMOTE_REF REMOTE_SHA`. Every file added or changed in a commit the
    /// remote does not have yet, as that commit holds it.
    static func pushedFiles(_ look: (String, Data) -> Void) {
        let zero = String(repeating: "0", count: 40)
        while let line = readLine() {
            let f = line.split(separator: " ").map(String.init)
            guard f.count == 4, f[1] != zero else { continue }   // a deleted ref sends nothing
            let range = f[3] == zero ? [f[1], "--not", "--remotes"] : ["\(f[3])..\(f[1])"]
            let (rc, out) = git(["rev-list"] + range)
            guard rc == 0 else { continue }
            for c in String(decoding: out, as: UTF8.self).split(separator: "\n").map(String.init) {
                let (r, names) = git(["diff-tree", "--root", "--no-commit-id", "-r", "--name-only", "-z", "--diff-filter=AM", c])
                guard r == 0 else { continue }
                for name in names.split(separator: 0).map({ String(decoding: $0, as: UTF8.self) }) {
                    let (b, blob) = git(["cat-file", "blob", "\(c):\(name)"])
                    if b == 0, blob.count <= maxFile { look("\(c.prefix(8)) \(name)", blob) }
                }
            }
        }
    }

    /// The staged version of each added or changed file, read from the index, not the working tree.
    static func stagedFiles(_ look: (String, Data) -> Void) {
        let (rc, list) = git(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"])
        guard rc == 0 else { fail("not a git repository, or git failed", code: 65) }
        for name in list.split(separator: 0).map({ String(decoding: $0, as: UTF8.self) }) {
            let (r, blob) = git(["show", ":" + name])
            if r == 0, blob.count <= maxFile { look(name, blob) }
        }
    }

    static func git(_ args: [String]) -> (Int32, Data) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return (127, Data()) }
        let d = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, d)
    }

    /// Writes `pre-commit` and `pre-push` in the current repository's hooks; an existing hook that is not ours is left
    /// alone and named, with the line to add to it.
    static func installHook() -> Never {
        let (rc, dir) = git(["rev-parse", "--git-path", "hooks"])
        guard rc == 0 else { fail("not a git repository", code: 65) }
        let hooks = String(decoding: dir, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        try? FileManager.default.createDirectory(atPath: hooks, withIntermediateDirectories: true)
        var left = false
        for (hook, flag, what) in [("pre-commit", "--staged", "a commit"), ("pre-push", "--push", "a push")] {
            let file = (hooks as NSString).appendingPathComponent(hook)
            if let old = try? String(contentsOfFile: file, encoding: .utf8), !old.contains(hookMark) {
                print("\(file) already exists and is not ours; add this line to it: \(Handover.installed) scan \(flag)")
                left = true; continue
            }
            let script = "#!/bin/sh\n\(hookMark): stops \(what) that holds a vault value (names only are shown).\nexec \(Handover.installed) scan \(flag)\n"
            guard FileManager.default.createFile(atPath: file, contents: Data(script.utf8), attributes: [.posixPermissions: 0o755]) else { fail("could not write \(file)") }
            print("installed \(file)")
        }
        exit(left ? 73 : 0)
    }
}
