import CryptoKit
import Foundation
import Security

public enum Program {
    /// Programs that run code they are given (`-c`, `-e`, a script, a subcommand): a key handed to one could be sent
    /// anywhere, so no key is ever bound to them. ponytail: a name list; a program that runs plugins it loads (a
    /// node CLI with a malicious package) is out of reach of any list.
    public static let codeRunners: Set<String> = [
        "sh", "bash", "zsh", "dash", "fish", "ksh", "tcsh", "csh", "nu", "pwsh",
        "python", "python2", "python3", "perl", "ruby", "node", "deno", "bun", "php", "lua", "luajit", "tclsh", "wish",
        "osascript", "swift", "java", "jshell", "irb", "R", "Rscript", "julia", "expect",
        "env", "xargs", "find", "nohup", "sudo", "doas", "script", "time", "nice", "timeout", "caffeinate", "open",
        "awk", "gawk", "mawk", "nawk", "sed", "gsed", "make", "gmake", "npx", "npm", "pnpm", "yarn", "uv", "uvx", "pipx",
        "docker", "ssh", "eval", "exec", "watch", "parallel", "entr", "launchctl", "tmux", "screen",
        // M4: they start another program (arch, xcrun, stdbuf...), switch user or root, debug or script one, install
        // and run packages with build hooks, or open a shell from inside (vim :!, less !, man's pager).
        "arch", "xcrun", "taskpolicy", "sandbox-exec", "stdbuf", "unbuffer", "lldb", "gdb", "busybox", "chroot", "su",
        "pip", "pip3", "pipenv", "poetry", "pdm", "hatch", "conda", "mamba", "cargo", "go", "gem", "bundle", "bundler",
        "rake", "mvn", "gradle", "gradlew", "dotnet", "composer", "vim", "vi", "nvim", "emacs", "less", "more", "man",
        "tsx", "ts-node", "zx", "corepack",
        // What npx, npm, pnpm and yarn resolve to: the name checked is the real file, not the command typed.
        "npx-cli.js", "npm-cli.js", "pnpm.cjs", "pnpm.js", "yarn.js", "yarn.cjs", "bunx",
        // Agent CLIs (2026-10-29): each runs any command it is given, a model's or a prompt's.
        "claude", "codex", "gemini", "aider", "cursor-agent", "opencode", "goose", "amp", "crush", "qwen",
    ]

    /// Where Claude Code's own Anthropic key goes instead (Ivan's choice, 2026-10-29).
    public static let claudeAdvice = "Claude Code runs any command it is given, so it never gets a key; its Anthropic key goes through the gate: hushporter claude (setup: hushporter help claude)"

    /// Claude Code: named claude, or a file named only by its version that Anthropic signed as Claude Code.
    public static func isClaudeCode(_ realPath: String) -> Bool {
        let name = (realPath as NSString).lastPathComponent
        let stem = name.replacingOccurrences(of: #"[0-9.]+$"#, with: "", options: .regularExpression)
        return name == "claude" || stem == "claude" || (stem.isEmpty && SignedID.file(realPath, SignedID.claudeCode))
    }

    /// The warning a run under the one-release grace gets (0.4.59), on stderr and in the log.
    public static let claudeGraceWarning = "this key is bound to Claude Code, which runs any command it is given; from the next release this run is refused. Move it to the gate now: hushporter claude (setup: hushporter help claude)"

    public static func refusal(_ realPath: String) -> String? {
        let name = (realPath as NSString).lastPathComponent
        let stem = name.replacingOccurrences(of: #"[0-9.]+$"#, with: "", options: .regularExpression)
        if name == "claude" || stem == "claude" { return claudeAdvice }
        if codeRunners.contains(name) || codeRunners.contains(stem) {
            return "\(name) runs any code it is given, so it could send the key anywhere"
        }
        // A file named only by a version (Claude Code is ~/.local/share/claude/versions/2.1.309) has nothing left to
        // check once the version is stripped: it is refused, and Claude Code, known by its signature, is told where to go.
        if stem.isEmpty {
            return SignedID.file(realPath, SignedID.claudeCode) ? claudeAdvice
                : "\(name) is named only by a version, so it cannot be told from a program that runs code; bind a program by its own name"
        }
        return nil
    }

    /// The gate programs. They read on stdin which key goes to which host, so only `gate` and `pg`, which build those
    /// lines from the rules, may start one. Started by `run --stdin`, one would take the hosts from the caller.
    public static let gates: Set<String> = ["hushporter-gate", "hushporter-gate2"]
    public static let gateAdvice = "it is a gate, and it takes the hosts from whoever starts it; start it with hushporter gate NAME... or hushporter pg NAME, which take them from your rules"

    /// By name, or by the identifier it is signed with, so a copy under another name is one too.
    public static func isGate(_ realPath: String) -> Bool {
        if gates.contains((realPath as NSString).lastPathComponent.lowercased()) { return true }
        var code: SecStaticCode?
        var info: CFDictionary?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: realPath) as CFURL, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, [], &info) == errSecSuccess,
              let id = (info as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String else { return false }
        return gates.contains { id == $0 || id.hasPrefix($0 + "-") }   // a build tool adds `-` and a hash
    }

    public static func isCurl(_ path: String) -> Bool { (path as NSString).lastPathComponent == "curl" }

    /// The real path of `name` as `execvp` would find it on `path`, symlinks resolved.
    /// The folder the program was found in, before symlinks: where `#!/usr/bin/env node` expects its siblings.
    public static func foundIn(_ name: String, path: String) -> String? {
        let fm = FileManager.default
        let candidates: [String] = name.contains("/") ? [name] : path.split(separator: ":").map { "\($0)/\(name)" }
        return candidates.first(where: { fm.isExecutableFile(atPath: $0) }).map { ($0 as NSString).deletingLastPathComponent }
    }

    public static func resolve(_ name: String, path: String) -> String? {
        let fm = FileManager.default
        let candidates: [String] = name.contains("/") ? [name] : path.split(separator: ":").map { "\($0)/\(name)" }
        for c in candidates where fm.isExecutableFile(atPath: c) {
            return URL(fileURLWithPath: c).resolvingSymlinksInPath().path
        }
        return nil
    }

    /// What a binding pins (M7): "cdhash:HEX" for a Mach-O program with a valid signature, ad hoc ones included (M5:
    /// the kernel reports the same cdhash for the process, so the broker can check what it really started), else
    /// "sha256:HEX" of the file (scripts, unsigned files, a signature that no longer verifies). nil when the file
    /// cannot be read, which matches no pin. ponytail: a script's own bytes only; the modules it loads
    /// (node_modules) are not covered.
    public static func fingerprint(_ path: String) -> String? {
        if let cd = cdhash(path) { return "cdhash:" + cd }
        return sha256Fingerprint(path)
    }

    /// "sha256:HEX" of the file's bytes; how a Mach-O file was pinned before 0.4.52.
    public static func sha256Fingerprint(_ path: String) -> String? {
        guard let h = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? h.close() }
        var sha = SHA256()
        while let chunk = try? h.read(upToCount: 1 << 20), !chunk.isEmpty { sha.update(data: chunk) }
        return "sha256:" + hex(Data(sha.finalize()))
    }

    static func cdhash(_ path: String) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              // Checks every page against the signature, so an edited file never keeps its old cdhash.
              SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [String: Any], let unique = d[kSecCodeInfoUnique as String] as? Data else { return nil }
        return hex(unique)
    }

    /// The interpreter a script's `#!` line names (an absolute path, symlinks resolved), or nil for a binary.
    /// `#!/usr/bin/env node` names env, which is what runs first; the pin then covers env, not node.
    public static func interpreter(of path: String) -> String? {
        guard let h = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? h.close() }
        guard let head = try? h.read(upToCount: 512), head.starts(with: Array("#!".utf8)) else { return nil }
        let line = String(decoding: head.dropFirst(2).prefix { $0 != 0x0A }, as: UTF8.self).trimmingCharacters(in: .whitespaces)
        guard let first = line.split(separator: " ").first, first.hasPrefix("/") else { return nil }
        return URL(fileURLWithPath: String(first)).resolvingSymlinksInPath().path
    }

    /// H5: which of `files` (path, fingerprint now) differ from their pins; empty means all are as approved.
    public static func unpinned(_ files: [(path: String, fingerprint: String?)], pins: [String: String]) -> [String] {
        files.filter { $0.fingerprint == nil || pins[$0.path] != $0.fingerprint }.map(\.path)
    }

    /// M5: the cdhash of every slice of a Mach-O file with a valid signature (a universal binary has one per
    /// architecture, and the kernel loads whichever fits: arm64e for Apple's own on Apple silicon). Empty for anything
    /// else.
    public static func cdhashes(_ path: String) -> [String] {
        ["arm64e", "arm64", "x86_64"].compactMap { arch -> String? in
            var code: SecStaticCode?
            let attrs = [kSecCodeAttributeArchitecture as String: arch] as CFDictionary
            guard SecStaticCodeCreateWithPathAndAttributes(URL(fileURLWithPath: path) as CFURL, [], attrs, &code) == errSecSuccess, let code,
                  SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess else { return nil }
            var info: CFDictionary?
            guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
                  let unique = (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return nil }
            return hex(unique)
        }
    }

    /// P7: the fingerprint and slice cdhashes of `path`, from `cache` while the file's stamp is the one they were taken
    /// with, else freshly taken and stored. Hashing a 275 MB signed binary three ways took most of a second per run.
    /// The stamp's ctime changes with any write or metadata change and cannot be set back by a user process; the
    /// suspended start (M5) still checks what the kernel loaded against these cdhashes on every run.
    public static func fingerprints(_ path: String, cache: inout [String: PinCache]) -> (fingerprint: String?, slices: [String]) {
        guard let stamp = FileStamp.of(path) else { return (fingerprint(path), cdhashes(path)) }
        if let c = cache[path], c.stamp == stamp { return (c.fingerprint, c.slices) }
        let fp = fingerprint(path), sl = cdhashes(path)
        // A taken stamp must still hold after hashing: a file changing meanwhile is hashed again next time.
        if FileStamp.of(path) == stamp, let fp {
            if cache.count >= 64, cache[path] == nil, let oldest = cache.min(by: { $0.value.taken < $1.value.taken })?.key { cache[oldest] = nil }
            cache[path] = PinCache(stamp: stamp, fingerprint: fp, slices: sl)
        }
        return (fp, sl)
    }

    static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    /// One line for the approval panel: what about `path` differs from what was approved.
    public static func change(_ path: String, from old: String, to new: String?) -> String {
        let name = (path as NSString).lastPathComponent
        guard let new else { return "\(name) can no longer be read" }
        let kind = { (f: String) in f.hasPrefix("cdhash:") ? "signature" : "file hash" }
        let short = { (f: String) in String(f.split(separator: ":").last?.prefix(12) ?? "") }
        if kind(old) != kind(new) {
            return "\(name) changed since you approved it: was checked by \(kind(old)), now by \(kind(new)) \(short(new))"
        }
        return "\(name) changed since you approved it: \(kind(new)) \(short(old)) is now \(short(new))"
    }
}

/// P7: what identifies one version of a file for the fingerprint cache.
public struct FileStamp: Codable, Equatable, Sendable {
    public var dev: Int64, ino: UInt64, size: Int64, mtime: Int64, ctime: Int64   // times in nanoseconds

    public static func of(_ path: String) -> FileStamp? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        let ns = { (t: timespec) in Int64(t.tv_sec) * 1_000_000_000 + Int64(t.tv_nsec) }
        return FileStamp(dev: Int64(st.st_dev), ino: UInt64(st.st_ino), size: Int64(st.st_size), mtime: ns(st.st_mtimespec), ctime: ns(st.st_ctimespec))
    }
}

public struct PinCache: Codable, Equatable, Sendable {
    public var stamp: FileStamp
    public var fingerprint: String
    public var slices: [String]
    public var taken = Date()
    public init(stamp: FileStamp, fingerprint: String, slices: [String]) { self.stamp = stamp; self.fingerprint = fingerprint; self.slices = slices }
}
