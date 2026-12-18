import CryptoKit
import Darwin
import Foundation
import Security

/// H2: who may take part in a login fill. Anything running as the user could start `hushporter chrome-extension://ID/`
/// itself, take browser.sock and read the password `fill` sends after Touch ID (seen 2026-10-28). So the native host
/// runs only as a child of a real browser, and `fill` sends only to a host that is our own build under a browser.
public enum BrowserTrust {
    /// Google LLC's Developer ID team: Chrome and its Beta, Dev and Canary channels.
    public static let googleRequirement = #"anchor apple generic and certificate leaf[subject.OU] = "EQHXZ8M8AV""#

    /// The running process is validly signed by Google. The kernel's view of the running code, not the file on disk,
    /// and no resource hashing, so it takes milliseconds even for Chrome.
    public static func googleSigned(_ pid: pid_t) -> Bool { signed(pid, googleRequirement) }

    static func signed(_ pid: pid_t, _ requirement: String) -> Bool {
        var code: SecCode?
        var req: SecRequirement?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req else { return false }
        return SecCodeCheckValidity(code, [], req) == errSecSuccess
    }

    /// Chromium and Chrome for Testing, which Playwright drives in the fill check. Only debug builds accept them.
    public static func isTestBrowser(_ path: String) -> Bool {
        ["/Chromium.app/Contents/MacOS/Chromium", "/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"]
            .contains { path.hasSuffix($0) }
    }

    /// The host's own check: it was started by a browser.
    public static func hostAllowed(parent: ProcInfo?, isBrowser: (ProcInfo) -> Bool) -> Bool {
        parent.map(isBrowser) ?? false
    }

    /// `fill`'s check of the process listening on browser.sock: our own build (`host`), with a browser above it.
    /// `chain` is the listener and its ancestors, nearest first.
    public static func peerAllowed(chain: [ProcInfo], host: String, isBrowser: (ProcInfo) -> Bool) -> Bool {
        guard let peer = chain.first, peer.path == host else { return false }
        return chain.dropFirst().contains(where: isBrowser)
    }

    // MARK: RT-02, the Chrome that started the host

    /// Switches that let another program load its own extension, drive the browser or read its pages. A Chrome started
    /// with any of them is not one a person is using, so the host refuses to run under it.
    public static let refusedSwitches = ["load-extension", "remote-debugging-port", "remote-debugging-pipe",
                                         "enable-automation", "disable-extensions-except"]
    /// Chrome's own data folders, under ~/Library/Application Support. A `--user-data-dir` anywhere else is a
    /// throwaway profile (an automation driver's, or one prepared by another program).
    public static let profileDirs = ["Google/Chrome", "Google/Chrome Beta", "Google/Chrome Dev", "Google/Chrome Canary"]

    public static func realpathOf(_ p: String) -> String? {
        guard let r = realpath(p, nil) else { return nil }
        defer { free(r) }
        return String(cString: r)
    }

    /// Nil when Chrome's command line (`args`, argv[0] first, as the kernel holds it) is one a person started;
    /// otherwise why not. Chromium reads `--name=value` and `-name=value` and stops at `--`.
    public static func launchRefusal(args: [String], home: String, resolve: (String) -> String? = realpathOf) -> String? {
        guard !args.isEmpty else { return "Chrome's command line cannot be read" }
        for a in args.dropFirst() {
            if a == "--" { break }
            guard a.hasPrefix("-") else { continue }
            let body = a.drop(while: { $0 == "-" })
            let eq = body.firstIndex(of: "=")
            let name = String(body[..<(eq ?? body.endIndex)]).lowercased()
            if refusedSwitches.contains(name) { return "Chrome was started with --\(name)" }
            if name == "user-data-dir" {
                let value = eq.map { String(body[body.index(after: $0)...]) } ?? ""
                guard value.hasPrefix("/"), let real = resolve(value),
                      profileDirs.contains(where: { resolve(home + "/Library/Application Support/" + $0) == real }) else {
                    return "Chrome was started with a data folder of its own (--user-data-dir)"
                }
            }
        }
        return nil
    }

    /// The data folder this Chrome uses: its last `--user-data-dir`, else its channel's own folder.
    public static func userDataDir(args: [String], appPath: String, home: String) -> String {
        var dir: String?
        for a in args.dropFirst() {
            if a == "--" { break }
            let body = a.drop(while: { $0 == "-" })
            if a.hasPrefix("-"), body.lowercased().hasPrefix("user-data-dir=") { dir = String(body.dropFirst("user-data-dir=".count)) }
        }
        if let dir { return dir }
        let channel = ["Canary", "Beta", "Dev"].first { appPath.contains("Google Chrome \($0).app/") }
        return home + "/Library/Application Support/Google/Chrome" + (channel.map { " " + $0 } ?? "")
    }

    /// The kernel's copy of a process's argv. Empty when it cannot be read (no fallback to ps, whose output is split
    /// on spaces and would cut "Google Chrome" in two).
    public static func kernelArgs(_ pid: pid_t) -> [String] { Proc.kernelArgs(pid) }

    // MARK: RT-02, pairing

    /// The first fill in a Chrome data folder pairs the extension there after Touch ID: the host gives it a random
    /// token and keeps only the token's hash. Every later message from the extension must carry the token, so a copy of
    /// the extension loaded in its place (same id, new storage) is not believed until a person pairs it again.
    public static func newToken() -> String? {
        var b = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess else { return nil }
        return Data(b).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func tokenHash(_ token: String) -> String {
        SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Whether `token` is one of the paired tokens. Compares every stored hash in full, whatever matches first.
    public static func tokenKnown(_ token: String?, hashes: [String]) -> Bool {
        guard let token, token.utf8.count >= 32 else { return false }
        let h = Array(tokenHash(token).utf8)
        var found = false
        for stored in hashes {
            let s = Array(stored.utf8)
            guard s.count == h.count else { continue }
            var diff: UInt8 = 0
            for i in 0..<h.count { diff |= h[i] ^ s[i] }
            if diff == 0 { found = true }
        }
        return found
    }

    /// The keychain account (or test file key) for one data folder.
    public static func pairAccount(_ userDataDir: String) -> String {
        "browser-pair:" + SHA256.hash(data: Data(userDataDir.utf8)).prefix(12).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: RT-02, browser.sock

    public enum SocketClaim: Equatable {
        case claimed(fd: Int32, lock: Int32)
        case refused(String)
    }

    /// Who made browser.sock, written next to it. Shown in refusals; the lock itself is the flock on this file, which
    /// the kernel drops when its holder exits, so a crashed host never leaves the socket claimed.
    public struct SocketOwner: Codable, Equatable {
        public let pid: Int32
        public let start: UInt64
        public let cdhash: String
        public init(pid: Int32, start: UInt64, cdhash: String) { self.pid = pid; self.start = start; self.cdhash = cdhash }
    }

    /// Takes browser.sock for this host without ever removing a socket someone is listening on. Holds an exclusive
    /// flock on `lockPath` for as long as the host runs: a second host refuses at once. With the lock held, a socket that
    /// still answers belongs to a program that is not a host of ours (or an older one), and is left alone; one that does
    /// not answer is stale and replaced.
    public static func claimSocket(path: String, lockPath: String, owner: SocketOwner) -> SocketClaim {
        let lock = open(lockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lock >= 0 else { return .refused("cannot open \(lockPath)") }
        if flock(lock, LOCK_EX | LOCK_NB) != 0 {
            let held = recordedOwner(lock).map { " (pid \($0.pid))" } ?? ""
            close(lock)
            return .refused("another Hushporter host holds browser.sock\(held)")
        }
        var st = stat()
        if lstat(path, &st) == 0 {
            if let probe = PassLink.connect(path, timeout: 1) {
                let ours = PassLink.peer(probe) != nil
                close(probe); close(lock)
                return .refused(ours ? "a Hushporter host that is not holding the lock answers on browser.sock"
                                     : "a program that is not Hushporter listens on browser.sock; it was left in place")
            }
            guard unlink(path) == 0 else { close(lock); return .refused("cannot remove the stale browser.sock") }
        }
        let fd = PassLink.socketFD()
        // CRIT-07: 0600 before listen, so no window exposes browser.sock.
        guard fd >= 0, PassLink.bind(fd, path), chmod(path, 0o600) == 0, listen(fd, 8) == 0 else {
            if fd >= 0 { close(fd) }
            close(lock)
            return .refused("cannot listen on browser.sock")
        }
        if let d = try? JSONEncoder().encode(owner) {
            _ = ftruncate(lock, 0); _ = lseek(lock, 0, SEEK_SET)
            _ = d.withUnsafeBytes { write(lock, $0.baseAddress, $0.count) }
        }
        return .claimed(fd: fd, lock: lock)
    }

    static func recordedOwner(_ fd: Int32) -> SocketOwner? {
        var b = [UInt8](repeating: 0, count: 512)
        let n = pread(fd, &b, b.count, 0)
        return n > 0 ? try? JSONDecoder().decode(SocketOwner.self, from: Data(b.prefix(n))) : nil
    }
}
