import Darwin
import Foundation
import Security
import VaultCore

/// N7: `fill NAME` logs the browser in for an agent. Touch ID in our panel, then the values go from this process to
/// the browser extension through its native host, and the extension fills them only on the login's own site. The
/// agent that ran the command learns which fields were filled and on which origin, never the values.
/// `browser install` registers the native host with Chrome (and Chromium); Chrome starts it as `hushporter <origin>`.
@MainActor
enum BrowserCommand {
    static let hostName = "com.hushporter.fill"
    static var socketPath: String { Audit.dir.appendingPathComponent("browser.sock").path }

    /// The extension's id, from the public key in browser/chrome/manifest.json (fixed, so the id never changes).
    static let extensionKey = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwwAXILsH31vfAglAw7/MuFcOi6rTQurBUbzWzGfMQsnqdv5B6YuTOcPOUz2aC3ouwU2mQVRpr11GbZaEqTRMD/1G3PuVOQkYS4Zkt/tXEQ1fbGHKIhEDlncGR0P4Lwe6wfW1+1rkQkCGFnABX41pdvEATI4bTt505f9NclH3Hnl79QgABf+9uXmJelU8WHkYm0l75g2VFaIg5Em7rv7Z5nQPcyygUFTGqkCsEkh4d3iN5/XAqu7gDfkqgFvkogRey+2hJHEVsHWHM2k+3efqUSVxAM/+kVKiUg25Ns0ZcXrd4UIqVADX160Rjvt8vl0OTkSEDrp0fI35/Mk46zQgfQIDAQAB"
    static var extensionID: String { LoginFill.extensionID(publicKeyBase64: extensionKey) ?? "" }
    /// The root-owned copy install.sh puts next to the binary, so the extension Chrome loads is the released one.
    static let extensionDir = "/usr/local/libexec/hushporter/browser/chrome"

    /// H2: the native host must be this build (in release, the installed one) started by Chrome.
    nonisolated static var hostPath: String {
        #if DEBUG
        return Proc.realPath(getpid()) ?? Handover.installed
        #else
        return Handover.installed
        #endif
    }

    nonisolated static func isBrowser(_ p: ProcInfo) -> Bool {
        #if DEBUG
        if BrowserTrust.isTestBrowser(p.path) { return true }
        #endif
        return BrowserTrust.googleSigned(p.pid)
    }

    static func install(_ a: [String]) -> Never {
        var path = Handover.installed
        #if DEBUG
        if let i = a.firstIndex(of: "--host-path"), i + 1 < a.count { path = a[i + 1] }   // tests: the debug build
        #endif
        let manifest: [String: Any] = ["name": hostName, "description": "Hushporter login fill", "path": path, "type": "stdio",
                                       "allowed_origins": ["chrome-extension://\(extensionID)/"]]
        guard let d = try? JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .withoutEscapingSlashes]) else { fail("cannot build the manifest") }
        let support = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        var dirs = ["Google/Chrome", "Chromium"]
        if let i = a.firstIndex(of: "--dir"), i + 1 < a.count { dirs = [a[i + 1]] }
        for dir in dirs {
            // An absolute --dir is a Chrome profile folder (tests): Chrome reads hosts from <profile>/NativeMessagingHosts then.
            let to = (dir.hasPrefix("/") ? URL(fileURLWithPath: dir) : support.appendingPathComponent(dir)).appendingPathComponent("NativeMessagingHosts")
            try? FileManager.default.createDirectory(at: to, withIntermediateDirectories: true)
            let f = to.appendingPathComponent("\(hostName).json")
            guard FileManager.default.createFile(atPath: f.path, contents: d) else { fail("cannot write \(f.path)") }
            print("registered the native host for \(dir): \(f.path)")
        }
        print("now load the extension: chrome://extensions, Developer mode on, Load unpacked, pick \(extensionDir) (Cmd-Shift-G in the folder dialog; id \(extensionID))")
        exit(0)
    }

    // MARK: the native host, started by Chrome

    nonisolated(unsafe) static var waiting: [String: (Data) -> Void] = [:]
    nonisolated static let lock = NSLock()
    nonisolated static let out = NSLock()
    /// RT-02: the Chrome data folder this host serves, and the hash of the token the extension on this port proved it
    /// holds (nil: not paired). Guarded by `lock`.
    nonisolated(unsafe) static var profile = ""
    nonisolated(unsafe) static var pairedHash: String?
    nonisolated(unsafe) static var helloSeen = false
    nonisolated(unsafe) static var testBrowser = false

    static func host(origin: String) -> Never {
        guard origin == "chrome-extension://\(extensionID)/" else { fail("refused: \(origin) is not the Hushporter extension", code: 77) }
        let parent = Proc.info(getppid())
        guard BrowserTrust.hostAllowed(parent: parent, isBrowser: isBrowser), let parent else {
            fail("refused: the login fill host runs only when Chrome starts it", code: 77)
        }
        // RT-02: a Chrome started to be driven (an extension loaded from the command line, remote debugging, automation,
        // a throwaway data folder) is not a person's browser. Read from the kernel; an unreadable command line refuses.
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let chromeArgs = BrowserTrust.kernelArgs(parent.pid)
        #if DEBUG
        testBrowser = BrowserTrust.isTestBrowser(parent.path)   // the fill check's Chromium, under Playwright
        #endif
        if !testBrowser, let why = BrowserTrust.launchRefusal(args: chromeArgs, home: home) {
            Audit.log(.init(kind: "run", key: "browser", outcome: "denied", reason: "browser host: \(why)"))
            fail("refused: \(why)", code: 77)
        }
        profile = BrowserTrust.userDataDir(args: chromeArgs, appPath: parent.path, home: home)
        let known = Pairs.load(profile)
        // Replies from the extension: 4-byte native-order length, then JSON with the request id.
        Thread.detachNewThread {
            let input = FileHandle.standardInput
            while true {
                let head = input.readData(ofLength: 4)
                guard head.count == 4 else { exit(0) }   // Chrome closed the port
                let n = Int(head.withUnsafeBytes { $0.load(as: UInt32.self).littleEndian })
                guard n > 0, n < 1 << 20 else { exit(1) }
                let body = input.readData(ofLength: n)
                guard var j = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { continue }
                let token = j.removeValue(forKey: "token") as? String
                if j["type"] as? String == "hello" {
                    lock.withLock {
                        helloSeen = true
                        if let token, BrowserTrust.tokenKnown(token, hashes: known) { pairedHash = BrowserTrust.tokenHash(token) }
                    }
                    continue
                }
                guard let id = j["id"] as? String else { continue }
                let (reply, paired) = lock.withLock { (waiting.removeValue(forKey: id), pairedHash) }
                // RT-02: an answer counts only with the token this port paired with; never passed on to `fill`.
                guard let paired, BrowserTrust.tokenKnown(token, hashes: [paired]) else {
                    Audit.log(.init(kind: "run", key: "browser", outcome: "denied", reason: "browser host: an answer from the extension did not carry its pairing token"))
                    reply?(Data(#"{"ok":false,"why":"the extension's answer did not carry its pairing token"}"#.utf8))
                    continue
                }
                reply?((try? JSONSerialization.data(withJSONObject: j)) ?? Data())
            }
        }
        try? FileManager.default.createDirectory(at: Audit.dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // RT-02: never remove a socket someone listens on; take it only while holding browser.lock.
        let owner = BrowserTrust.SocketOwner(pid: getpid(), start: Proc.startTime(getpid()) ?? 0, cdhash: Spawn.runningCDHash(getpid()) ?? "")
        let fd: Int32
        switch BrowserTrust.claimSocket(path: socketPath, lockPath: Audit.dir.appendingPathComponent("browser.lock").path, owner: owner) {
        case .claimed(let s, _): fd = s
        case .refused(let why):
            Audit.log(.init(kind: "run", key: "browser", outcome: "denied", reason: "browser host: \(why)"))
            exit(77)
        }
        while true {
            let c = accept(fd, nil, nil)
            if c < 0 { continue }
            Thread.detachNewThread { serve(c) }
        }
    }

    /// One fill request from `hushporter fill`: authenticated by kernel code hash (`CRIT-07`), forwarded to the
    /// extension, its answer sent back.
    nonisolated static func serve(_ c: Int32) {
        defer { close(c) }
        // CRIT-07: only our exact signed build (matching kernel cdhash via audit token) may submit fill requests.
        guard PassLink.peer(c) != nil else {
            Audit.log(.init(kind: "run", key: "browser", outcome: "denied", reason: "browser.sock: rejected client whose code hash does not match this build"))
            return
        }
        var buf = Data()
        while !buf.contains(0x0A), let more = SSHAgentCommand.readSome(c), buf.count < 1 << 16 { buf.append(more) }
        guard var req = (try? JSONSerialization.jsonObject(with: buf.prefix { $0 != 0x0A })) as? [String: Any] else { return }
        let reply = { (j: [String: Any]) in _ = SSHAgentCommand.writeAll(c, ((try? JSONSerialization.data(withJSONObject: j)) ?? Data()) + Data("\n".utf8)) }
        // RT-02: `fill` asks first whether this Chrome is paired, so its Touch ID panel can say so.
        if req["op"] as? String == "status" {
            for _ in 0..<30 where !lock.withLock({ helloSeen }) { usleep(100_000) }   // the extension says hello on connect
            let (paired, dir) = lock.withLock { (pairedHash != nil, profile) }
            return reply(["paired": paired, "profile": dir])
        }
        let wantsPair = req.removeValue(forKey: "pair") as? Bool == true
        if lock.withLock({ pairedHash }) == nil {
            guard wantsPair else { return reply(["ok": false, "why": "this Chrome is not paired with Hushporter yet; run the fill again and approve pairing"]) }
            guard pair() else { return reply(["ok": false, "why": "the extension did not take the pairing"]) }
        }
        #if DEBUG
        if testBrowser { req["test"] = true }   // RT-10: lets the fill check's automated Chromium fill; never in release
        #endif
        req["type"] = "fill"
        let answer = ask(req, timeout: 15)
        _ = SSHAgentCommand.writeAll(c, answer + Data("\n".utf8))
    }

    /// One message to the extension and its answer (already checked for the pairing token), or a refusal on timeout.
    nonisolated static func ask(_ msg: [String: Any], timeout: Double) -> Data {
        var req = msg
        let id = UUID().uuidString
        req["id"] = id
        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var answer = Data(#"{"ok":false,"why":"the extension did not answer; is Chrome open with the Hushporter extension?"}"#.utf8)
        lock.withLock { waiting[id] = { answer = $0; done.signal() } }
        guard let frame = LoginFill.nativeFrame(req) else { return answer }
        out.withLock { FileHandle.standardOutput.write(frame) }
        if done.wait(timeout: .now() + timeout) == .timedOut { _ = lock.withLock { waiting.removeValue(forKey: id) } }
        return answer
    }

    /// RT-02: after Touch ID in `fill`'s panel, give the extension on this port a new random token and keep its hash.
    nonisolated static func pair() -> Bool {
        guard let token = BrowserTrust.newToken() else { return false }
        let hash = BrowserTrust.tokenHash(token)
        let dir = lock.withLock { pairedHash = hash; return profile }   // its answer must carry the new token
        let a = (try? JSONSerialization.jsonObject(with: ask(["type": "pair", "token": token], timeout: 10))) as? [String: Any] ?? [:]
        guard a["ok"] as? Bool == true, Pairs.add(hash, profile: dir) else {
            lock.withLock { if pairedHash == hash { pairedHash = nil } }
            return false
        }
        Audit.log(.init(kind: "run", key: "browser", outcome: "allowed", reason: "paired the extension in \(dir)"))
        return true
    }

    /// RT-02: the paired tokens' hashes for one Chrome data folder, in the keychain (a file in the test state folder for
    /// the fill check, since a debug build cannot use the keychain the installed build does). Never the tokens.
    enum Pairs {
        static let service = "hushporter.browser-pair"
        nonisolated static var testFile: URL? {
            #if DEBUG
            if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"] != nil { return Audit.dir.appendingPathComponent("browser-pairs.json") }
            #endif
            return nil
        }
        nonisolated static func base(_ profile: String) -> [String: Any] {
            [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
             kSecAttrAccount as String: BrowserTrust.pairAccount(profile), kSecUseDataProtectionKeychain as String: false]
        }
        nonisolated static func load(_ profile: String) -> [String] {
            if let f = testFile {
                let all = (try? JSONSerialization.jsonObject(with: Data(contentsOf: f))) as? [String: [String]] ?? [:]
                return all[BrowserTrust.pairAccount(profile)] ?? []
            }
            var q = base(profile)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return [] }
            return String(decoding: d, as: UTF8.self).split(separator: "\n").map(String.init)
        }
        /// Keeps the newest eight (one per Chrome profile in the folder is the usual case).
        nonisolated static func add(_ hash: String, profile: String) -> Bool {
            let hashes = Array((load(profile).filter { $0 != hash } + [hash]).suffix(8))
            if let f = testFile {
                var all = (try? JSONSerialization.jsonObject(with: Data(contentsOf: f))) as? [String: [String]] ?? [:]
                all[BrowserTrust.pairAccount(profile)] = hashes
                guard let d = try? JSONSerialization.data(withJSONObject: all) else { return false }
                return FileManager.default.createFile(atPath: f.path, contents: d, attributes: [.posixPermissions: 0o600])
            }
            let d = Data(hashes.joined(separator: "\n").utf8)
            if SecItemUpdate(base(profile) as CFDictionary, [kSecValueData as String: d] as CFDictionary) == errSecSuccess { return true }
            var q = base(profile)
            q[kSecValueData as String] = d
            q[kSecAttrLabel as String] = "hushporter: browser pairing"
            return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
        }
    }

    // MARK: fill

    static func fill(_ a: [String]) -> Never {
        guard let name = a.first, KeyName.isValid(name) else { fail("usage: hushporter fill NAME [--reason TEXT]", code: 64) }
        let reason = a.firstIndex(of: "--reason").flatMap { $0 + 1 < a.count ? String(Display.safe(a[$0 + 1]).prefix(200)) : nil }
        var login = Store.policy().keys[name]?.login
        var testPassword: String?
        #if DEBUG
        // The fill check: a login from a file in its own temporary folder, since a debug build cannot read the vault.
        if let f = ProcessInfo.processInfo.environment["HUSHPORTER_FILL_TEST_LOGIN"], let d = FileManager.default.contents(atPath: f),
           let j = try? JSONSerialization.jsonObject(with: d) as? [String: String], let site = j["site"], let user = j["username"] {
            login = LoginRule(site: site, username: user); testPassword = j["password"]
        }
        #endif
        guard let login, let host = LoginFill.host(of: login.site) else {
            fail("\(name) is not a website login; set one up: hushporter rule \(name) login https://SITE USERNAME [TOTP_KEY]", code: 65)
        }
        let originDisplay = LoginFill.origin(of: login.site).map { $0.port == 443 ? "https://\($0.host)" : "https://\($0.host):\($0.port)" } ?? "https://\(host)"
        // RT-02: is the extension in this Chrome paired? The first fill pairs it, and the panel says so.
        let status = exchange(["op": "status"], name: name)
        let paired = status["paired"] as? Bool == true
        let profileDir = Display.safe(status["profile"] as? String ?? "?")
        var rows = [("Origin", originDisplay), ("User", login.username)]
        if login.totpKey != nil { rows.append(("Code", "one-time code too")) }
        if !paired { rows.append(("Chrome data", profileDir.replacingOccurrences(of: FileManager.default.homeDirectoryForCurrentUser.path, with: "~"))) }
        if let reason { rows.append(("Agent says", reason)) }
        var approved = false
        #if DEBUG
        approved = ProcessInfo.processInfo.environment["HUSHPORTER_FILL_TEST_APPROVE"] == "yes"
        #endif
        let title = paired ? "Log in to \(originDisplay) in your browser?" : "Pair this Chrome and log in to \(originDisplay)?"
        let subtitle = paired ? "The extension fills it only if the front tab is on \(originDisplay). The agent never sees the password."
            : "First fill in this Chrome. Pair only if you installed the Hushporter extension here yourself. The agent never sees the password."
        guard approved || ConfirmFlow.present(symbol: "person.badge.key.fill", title: title, subtitle: subtitle,
                                              rows: rows, action: paired ? "Fill with Touch ID" : "Pair and Fill with Touch ID",
                                              reason: "log in to \(originDisplay)") else {
            Audit.log(.init(kind: "run", key: name, outcome: "denied", reason: "fill \(host)"))
            fail("cancelled", code: 77)
        }
        guard let password = testPassword ?? Store.value(name) else { fail("\(name) has no value stored", code: 65) }
        var req: [String: Any] = ["site": login.site, "username": login.username, "password": password]
        if let t = login.totpKey {
            guard let s = Store.value(t).flatMap(LoginFill.base32) else { fail("\(t) holds no base32 one-time code secret", code: 65) }
            req["otp"] = LoginFill.totp(secret: s)
        }
        var askPair = !paired
        #if DEBUG
        // The fill check: send without pairing, to see the host refuse an extension that is not paired.
        if ProcessInfo.processInfo.environment["HUSHPORTER_FILL_TEST_SKIP_PAIR"] == "yes" { askPair = false }
        #endif
        if askPair { req["pair"] = true }
        let j = exchange(req, name: name)
        let origin = Display.safe(j["origin"] as? String ?? "?")
        if j["ok"] as? Bool == true {
            let filled = (j["filled"] as? [String] ?? []).joined(separator: ", ")
            Audit.log(.init(kind: "run", key: name, outcome: "allowed", reason: "fill \(filled) on \(origin)"))
            print("filled \(filled) on \(origin). Submit the form; the values never left the page.")
            exit(0)
        }
        let why = Display.safe(j["why"] as? String ?? "refused")
        Audit.log(.init(kind: "run", key: name, outcome: "denied", reason: "fill on \(origin): \(why)"))
        fail("not filled: \(why)", code: 77)
    }

    /// One request to the host on browser.sock and its answer. H2: whoever holds browser.sock gets what is sent, so
    /// each connection is checked: only our own host, started by Chrome, may hold it.
    static func exchange(_ req: [String: Any], name: String) -> [String: Any] {
        guard let line = try? JSONSerialization.data(withJSONObject: req), let fd = SSHAgentCommand.connectUnix(socketPath) else {
            fail("the browser extension is not connected. Open Chrome with the Hushporter extension (hushporter browser install, then Load unpacked)", code: 69)
        }
        defer { close(fd) }
        var peer: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peer, &len) == 0,
              BrowserTrust.peerAllowed(chain: Proc.ancestors(of: peer, limit: 8), host: hostPath, isBrowser: isBrowser) else {
            Audit.log(.init(kind: "run", key: name, outcome: "denied", reason: "fill: browser.sock is held by \(Proc.realPath(peer) ?? "an unknown process"), not the host Chrome started"))
            fail("refused: the process on the browser socket is not Hushporter's host started by Chrome; nothing was sent", code: 77)
        }
        guard SSHAgentCommand.writeAll(fd, line + Data("\n".utf8)) else { fail("could not reach the extension") }
        var buf = Data()
        while !buf.contains(0x0A), let more = SSHAgentCommand.readSome(fd) { buf.append(more) }
        return (try? JSONSerialization.jsonObject(with: buf.prefix { $0 != 0x0A })) as? [String: Any] ?? [:]
    }
}
