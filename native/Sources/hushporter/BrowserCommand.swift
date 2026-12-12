import Darwin
import Foundation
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

    static func host(origin: String) -> Never {
        guard origin == "chrome-extension://\(extensionID)/" else { fail("refused: \(origin) is not the Hushporter extension", code: 77) }
        guard BrowserTrust.hostAllowed(parent: Proc.info(getppid()), isBrowser: isBrowser) else {
            fail("refused: the login fill host runs only when Chrome starts it", code: 77)
        }
        // Replies from the extension: 4-byte native-order length, then JSON with the request id.
        Thread.detachNewThread {
            let input = FileHandle.standardInput
            while true {
                let head = input.readData(ofLength: 4)
                guard head.count == 4 else { exit(0) }   // Chrome closed the port
                let n = Int(head.withUnsafeBytes { $0.load(as: UInt32.self).littleEndian })
                guard n > 0, n < 1 << 20 else { exit(1) }
                let body = input.readData(ofLength: n)
                guard let j = try? JSONSerialization.jsonObject(with: body) as? [String: Any], let id = j["id"] as? String else { continue }
                let reply = lock.withLock { waiting.removeValue(forKey: id) }
                reply?(body)
            }
        }
        try? FileManager.default.createDirectory(at: Audit.dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // RT-02: refuse to blindly unlink an active browser.sock owned by another running Hushporter host.
        if let existing = SSHAgentCommand.connectUnix(socketPath) {
            var activePeer: pid_t = 0
            var plen = socklen_t(MemoryLayout<pid_t>.size)
            let alive = getsockopt(existing, SOL_LOCAL, LOCAL_PEERPID, &activePeer, &plen) == 0 && activePeer != getpid() &&
                BrowserTrust.peerAllowed(chain: Proc.ancestors(of: activePeer, limit: 8), host: hostPath, isBrowser: isBrowser)
            close(existing)
            if alive {
                Audit.log(.init(kind: "run", key: "browser", outcome: "denied", reason: "browser host refused to replace live socket held by pid \(activePeer)"))
                exit(77)
            }
        }
        unlink(socketPath)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        // CRIT-07: chmod 0600 before listen so no race window exposes browser.sock.
        guard fd >= 0, SSHAgentCommand.bindUnix(fd, socketPath), chmod(socketPath, 0o600) == 0, listen(fd, 8) == 0 else { exit(1) }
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
        let id = UUID().uuidString
        req["id"] = id; req["type"] = "fill"
        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var answer = Data(#"{"ok":false,"why":"the extension did not answer; is Chrome open with the Hushporter extension?"}"#.utf8)
        lock.withLock { waiting[id] = { answer = $0; done.signal() } }
        guard let frame = LoginFill.nativeFrame(req) else { return }
        out.withLock { FileHandle.standardOutput.write(frame) }
        if done.wait(timeout: .now() + 15) == .timedOut { _ = lock.withLock { waiting.removeValue(forKey: id) } }
        _ = SSHAgentCommand.writeAll(c, answer + Data("\n".utf8))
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
        var rows = [("Origin", originDisplay), ("User", login.username)]
        if login.totpKey != nil { rows.append(("Code", "one-time code too")) }
        if let reason { rows.append(("Agent says", reason)) }
        var approved = false
        #if DEBUG
        approved = ProcessInfo.processInfo.environment["HUSHPORTER_FILL_TEST_APPROVE"] == "yes"
        #endif
        guard approved || ConfirmFlow.present(symbol: "person.badge.key.fill", title: "Log in to \(originDisplay) in your browser?",
                                              subtitle: "The extension fills it only if the front tab is on \(originDisplay). The agent never sees the password.",
                                              rows: rows, action: "Fill with Touch ID", reason: "log in to \(originDisplay)") else {
            Audit.log(.init(kind: "run", key: name, outcome: "denied", reason: "fill \(host)"))
            fail("cancelled", code: 77)
        }
        guard let password = testPassword ?? Store.value(name) else { fail("\(name) has no value stored", code: 65) }
        var req: [String: Any] = ["site": login.site, "username": login.username, "password": password]
        if let t = login.totpKey {
            guard let s = Store.value(t).flatMap(LoginFill.base32) else { fail("\(t) holds no base32 one-time code secret", code: 65) }
            req["otp"] = LoginFill.totp(secret: s)
        }
        guard let line = try? JSONSerialization.data(withJSONObject: req), let fd = SSHAgentCommand.connectUnix(socketPath) else {
            fail("the browser extension is not connected. Open Chrome with the Hushporter extension (hushporter browser install, then Load unpacked)", code: 69)
        }
        defer { close(fd) }
        // H2: whoever holds browser.sock gets the password. Only our own host, started by Chrome, may.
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
        let j = (try? JSONSerialization.jsonObject(with: buf.prefix { $0 != 0x0A })) as? [String: Any] ?? [:]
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
}
