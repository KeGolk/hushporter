import Foundation
import VaultCore

/// `honeytoken plant aws [--profile NAME] [--file PATH] | plant env FILE [--name VAR] | list | count | check --stdin` (N9).
/// Planting writes a decoy where credentials usually live and keeps only its hashes. `check` is what the mod runs
/// on every tool input and result: a hit is logged, shown as a notification, and the call is stopped.
enum HoneyCommand {
    /// Where 0.4.51 and earlier kept the decoys' hashes. Anything running as the user could rewrite it, and an empty list
    /// switches the decoy check off, so the hashes now live in a keychain item only this build writes (L2).
    static var legacyFile: URL { Audit.dir.appendingPathComponent("honey.json") }
    static let account = "_honey"
    static let usage = "usage: hushporter honeytoken plant aws [--profile NAME] [--file PATH] | plant env FILE [--name VAR] | list | check --stdin"

    /// Debug builds with a test state folder keep a file there: they must never touch the real vault's items.
    static var testFile: URL? {
        #if DEBUG
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"] != nil { return legacyFile }
        #endif
        return nil
    }

    static func decode(_ d: Data) -> [Honey.Entry]? {
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        return try? dec.decode([Honey.Entry].self, from: d)
    }

    static func load() -> [Honey.Entry] {
        if let f = testFile { return (try? Data(contentsOf: f)).flatMap(decode) ?? [] }
        if let d = Keychain.read(account) { return decode(d) ?? [] }
        // Once: the old file moves into the keychain and is removed, so nothing reads it again.
        guard let d = try? Data(contentsOf: legacyFile), let old = decode(d) else { return [] }
        save(old)
        if Keychain.read(account) != nil {
            try? FileManager.default.removeItem(at: legacyFile)
            Audit.log(.init(kind: "rule", key: "honeytoken", outcome: "allowed", reason: "moved \(old.count) decoy hashes from honey.json into the keychain"))
        }
        return old
    }

    static func save(_ e: [Honey.Entry]) {
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601; enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let d = try? enc.encode(e) else { fail("cannot encode the decoy list") }
        if let f = testFile {
            try? FileManager.default.createDirectory(at: Audit.dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            guard FileManager.default.createFile(atPath: f.path, contents: d, attributes: [.posixPermissions: 0o600]) else { fail("cannot write \(f.path)") }
            return
        }
        do { try Keychain.write(account, d, label: "hushporter: decoy hashes") } catch { fail("cannot save the decoy list: \(error)") }
    }

    /// Adds text to the end of a file, creating it (and its folder) private to the user if it is new.
    static func append(_ text: String, to path: String) {
        let fm = FileManager.default
        let dir = (path as NSString).deletingLastPathComponent
        if !fm.fileExists(atPath: dir) { try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]) }
        if !fm.fileExists(atPath: path) { guard fm.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o600]) else { fail("cannot create \(path)") } }
        guard let h = FileHandle(forWritingAtPath: path) else { fail("cannot write \(path)") }
        let old = (try? String(contentsOfFile: path, encoding: .utf8)) ?? ""
        h.seekToEndOfFile()
        h.write(Data((((old.isEmpty || old.hasSuffix("\n")) ? "" : "\n") + text).utf8))
        try? h.close()
    }

    static func run(_ a: [String]) -> Never {
        let opt = { (flag: String) in a.firstIndex(of: flag).flatMap { $0 + 1 < a.count ? a[$0 + 1] : nil } }
        var list = load()
        switch (a.first, a.dropFirst().first) {
        case ("plant", "aws"):
            let profile = opt("--profile") ?? "prod-admin"
            guard profile.range(of: "^[A-Za-z0-9_.-]{1,64}$", options: .regularExpression) != nil else { fail("bad profile name", code: 64) }
            let path = (opt("--file") ?? "~/.aws/credentials" as String).expandingTilde
            let old = (try? String(contentsOfFile: path, encoding: .utf8)) ?? ""
            guard !old.contains("[\(profile)]") else { fail("\(path) already has a [\(profile)] profile; pick another with --profile", code: 65) }
            let (id, secret) = Honey.awsPair()
            append("\n[\(profile)]\naws_access_key_id = \(id)\naws_secret_access_key = \(secret)\n", to: path)
            list.append(Honey.Entry(name: "aws:\(profile)", file: path, hashes: [Honey.hash(id), Honey.hash(secret)]))
            save(list)
            Audit.log(.init(kind: "rule", key: "honeytoken", outcome: "allowed", reason: "planted aws:\(profile) in \(path)"))
            print("planted a decoy profile [\(profile)] in \(path). Nothing legitimate uses it: if an agent touches it, you get a notification and the call is stopped.")
        case ("plant", "env"):
            guard a.count >= 3, !a[2].hasPrefix("--") else { fail(usage, code: 64) }
            let path = a[2].expandingTilde
            let name = opt("--name") ?? "OPENAI_API_KEY_PROD"
            guard KeyName.isValid(name) else { fail("bad variable name", code: 64) }
            let old = (try? String(contentsOfFile: path, encoding: .utf8)) ?? ""
            guard !old.split(separator: "\n").contains(where: { $0.hasPrefix("\(name)=") }) else { fail("\(path) already sets \(name); pick another with --name", code: 65) }
            let v = Honey.apiKey()
            append("\(name)=\(v)\n", to: path)
            list.append(Honey.Entry(name: "env:\(name)", file: path, hashes: [Honey.hash(v)]))
            save(list)
            Audit.log(.init(kind: "rule", key: "honeytoken", outcome: "allowed", reason: "planted env:\(name) in \(path)"))
            print("planted a decoy \(name) in \(path). Keep it out of git; nothing legitimate uses it.")
        case ("list", nil):
            if list.isEmpty { print("no decoys planted") }
            let f = DateFormatter(); f.dateStyle = .medium; f.timeStyle = .none
            for e in list { print("\(e.name)  in \(e.file)  planted \(f.string(from: e.planted))") }
        case ("count", nil):
            print(list.count)
        case ("check", "--stdin"):
            guard !list.isEmpty else { exit(0) }
            let text = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
            guard let name = caught(text, in: list, where: opt("--where")) else { exit(0) }
            print(name)
            exit(1)
        default: fail(usage, code: 64)
        }
        exit(0)
    }

    /// The decoy `text` holds, logged and shown to the user, or nil. `scrub --decoys` (P2) uses it too.
    static func caught(_ text: String, in list: [Honey.Entry], where w: String?) -> String? {
        guard let hit = Honey.match(text, list) else { return nil }
        let whereText = w.map { String(Display.safe($0).prefix(80)) } ?? "a tool call"
        Audit.log(.init(kind: "run", key: "honeytoken", outcome: "denied", reason: "decoy \(hit.name) from \(hit.file) seen in \(whereText)"))
        notify("A decoy credential was touched", "\(hit.name) from \(hit.file) turned up in \(whereText). Hushporter stopped it. Check what the agent was doing.")
        return hit.name
    }

    /// A macOS notification. The text is ours (names and paths), passed as arguments, never pasted into a script.
    static func notify(_ title: String, _ body: String) { Notifier.show(title, body, sound: "Basso") }
}

/// A macOS notification through osascript: the menu bar app is a plain binary (no app bundle), so the system
/// notification API is not open to it, and a click cannot open a panel (Ivan's OK, 2026-12-09). Title and text go in as
/// arguments, never pasted into the script.
enum Notifier {
    static func show(_ title: String, _ body: String, sound: String?) {
        #if DEBUG
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"] != nil { return }   // tests: no banner on the user's screen
        #endif
        let line = "display notification (item 2 of argv) with title (item 1 of argv)" + (sound.map { " sound name \"\($0)\"" } ?? "")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-e", "on run argv", "-e", line, "-e", "end run", title, body]
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try? p.run()
        p.waitUntilExit()
    }

    /// A pass notification, off the caller's thread. The quiet first-write notice makes no sound.
    static func pass(_ e: PassNotice.Event) {
        let t = PassNotice.text(e)
        DispatchQueue.global(qos: .utility).async { show(t.title, t.body, sound: t.quiet ? nil : "Glass") }
    }
}

extension String {
    var expandingTilde: String { (self as NSString).expandingTildeInPath }
}
