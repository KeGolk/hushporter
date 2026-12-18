import Darwin
import Foundation
import VaultCore

/// Where a key's value comes from: the keychain, or a Bitwarden item unlocked with the master password the vault holds.
enum Sources {
    static let bitwardenMaster = "BITWARDEN_MASTER"

    static func value(_ name: String, policy: Policy) -> String? {
        if let link = policy.keys[name]?.item { return itemValue(link) }
        switch policy.keys[name]?.source ?? .keychain {
        case .keychain: return Store.value(name)
        case .bitwarden(let item, let field): return Bitwarden.get(item: item, field: field)
        }
    }

    /// A field of a store item. A store that fails its checks gives nothing: no value from a store that may have
    /// been changed outside Hushporter.
    static func itemValue(_ link: ItemLink) -> String? {
        guard let store = try? KeychainStoreKeys.open(), store.problems.isEmpty,
              let field = (try? store.item(link.item))?.fields.first(where: { $0.id == link.field }), !field.value.isEmpty else { return nil }
        // ponytail: String copy, like every other value path here (run's env, the gate's grant); bytes end to end
        // would need Broker and Gate to take Data.
        return String(decoding: field.value, as: UTF8.self)
    }
}

/// Bitwarden CLI through documented commands only, so a Bitwarden update cannot break it: unlock with the master
/// password in that one child's environment, read, lock again. Nothing is kept between calls.
enum Bitwarden {
    static var bw: String? {
        #if DEBUG
        // The env check: a fake bw in a temporary folder.
        if let t = ProcessInfo.processInfo.environment["HUSHPORTER_BW_TEST_PATH"] { return Program.resolve("bw", path: t) }
        #endif
        return Program.resolve("bw", path: "/opt/homebrew/bin:/usr/local/bin:/usr/bin")
    }

    /// bw and the interpreter its `#!` line names (Homebrew's node), each with its fingerprint now.
    static func files(_ bw: String) -> [(path: String, fingerprint: String?)] {
        ([bw] + [Program.interpreter(of: bw)].compactMap { $0 }).map { (path: $0, fingerprint: Program.fingerprint($0)) }
    }

    /// H5: the master password and session keys go to bw only while bw and its interpreter are the files you approved.
    /// Both live in /opt/homebrew, which any program you run can rewrite. The first time, and after an update, a Touch
    /// ID panel names the files; off the main thread (the menu bar app's background work) a change is refused instead.
    static func trusted(_ bw: String) -> Bool {
        #if DEBUG
        if ProcessInfo.processInfo.environment["HUSHPORTER_BW_TEST_PATH"] != nil { return true }
        #endif
        let now = files(bw)
        var p = Store.policy()
        let changed = Program.unpinned(now, pins: p.settings.bitwardenPins ?? [:])
        if changed.isEmpty { return true }
        guard Thread.isMainThread else {
            Audit.log(.init(kind: "bw", program: bw, outcome: "refused", reason: "not approved yet or changed: " + changed.joined(separator: ", ")))
            return false
        }
        let first = p.settings.bitwardenPins == nil
        let rows = now.filter { changed.contains($0.path) }.flatMap { [("File", $0.path), ("Code hash", $0.fingerprint ?? "unreadable")] }
        let ok = MainActor.assumeIsolated {
            ConfirmFlow.present(symbol: "lock.rotation", title: first ? "Let the Bitwarden CLI open your Bitwarden vault?" : "The Bitwarden CLI changed. Trust it?",
                                subtitle: "Hushporter gives these files your Bitwarden master password. Approve only if you installed or updated Bitwarden CLI or Node yourself.",
                                rows: rows, action: "Trust with Touch ID", reason: "trust the Bitwarden CLI with your master password")
        }
        guard ok else {
            Audit.log(.init(kind: "bw", program: bw, outcome: "denied", reason: "pin not approved"))
            return false
        }
        p.settings.bitwardenPins = Dictionary(now.compactMap { f in f.fingerprint.map { (f.path, $0) } }, uniquingKeysWith: { $1 })
        try? Store.save(p)
        Audit.log(.init(kind: "bw", program: bw, outcome: "allowed", reason: "pinned " + changed.joined(separator: ", ")))
        return true
    }

    static func run(_ args: [String], env extra: [String: String] = [:]) -> (Int32, String) {
        let (rc, data) = runData(args, env: extra)
        return (rc, String(decoding: data, as: UTF8.self))
    }

    /// The same, with stdout as bytes: an export goes from bw's pipe to the import helper without a `String` copy.
    static func runData(_ args: [String], env extra: [String: String] = [:]) -> (Int32, Data) {
        guard let bw else { return (127, Data()) }
        if !extra.isEmpty, !trusted(bw) { return (77, Data()) }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: bw)
        p.arguments = args + ["--nointeraction"]
        // H5: the caller is the agent, so nothing of its environment goes to a program holding the master password.
        p.environment = SafeEnv.minimal(ProcessInfo.processInfo.environment, dirs: [(bw as NSString).deletingLastPathComponent], extra: extra)
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return (126, Data()) }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, data)
    }

    /// The whole vault as Bitwarden's own JSON, for the import (spec 2.3): unlock, export to the pipe, lock.
    static func exportJSON() -> Data? {
        guard let s = session() else { return nil }
        defer { _ = run(["lock"], env: ["BW_SESSION": s]) }
        let (rc, data) = runData(["--raw", "export", "--format", "json"], env: ["BW_SESSION": s])
        return rc == 0 && !data.isEmpty ? data : nil
    }

    /// A session key for this call only, or nil.
    static func session() -> String? {
        guard let master = Store.value(Sources.bitwardenMaster) else { return nil }
        let (rc, out) = run(["unlock", "--passwordenv", "ASKPASS_BW_PASSWORD", "--raw"], env: ["ASKPASS_BW_PASSWORD": master])
        let key = out.trimmingCharacters(in: .whitespacesAndNewlines)
        return rc == 0 && !key.isEmpty ? key : nil
    }

    static func get(item: String, field: String) -> String? {
        guard let s = session() else { return nil }
        defer { _ = run(["lock"], env: ["BW_SESSION": s]) }
        let (rc, out) = run(["get", field, item, "--raw"], env: ["BW_SESSION": s])
        let v = out.trimmingCharacters(in: .newlines)
        return rc == 0 && !v.isEmpty ? v : nil
    }

    /// `bw` with Touch ID instead of the master password, for your own interactive terminal. Refused under any AI agent
    /// ancestor or non-TTY stdin (`HIGH-07`), and always requires explicit Touch ID confirmation.
    @MainActor
    static func passthrough(_ args: [String]) -> Never {
        let ancestors = Proc.ancestors(of: getpid())
        let agentNames: Set<String> = ["claude", "codex", "cursor", "windsurf", "goose", "opencode", "antigravity", "aider", "cline", "roo"]
        let agentMatch = ClaudeCommand.find(in: ancestors) != nil || ancestors.contains(where: { p in
            let base = (p.path as NSString).lastPathComponent.lowercased()
            let lower = p.path.lowercased()
            return ClaudeCommand.isClaude(p.path) || agentNames.contains(base) || agentNames.contains(where: { lower.contains("/\($0).app/") })
        })
        if agentMatch || isatty(STDIN_FILENO) == 0 {
            let reason = agentMatch ? "run by an AI agent" : "non-interactive stdin (no TTY)"
            Audit.log(.init(kind: "bw", command: (["bw"] + args).joined(separator: " "), outcome: "refused", reason: reason))
            fail("refused: bw passthrough requires an interactive human terminal and cannot run under an AI agent. Bind a Bitwarden item to a key instead.", code: 77)
        }
        guard let bw else { fail("Bitwarden CLI not found: brew install bitwarden-cli", code: 127) }
        guard trusted(bw) else { fail("refused: the Bitwarden CLI files are not the ones you approved", code: 77) }
        guard Auth.confirm("unlock Bitwarden for this command") else { fail("cancelled", code: 77) }
        guard let s = session() else { fail("could not unlock Bitwarden: run `bw login` once, and add BITWARDEN_MASTER with hushporter add", code: 74) }
        Audit.log(.init(kind: "bw", command: (["bw"] + args).joined(separator: " "), outcome: "allowed"))
        let p = Process()
        p.executableURL = URL(fileURLWithPath: bw)
        p.arguments = args
        var env = SafeEnv.clean(ProcessInfo.processInfo.environment, dirs: [(bw as NSString).deletingLastPathComponent]).env
        env["BW_SESSION"] = s
        p.environment = env
        try? p.run()
        p.waitUntilExit()
        _ = run(["lock"], env: ["BW_SESSION": s])
        exit(p.terminationStatus)
    }
}
