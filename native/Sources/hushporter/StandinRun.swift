#if DEBUG
import CryptoKit
import Foundation
import VaultCore

/// The Stand-in run binding (SPEC 7.8) for its conformance suite (protocol/conformance/cli.mjs), debug builds only:
///     hushporter --config FILE run NAME... -- PROGRAM [ARGS...]
/// FILE is the suite's config (keys with values and `programs`, receipts), never the vault. What is checked and how
/// the program starts are Hushporter's own: the code-runner list (Program.refusal), the listed-program rules
/// (ListedProgram.refusal), and Spawn.run, which builds the environment, puts the listed arguments first and scrubs
/// the output. This file adds only what the config shape needs: pins by SHA-256, `commands`, `env_allow`, chained
/// receipts, and the suite's exit codes (77 refused, 78 a config that breaks the rules).
enum StandinRun {
    struct Binding { let path, pin, name: String; let commands: [[String]]? }
    struct Key { let name, value: String; let programs: [Binding]; let allow: [String] }

    static func say78(_ why: String) -> Never { FileHandle.standardError.write(Data("stand-in: refusing to start: \(why)\n".utf8)); exit(78) }

    static func main(_ rest: [String]) -> Never {
        // rest: FILE run NAME... -- PROGRAM [ARGS...]
        guard rest.count >= 2, rest[1] == "run", let dash = rest.firstIndex(of: "--"), dash > 1 else {
            FileHandle.standardError.write(Data("usage: hushporter --config FILE run NAME... -- PROGRAM [ARGS...]\n".utf8)); exit(64)
        }
        guard let raw = FileManager.default.contents(atPath: rest[0]), let cfg = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any] else {
            say78("the config cannot be read")
        }
        let keys = policy(cfg)
        guard let r = cfg["receipts"] as? [String: Any], let path = r["path"] as? String else { say78("no receipts path") }
        let receipts = Receipts(path: path, key: (r["key_hex"] as? String).flatMap(hex))
        let names = Array(rest[2..<dash]), argv = Array(rest[(dash + 1)...])

        // What the agent typed may hold a value: it is taken out of the receipt and the refusal.
        let needles = ScrubNeedles(secrets: keys.values.map { (name: $0.name, value: $0.value) })
        switch decide(keys, names: names, argv: argv) {
        case .refuse(let code, let said):
            let detail = needles.logSafe(said)
            guard receipts.write(["decision": "refuse", "code": code, "names": names.map(needles.logSafe), "program": needles.logSafe(argv.first ?? "")]) else { refused("audit-failed", "the receipt could not be written; nothing ran") }
            refused(code, detail)
        case .run(let real, let ks):
            guard receipts.write(["decision": "run", "names": names, "program": real, "argv_sha256": argvDigest(Array(argv.dropFirst())), "exposure": "E2"]) else {
                refused("audit-failed", "the receipt could not be written; nothing ran")
            }
            exit(Spawn.run(program: real, args: Array(argv.dropFirst()), argv0: argv[0], secrets: ks.map { ($0.name, $0.value) }, stdin: nil,
                           allow: ks.flatMap(\.allow)))
        }
    }

    static func refused(_ code: String, _ detail: String) -> Never {
        FileHandle.standardError.write(Data("stand-in: refused \(code): \(detail)\n".utf8)); exit(77)
    }

    static func hex(_ s: String) -> Data? {
        guard s.count % 2 == 0 else { return nil }
        var d = Data(); var i = s.startIndex
        while i < s.endIndex { let j = s.index(i, offsetBy: 2); guard let b = UInt8(s[i..<j], radix: 16) else { return nil }; d.append(b); i = j }
        return d
    }

    static func sha256(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }
    static func argvDigest(_ a: [String]) -> String { sha256(a.reduce(into: Data()) { $0.append(Data($1.utf8)); $0.append(0) }) }

    static func realPath(_ p: String) -> String? {
        guard let r = realpath(p, nil) else { return nil }
        defer { free(r) }
        return String(cString: r)
    }

    /// The config's keys, checked once; anything that breaks the rules stops the run (78).
    static func policy(_ cfg: [String: Any]) -> [String: Key] {
        guard let list = cfg["keys"] as? [[String: Any]] else { say78("keys is a list") }
        var out: [String: Key] = [:]
        for k in list {
            guard let name = k["name"] as? String, KeyName.isValid(name) else { say78("a key name is A to Z, 0 to 9 and _") }
            guard out[name] == nil else { say78("\(name): named twice") }
            guard let value = k["value"] as? String, value.count >= 8 else { say78("\(name): value missing or shorter than 8 characters") }
            guard let ps = k["programs"] else { continue }
            guard let programs = ps as? [[String: Any]], (1...64).contains(programs.count) else { say78("\(name): programs is 1 to 64 bindings") }
            let bindings = programs.map { p -> Binding in
                guard Set(p.keys).isSubset(of: ["path", "pin", "commands"]) else { say78("\(name): a binding is path, pin and commands") }
                guard let path = p["path"] as? String, path.hasPrefix("/"), realPath(path) == path else { say78("\(name): a program is named by its absolute real path") }
                guard let pin = p["pin"] as? String, pin.range(of: "^sha256:[0-9a-f]{64}$", options: .regularExpression) != nil else { say78("\(name): a pin is sha256: and 64 hex digits") }
                if let why = Program.refusal(path) { say78("\(name): \(why)") }
                var commands: [[String]]?
                if let c = p["commands"] {
                    guard let cs = c as? [String], cs.count <= 64, cs.allSatisfy({ $0.count <= 256 && $0.range(of: "^[\\x21-\\x7e]+( [\\x21-\\x7e]+)*$", options: .regularExpression) != nil }) else {
                        say78("\(name): commands are 1 to 256 printable characters, words apart by one space")
                    }
                    commands = cs.map { $0.split(separator: " ").map(String.init) }
                }
                let base = (path as NSString).lastPathComponent
                if ListedProgram.isListed(base), commands?.isEmpty ?? true { say78("\(name): \(base) gets a key only for the commands its rule lists") }
                return Binding(path: path, pin: pin, name: base, commands: commands)
            }
            let allow = k["env_allow"] as? [String] ?? []
            guard (k["env_allow"] == nil || k["env_allow"] is [String]),
                  allow.allSatisfy({ $0.range(of: "^[A-Za-z_][A-Za-z0-9_]{0,127}$", options: .regularExpression) != nil && SafeEnv.isAllowable($0) }) else {
                say78("\(name): env_allow names variables, never DYLD_*, LD_* or NODE_OPTIONS")
            }
            out[name] = Key(name: name, value: value, programs: bindings, allow: allow)
        }
        return out
    }

    enum Decision { case refuse(String, String), run(String, [Key]) }

    static func decide(_ keys: [String: Key], names: [String], argv: [String]) -> Decision {
        guard !names.isEmpty, let typed = argv.first else { return .refuse("bad-request", "run NAME... -- PROGRAM [ARGS...]") }
        var ks: [Key] = []
        for n in names {
            guard let k = keys[n] else { return .refuse("unknown-key", "\(n) is not a key for programs") }
            ks.append(k)
        }
        let args = Array(argv.dropFirst())
        if let why = Program.refusal(typed) { return .refuse("code-runner", why) }
        let env = ProcessInfo.processInfo.environment
        let cwd = FileManager.default.currentDirectoryPath
        let tries = typed.contains("/") ? [typed.hasPrefix("/") ? typed : cwd + "/" + typed]
            : (env["PATH"] ?? "").split(separator: ":").map { ($0.hasPrefix("/") ? String($0) : cwd + "/" + $0) + "/" + typed }
        var isDir: ObjCBool = false
        guard let found = tries.first(where: { FileManager.default.isExecutableFile(atPath: $0) && FileManager.default.fileExists(atPath: $0, isDirectory: &isDir) && !isDir.boolValue }),
              let real = realPath(found) else { return .refuse("program-not-bound", "\(typed) is not found") }
        if let why = Program.refusal(real) { return .refuse("code-runner", why) }
        guard let bytes = FileManager.default.contents(atPath: real) else { return .refuse("program-not-bound", "the program cannot be read") }
        let pin = "sha256:" + sha256(bytes)
        for k in ks {
            guard let b = k.programs.first(where: { $0.path == real }) else { return .refuse("program-not-bound", "\(k.name) is not bound to \(real)") }
            guard b.pin == pin else { return .refuse("program-changed", "\(real) changed since \(k.name) was bound to it") }
            if let cs = b.commands, !cs.contains(where: { args.starts(with: $0) }) {
                return .refuse("command-not-listed", "\(k.name) runs \(b.name) only as: " + cs.map { $0.joined(separator: " ") }.joined(separator: ", "))
            }
        }
        let base = (real as NSString).lastPathComponent
        if ListedProgram.isListed(base), let why = ListedProgram.refusal(base, args) { return .refuse("command-refused", why) }
        return .run(real, ks)
    }

    /// Stand-in 9: one value-free JSON line per decision, `n` its number and `prev` the link over the line before
    /// (HMAC-SHA256 under the receipt key, or SHA-256 without one). A log that does not verify stops the run (78).
    final class Receipts {
        let path: String, key: Data?
        var n = 0, last = "start"
        init(path: String, key: Data?) {
            self.path = path; self.key = key
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir) else { return }
            guard !isDir.boolValue, let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
            for line in text.split(separator: "\n") where !line.isEmpty {
                guard let e = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any], e["prev"] as? String == last,
                      e["n"] as? Int == n else { StandinRun.say78("the receipt log does not verify at line \(n)") }
                last = link(String(line)); n += 1
            }
        }
        func link(_ s: String) -> String {
            if let key { return HMAC<SHA256>.authenticationCode(for: Data(s.utf8), using: SymmetricKey(data: key)).map { String(format: "%02x", $0) }.joined() }
            return StandinRun.sha256(Data(s.utf8))
        }
        /// false when the line could not be written: then nothing runs.
        func write(_ entry: [String: Any]) -> Bool {
            var e = entry.mapValues { v -> Any in (v as? String).map { $0.replacingOccurrences(of: "\r", with: " ").replacingOccurrences(of: "\n", with: " ") } ?? v }
            e["v"] = "sti1"; e["n"] = n; e["ts"] = ISO8601DateFormatter().string(from: Date()); e["prev"] = last
            guard let d = try? JSONSerialization.data(withJSONObject: e, options: [.sortedKeys, .withoutEscapingSlashes]),
                  let line = String(data: d, encoding: .utf8) else { return false }
            let fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0o600)
            guard fd >= 0 else { return false }
            defer { close(fd) }
            let bytes = Array((line + "\n").utf8)
            guard bytes.withUnsafeBytes({ Darwin.write(fd, $0.baseAddress, $0.count) }) == bytes.count, fsync(fd) == 0 else { return false }
            last = link(line); n += 1
            return true
        }
    }
}
#endif
