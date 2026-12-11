import Foundation
import VaultCore

/// N10: `ssh-ca new NAME` makes a certificate authority whose private key goes straight into the vault and prints the
/// public line for servers' TrustedUserCAKeys. `ssh-cert NAME --pub FILE [--principal USER] [--minutes N]` signs that
/// public key for N minutes (default 10, at most 60). The CA key is used only inside a private, throwaway ssh-agent
/// fed on stdin, so it is never written to a file, never in argv, and never printed.
@MainActor
enum SSHCertCommand {
    static func caPublicFile(_ name: String) -> URL { Audit.dir.appendingPathComponent("\(name).ca.pub") }

    static func newCA(_ a: [String]) -> Never {
        guard a.count == 1, KeyName.isValid(a[0]) else { fail("usage: hushporter ssh-ca new NAME", code: 64) }
        let name = a[0]
        guard Store.value(name) == nil else { fail("\(name) already holds a value; pick another name", code: 65) }
        guard ConfirmFlow.present(symbol: "checkmark.seal.fill", title: "Create the SSH certificate authority \(name)?",
                                  subtitle: "Its private key goes straight into your vault. Servers that trust it accept short-lived certificates instead of stored keys.",
                                  rows: [("Key", name), ("Type", "Ed25519")], action: "Create with Touch ID", reason: "create the SSH CA \(name)") else { fail("cancelled", code: 77) }
        let (priv, pub) = SSHCA.generate(comment: "hushporter-ca-\(name.lowercased())")
        do { try Store.put(name, priv) } catch { fail("\(error)") }
        var p = Store.policy()
        var r = p.keys[name] ?? KeyRule(mode: .ask)
        r.note = "SSH certificate authority; public key in \(caPublicFile(name).path)"
        p.keys[name] = r
        try? Store.save(p)
        FileManager.default.createFile(atPath: caPublicFile(name).path, contents: Data((pub + "\n").utf8), attributes: [.posixPermissions: 0o644])
        Audit.log(.init(kind: "rule", key: name, outcome: "allowed", reason: "ssh-ca new"))
        print(pub)
        print("on each server, put that line in a file named by TrustedUserCAKeys in sshd_config; then: hushporter ssh-cert \(name) --pub ~/.ssh/id_ed25519.pub")
        exit(0)
    }

    static func sign(_ a: [String]) -> Never {
        let usage = "usage: hushporter ssh-cert CA_NAME --pub PUBLIC_KEY_FILE [--principal USER] [--minutes N]"
        guard let name = a.first, KeyName.isValid(name) else { fail(usage, code: 64) }
        let opt = { (flag: String) in a.firstIndex(of: flag).flatMap { $0 + 1 < a.count ? a[$0 + 1] : nil } }
        guard let pubPath = opt("--pub").map({ ($0 as NSString).expandingTildeInPath }), pubPath.hasSuffix(".pub"),
              let pubText = try? String(contentsOfFile: pubPath, encoding: .utf8), pubText.hasPrefix("ssh-") else { fail(usage, code: 64) }
        let principal = opt("--principal") ?? NSUserName()
        guard principal.range(of: "^[A-Za-z0-9._-]{1,32}$", options: .regularExpression) != nil else { fail("bad principal", code: 64) }
        let minutes = min(max(Int(opt("--minutes") ?? "10") ?? 10, 1), 60)
        guard FileManager.default.fileExists(atPath: caPublicFile(name).path) else { fail("\(name) is not an SSH CA made here; run: hushporter ssh-ca new \(name)", code: 65) }
        var approved = false
        #if DEBUG
        approved = ProcessInfo.processInfo.environment["HUSHPORTER_SSHCERT_TEST_APPROVE"] == "yes"
        #endif
        let keyText = pubText.split(separator: " ").prefix(2).joined(separator: " ")
        guard approved || ConfirmFlow.present(symbol: "checkmark.seal.fill", title: "Sign an SSH certificate for \(minutes) minutes?",
                                              subtitle: "It lets this key log in as \(principal) on servers that trust \(name), until it expires.",
                                              rows: [("CA", name), ("Key", String(keyText.suffix(24))), ("As", principal), ("Valid", "\(minutes) min")],
                                              action: "Sign with Touch ID", reason: "sign an SSH certificate with \(name)") else { fail("cancelled", code: 77) }
        guard let ca = caKey(name) else { fail("\(name) has no value stored", code: 65) }

        let id = "hushporter-\(name.lowercased())-\(Int(Date().timeIntervalSince1970))"
        do {
            try signWithAgent(ca: ca, publicCA: caPublicFile(name).path, id: id,
                              principal: principal, minutes: minutes, pubPath: pubPath)
        } catch {
            fail("\(error)")
        }
        let cert = String(pubPath.dropLast(4)) + "-cert.pub"
        Audit.log(.init(kind: "run", key: name, outcome: "allowed", reason: "ssh-cert \(id) for \(principal), \(minutes) min"))
        print("signed \(cert) for \(principal), valid \(minutes) minutes (id \(id)). ssh uses it next to the key automatically.")
        exit(0)
    }

    private struct SigningError: Error, CustomStringConvertible {
        let description: String
        init(_ description: String) { self.description = description }
    }

    // Return or throw before the CLI exits, so both the child and its socket are cleaned up on every path.
    private static func signWithAgent(ca: String, publicCA: String, id: String,
                                      principal: String, minutes: Int, pubPath: String) throws {
        var parent = FileManager.default.temporaryDirectory
        #if DEBUG
        let env = ProcessInfo.processInfo.environment
        if env["HUSHPORTER_SSHCERT_TEST_KEY_FILE"] != nil, let state = env["HUSHPORTER_TEST_STATE"] {
            parent = URL(fileURLWithPath: state, isDirectory: true)
        }
        #endif
        let dir = parent.appendingPathComponent("hp-ca-\(UUID().uuidString.prefix(12))")
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        } catch {
            throw SigningError("cannot create private ssh-agent directory")
        }
        defer { try? FileManager.default.removeItem(at: dir) }
        let sock = dir.appendingPathComponent("a.sock").path
        let agent = Process()
        agent.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-agent")
        agent.arguments = ["-D", "-a", sock]
        agent.standardOutput = FileHandle.nullDevice; agent.standardError = FileHandle.nullDevice
        do { try agent.run() } catch { throw SigningError("cannot start ssh-agent") }
        defer {
            if agent.isRunning { agent.terminate() }
            agent.waitUntilExit()
        }
        for _ in 0..<50 where !FileManager.default.fileExists(atPath: sock) { usleep(50_000) }
        guard run("/usr/bin/ssh-add", ["-q", "-"], env: ["SSH_AUTH_SOCK": sock], stdin: ca) == 0 else {
            throw SigningError("the CA key did not load")
        }
        let code = run("/usr/bin/ssh-keygen", ["-q", "-U", "-s", publicCA, "-I", id, "-n", principal, "-V", "+\(minutes)m", pubPath],
                       env: ["SSH_AUTH_SOCK": sock], stdin: nil)
        guard code == 0 else { throw SigningError("signing failed (ssh-keygen exit \(code))") }
    }

    static func caKey(_ name: String) -> String? {
        #if DEBUG
        if let t = ProcessInfo.processInfo.environment["HUSHPORTER_SSHCERT_TEST_KEY_FILE"] { return try? String(contentsOfFile: t, encoding: .utf8) }
        #endif
        return Store.value(name)
    }

    /// Runs a tool with only the given environment; stdout and stderr go nowhere, so nothing it says can carry a key.
    static func run(_ exe: String, _ args: [String], env: [String: String], stdin: String?) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = env.merging(["PATH": "/usr/bin:/bin"]) { a, _ in a }
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        let i = Pipe()
        p.standardInput = stdin == nil ? FileHandle.nullDevice : i
        do { try p.run() } catch { return 127 }
        if let stdin { i.fileHandleForWriting.write(Data(stdin.utf8)); try? i.fileHandleForWriting.close() }
        p.waitUntilExit()
        return p.terminationStatus
    }
}
