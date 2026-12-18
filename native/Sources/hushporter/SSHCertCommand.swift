import Darwin
import Foundation
import VaultCore

/// N10: `ssh-ca new NAME` makes a certificate authority whose private key goes straight into the vault and prints the
/// public line for servers' TrustedUserCAKeys. `ssh-cert NAME --pub FILE [--principal USER] [--minutes N]` signs that
/// public key for N minutes (default 10, at most 60). CRIT-09: signing runs wholly in-process via CryptoKit Ed25519
/// (no throwaway ssh-agent, no subprocess, no TOCTOU re-read of --pub).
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
              let pubText = readRegularPubKey(pubPath),
              pubText.hasPrefix("ssh-") || pubText.hasPrefix("ecdsa-sha2-") else { fail(usage, code: 64) }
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

        let now = Date()
        let id = "hushporter-\(name.lowercased())-\(Int(now.timeIntervalSince1970))"
        let cert = String(pubPath.dropLast(4)) + "-cert.pub"
        do {
            let certLine = try SSHCA.signUserCertificate(
                caPEM: ca,
                userPublicKeyLine: pubText,
                keyID: id,
                principals: [principal],
                validAfter: now.addingTimeInterval(-60),
                validBefore: now.addingTimeInterval(TimeInterval(minutes * 60))
            )
            try writeCertNoFollow(cert, contents: Data((certLine + "\n").utf8))
        } catch {
            fail("\(error)")
        }
        Audit.log(.init(kind: "run", key: name, outcome: "allowed", reason: "ssh-cert \(id) for \(principal), \(minutes) min"))
        print("signed \(cert) for \(principal), valid \(minutes) minutes (id \(id)). ssh uses it next to the key automatically.")
        exit(0)
    }

    private struct SigningError: Error, CustomStringConvertible {
        let description: String
        init(_ description: String) { self.description = description }
    }

    /// Reads `--pub` once without following symlinks or blocking on FIFOs (`CRIT-09`).
    private static func readRegularPubKey(_ path: String) -> String? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0, st.st_size <= 65_536 else { return nil }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &buf, buf.count)
            if n < 0 { return nil }
            if n == 0 { break }
            out.append(buf, count: n)
            if out.count > 65_536 { return nil }
        }
        return String(data: out, encoding: .utf8)
    }

    /// Writes the signed `-cert.pub` without following a symlink (`CRIT-09`).
    private static func writeCertNoFollow(_ path: String, contents: Data) throws {
        let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o644)
        guard fd >= 0 else { throw SigningError("cannot write certificate file \(path)") }
        defer { close(fd) }
        var off = 0
        try contents.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            while off < contents.count {
                let n = Darwin.write(fd, base + off, contents.count - off)
                if n <= 0 { throw SigningError("failed writing certificate file \(path)") }
                off += n
            }
        }
    }

    static func caKey(_ name: String) -> String? {
        #if DEBUG
        if let t = ProcessInfo.processInfo.environment["HUSHPORTER_SSHCERT_TEST_KEY_FILE"] { return try? String(contentsOfFile: t, encoding: .utf8) }
        #endif
        return Store.value(name)
    }
}
