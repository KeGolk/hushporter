import CryptoKit
import Foundation
import Security
import VaultCore

/// Moving the vault to a new build. The keychain ties every item to the exact code hash of the binary that wrote it
/// (no Apple Team ID here, so a self-signed identity does not carry over; measured 2026-10-24), so an update cannot
/// read the old items. The installed build hands them over instead, in memory:
///   old `handover NEW`  checks NEW is signed by the same certificate as itself, asks the person with Touch ID (H1),
///                       reads every item, deletes them, starts `NEW receive` and writes the items to its stdin;
///                       on failure it writes them back. Cancel exits 77 and touches nothing.
///   new `receive`       accepts only from the installed root-owned build (or the 0.2 askpass-vault build it
///                       replaces), signed by the same certificate as itself, then writes the items as its own.
/// No certificate hash is written in the code: each build reads its own signature, so every user's local identity works.
enum Handover {
    static let installed = SelfPath.installed
    /// 0.2 shipped as askpass-vault; its vault moves into the first Hushporter build (install.sh bridges the identifier).
    static let legacy = "/usr/local/libexec/askpass/askpass-vault"
    static let identifier = "hushporter"

    /// SHA-1 of the root certificate this running binary is signed with, as a code-signing requirement wants it.
    static func ownRoot() -> String? {
        var me: SecCode?
        var stat: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me, SecCodeCopyStaticCode(me, [], &stat) == errSecSuccess, let stat,
              SecCodeCopySigningInformation(stat, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let certs = (info as? [String: Any])?[kSecCodeInfoCertificates as String] as? [SecCertificate], let root = certs.last else { return nil }
        return Insecure.SHA1.hash(data: SecCertificateCopyData(root) as Data).map { String(format: "%02x", $0) }.joined()
    }

    /// Same certificate as this build. A successor must also carry our identifier; a sender (a root-owned build at
    /// `installed` or `legacy`) may carry an older one, which install.sh reads from the 0.2 binary's own signature.
    static func requirement(identifier: String?) -> String? {
        ownRoot().map { root in identifier.map { #"identifier "\#($0)" and certificate root = H"\#(root)""# } ?? #"certificate root = H"\#(root)""# }
    }

    /// Signed by this build's certificate with `identifier` (nil: any identifier).
    static func isOurs(_ path: String, identifier: String? = Handover.identifier) -> Bool {
        var code: SecStaticCode?
        var req: SecRequirement?
        guard let requirement = requirement(identifier: identifier), SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req else { return false }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode)
        return SecStaticCodeCheckValidity(code, flags, req) == errSecSuccess
    }

    @MainActor
    static func send(to newPath: String) -> Never {
        guard Proc.realPath(getpid()) == installed else { fail("handover runs only from \(installed)", code: 77) }
        guard isOurs(newPath) else { fail("refused: \(newPath) is not signed with this build's certificate", code: 77) }
        // The hash the person approves is read once, and the receiver runs only if the kernel loaded exactly that code.
        guard let shown = Program.fingerprint(newPath), shown.hasPrefix("cdhash:") else {
            fail("refused: \(newPath) has no readable code hash", code: 77)
        }
        let outcome = VaultMove.send(
            // H1: the local identity signs anything without a prompt, so the certificate alone proves nothing.
            confirm: {
                ConfirmFlow.present(symbol: "arrow.triangle.2.circlepath", title: "Move your vault to a new Hushporter build?",
                                    subtitle: "Approve only while you are running install.sh. Anything else asking for this is trying to copy your keys.",
                                    rows: [("New build", newPath), ("Code hash", shown)],
                                    action: "Move with Touch ID", reason: "move your vault to a new Hushporter build")
            },
            read: {
                // The signing key moves with the rest: this build must not make a new one once its own is gone.
                Audit.headSigner = nil
                var items: [String: Data] = [:]
                // Every item in the service, so an item added later (team, decoys, the unlock window) is never left behind.
                let move = Array(Set(Keychain.allAccounts() + [Keychain.policyAccount, Keychain.sessionAccount,
                                                AuditChain.account, KeychainStoreKeys.rootAccount, KeychainStoreKeys.counterAccount]))
                for a in move { if let d = Keychain.read(a) { items[a] = d } }
                return items
            },
            delete: { Keychain.delete($0) },
            deliver: { items in
                deliver(items, to: newPath, args: ["receive"], shown: shown, requirement: requirement(identifier: identifier))
            },
            restore: restore)
        switch outcome {
        case .cancelled:
            Audit.log(.init(kind: "handover", outcome: "denied", reason: "cancelled"))
            fail("cancelled; nothing was moved", code: 77)
        case .failed(let why): fail(why)
        case .moved(let n):
            Audit.log(.init(kind: "handover", outcome: "allowed", reason: "\(n) items"))
            print("handed over \(n) items")
            exit(0)
        }
    }

    /// Starts the receiver suspended and writes the items to its stdin only if the code the kernel loaded is the code
    /// the person approved: its cdhash equals `shown` and it meets `requirement`. A file swapped while the panel waited
    /// (install.sh stages the build in a folder any program running as you can write) is killed before its first
    /// instruction and gets nothing. nil when delivered, else why not; the caller then restores the items.
    static func deliver(_ items: [String: Data], to path: String, args: [String], shown: String, requirement: String?) -> String? {
        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else { return "cannot start \(path): no pipe" }
        let readEnd = fds[0], writeEnd = fds[1]
        var fa: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        posix_spawn_file_actions_adddup2(&fa, readEnd, 0)
        posix_spawn_file_actions_addinherit_np(&fa, 1)
        posix_spawn_file_actions_addinherit_np(&fa, 2)
        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_CLOEXEC_DEFAULT))
        let argv = ([path] + args).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        var pid: pid_t = 0
        let rc = posix_spawn(&pid, path, &fa, &attr, argv, environ)
        close(readEnd)
        guard rc == 0 else { close(writeEnd); return "cannot start \(path): \(String(cString: strerror(rc)))" }
        let stop = { (why: String) -> String in
            kill(pid, SIGKILL); var st: Int32 = 0; waitpid(pid, &st, 0); close(writeEnd)
            Audit.log(.init(kind: "handover", outcome: "refused", reason: why))
            return "refused: \(why); your keys stay with this build"
        }
        let loaded = Spawn.runningCDHash(pid).map { "cdhash:" + $0 }
        guard let loaded, loaded == shown else {
            return stop("the new build changed after you approved it (loaded \(loaded?.prefix(23) ?? "unreadable"), approved \(shown.prefix(23)))")
        }
        if let requirement {
            var code: SecCode?
            var req: SecRequirement?
            guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess, let code,
                  SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req,
                  SecCodeCheckValidity(code, [], req) == errSecSuccess else {
                return stop("the new build is not signed with this build's certificate")
            }
        }
        kill(pid, SIGCONT)
        let data = (try? JSONEncoder().encode(items.mapValues { $0.base64EncodedString() })) ?? Data()
        let out = FileHandle(fileDescriptor: writeEnd, closeOnDealloc: true)
        out.write(data)
        try? out.close()
        var st: Int32 = 0
        while waitpid(pid, &st, 0) == -1 && errno == EINTR {}
        let ok = (st & 0x7f) == 0 && ((st >> 8) & 0xff) == 0
        return ok ? nil : "the new build refused the handover; your keys stay with this build"
    }

    #if DEBUG
    /// scripts/handovercheck: `deliver` with planted test items, never a vault item. Shows the hash of PATH, waits
    /// until the file GO exists (the check swaps PATH meanwhile, as a program could while the panel waits), then
    /// delivers to PATH. HUSHPORTER_TEST_HANDOVER_UNCHECKED=1 is the control: the old start by path, no hash compare.
    static func selftest(_ rest: [String]) -> Never {
        guard rest.count == 3 else { fail("handover-selftest PATH GO REQUIREMENT|-", code: 64) }
        let (path, go, reqArg) = (rest[0], rest[1], rest[2])
        guard let shown = Program.fingerprint(path) else { fail("no hash for \(path)") }
        print("shown \(shown)"); fflush(stdout)
        while !FileManager.default.fileExists(atPath: go) { usleep(20_000) }
        let items = ["hp-test-item": Data((ProcessInfo.processInfo.environment["HUSHPORTER_TEST_HANDOVER_ITEM"] ?? "planted").utf8)]
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_HANDOVER_UNCHECKED"] == "1" {
            let p = Process(); p.executableURL = URL(fileURLWithPath: path)
            let pipe = Pipe(); p.standardInput = pipe
            do { try p.run() } catch { fail("cannot start") }
            pipe.fileHandleForWriting.write((try? JSONEncoder().encode(items.mapValues { $0.base64EncodedString() })) ?? Data())
            try? pipe.fileHandleForWriting.close(); p.waitUntilExit()
            print("delivered (unchecked)"); exit(0)
        }
        if let why = deliver(items, to: path, args: [], shown: shown, requirement: reqArg == "-" ? nil : reqArg) { print(why); exit(77) }
        print("delivered"); exit(0)
    }
    #endif

    static func restore(_ items: [String: Data]) {
        for (a, d) in items { try? Keychain.write(a, d) }
    }

    static func receive() -> Never {
        guard let from = Proc.asker()?.path, [installed, legacy].contains(from), isOurs(from, identifier: nil) else {
            fail("refused: a handover comes only from \(installed)", code: 77)
        }
        let data = FileHandle.standardInput.readDataToEndOfFile()
        guard let items = try? JSONDecoder().decode([String: String].self, from: data) else { fail("handover data unreadable") }
        for (a, b64) in items {
            guard let d = Data(base64Encoded: b64) else { continue }
            do { try Keychain.write(a, d) } catch { fail("\(error)") }
        }
        exit(0)
    }
}
