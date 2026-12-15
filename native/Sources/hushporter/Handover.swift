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
        // RT-03: two phases. The new build stages every item under its own staging service and reads each back; only
        // when its digest matches ours are our items deleted, and only then does it commit. A crash or a kill before
        // that leaves every item here; after it, the receiver commits what only it still holds.
        let move = MoveSession(path: newPath, shown: shown, requirement: requirement(identifier: identifier))
        let outcome = VaultMove.sendTwoPhase(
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
            stage: { move.stage($0) },
            delete: { Keychain.delete($0) },
            commit: { move.commit() },
            cleanupStage: { move.abort() },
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

    /// The sender's side of one two-phase move: the receiver started suspended, checked against the approved code hash
    /// and requirement before its first instruction, then spoken to over a pipe each way.
    final class MoveSession {
        let path: String, shown: String, requirement: String?
        var pid: pid_t = 0
        var toChild: Int32 = -1, fromChild: Int32 = -1
        init(path: String, shown: String, requirement: String?) { self.path = path; self.shown = shown; self.requirement = requirement }

        /// nil once the receiver staged every item and its digest matches ours; else why not (nothing deleted yet).
        func stage(_ items: [String: Data]) -> String? {
            var inPipe: [Int32] = [0, 0], outPipe: [Int32] = [0, 0]
            guard pipe(&inPipe) == 0 else { return "cannot start \(path): no pipe" }
            guard pipe(&outPipe) == 0 else { close(inPipe[0]); close(inPipe[1]); return "cannot start \(path): no pipe" }
            var fa: posix_spawn_file_actions_t?
            posix_spawn_file_actions_init(&fa)
            defer { posix_spawn_file_actions_destroy(&fa) }
            posix_spawn_file_actions_adddup2(&fa, inPipe[0], 0)
            posix_spawn_file_actions_adddup2(&fa, outPipe[1], 1)
            posix_spawn_file_actions_addinherit_np(&fa, 2)
            var attr: posix_spawnattr_t?
            posix_spawnattr_init(&attr)
            defer { posix_spawnattr_destroy(&attr) }
            posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_CLOEXEC_DEFAULT))
            let argv = [path, "receive"].map { strdup($0) } + [nil]
            defer { argv.forEach { free($0) } }
            let rc = posix_spawn(&pid, path, &fa, &attr, argv, environ)
            close(inPipe[0]); close(outPipe[1])
            toChild = inPipe[1]; fromChild = outPipe[0]
            guard rc == 0 else { pid = 0; closeAll(); return "cannot start \(path): \(String(cString: strerror(rc)))" }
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
            signal(SIGPIPE, SIG_IGN)
            kill(pid, SIGCONT)
            let body = (try? JSONEncoder().encode(items.mapValues { $0.base64EncodedString() })) ?? Data()
            guard writeAll(Data((VaultMove.header + "\n").utf8) + body + Data("\n".utf8)) else {
                return stop("the new build did not take the items")
            }
            guard let line = readLine(), line == "staged " + VaultMove.digest(items) else {
                return stop("the new build did not confirm it holds every item")
            }
            return nil
        }

        /// After our items are deleted: the receiver writes them as its own and drops the staged copies.
        func commit() -> String? {
            guard pid > 0, writeAll(Data("commit\n".utf8)) else { return "the new build is gone before commit" }
            let line = readLine()
            let ok = wait() && line == "committed"
            return ok ? nil : "the new build could not commit the items"
        }

        /// The stage failed or the commit did: close our side without "commit", so the receiver drops its staged copies
        /// of every item still here (VaultMove.orphanCommit).
        func abort() {
            if toChild >= 0 { close(toChild); toChild = -1 }
            if pid > 0 { _ = wait() }
            closeAll()
        }

        private func stop(_ why: String) -> String {
            if pid > 0 { kill(pid, SIGKILL); _ = wait() }
            closeAll()
            Audit.log(.init(kind: "handover", outcome: "refused", reason: why))
            return "refused: \(why); your keys stay with this build"
        }

        private func wait() -> Bool {
            var st: Int32 = 0
            while waitpid(pid, &st, 0) == -1 && errno == EINTR {}
            pid = 0
            return (st & 0x7f) == 0 && ((st >> 8) & 0xff) == 0
        }

        private func closeAll() {
            if toChild >= 0 { close(toChild); toChild = -1 }
            if fromChild >= 0 { close(fromChild); fromChild = -1 }
        }

        private func writeAll(_ d: Data) -> Bool {
            d.withUnsafeBytes { p in
                var off = 0
                while off < d.count {
                    let n = write(toChild, p.baseAddress! + off, d.count - off)
                    if n <= 0 { return false }
                    off += n
                }
                return true
            }
        }

        /// One line from the receiver, at most 256 bytes, within 60 seconds.
        private func readLine() -> String? {
            var buf = [UInt8](), b: UInt8 = 0
            let deadline = Date().addingTimeInterval(60)
            while buf.count < 256, Date() < deadline {
                var p = pollfd(fd: fromChild, events: Int16(POLLIN), revents: 0)
                guard poll(&p, 1, 1000) >= 0 else { return nil }
                if p.revents == 0 { continue }
                guard read(fromChild, &b, 1) == 1 else { return nil }
                if b == 0x0A { return String(decoding: buf, as: UTF8.self) }
                buf.append(b)
            }
            return nil
        }
    }

    /// RT-03: the receiver's staged copies, under a service of their own so nothing lists them as vault keys.
    enum Staged {
        static let service = "hushporter.handover-stage"
        static func base(_ a: String) -> [String: Any] {
            [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: a,
             kSecUseDataProtectionKeychain as String: false]
        }
        static func write(_ a: String, _ d: Data) -> Bool {
            SecItemDelete(base(a) as CFDictionary)
            var q = base(a)
            q[kSecValueData as String] = d
            q[kSecAttrLabel as String] = "hushporter: moving \(a)"
            return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
        }
        static func read(_ a: String) -> Data? {
            var q = base(a)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
        }
        static func drop(_ accounts: [String]) { for a in accounts { SecItemDelete(base(a) as CFDictionary) } }
    }

    static func restore(_ items: [String: Data]) {
        for (a, d) in items { try? Keychain.write(a, d) }
    }

    static func receive() -> Never {
        guard let from = Proc.asker()?.path, [installed, legacy].contains(from), isOurs(from, identifier: nil) else {
            fail("refused: a handover comes only from \(installed)", code: 77)
        }
        let input = FileHandle.standardInput
        // A 1.0.x sender writes only the items (it already deleted its own); a two-phase one writes the header first.
        var first = Data()
        while first.count < VaultMove.header.utf8.count + 1 {
            let b = input.readData(ofLength: 1)
            guard !b.isEmpty else { break }
            first.append(b)
            if b == Data("\n".utf8) { break }
        }
        guard first == Data((VaultMove.header + "\n").utf8) else {
            let data = first + input.readDataToEndOfFile()
            guard let items = try? JSONDecoder().decode([String: String].self, from: data) else { fail("handover data unreadable") }
            for (a, b64) in items {
                guard let d = Data(base64Encoded: b64) else { continue }
                do { try Keychain.write(a, d) } catch { fail("\(error)") }
            }
            exit(0)
        }
        // The sender writes the items as one line and then waits for our answer, so nothing follows it yet.
        var line = Data()
        while !line.contains(0x0A) {
            let chunk = input.availableData
            guard !chunk.isEmpty else { fail("handover data cut short") }
            line.append(chunk)
            guard line.count < 64 << 20 else { fail("handover data too large") }
        }
        line = line.prefix { $0 != 0x0A }
        guard let coded = try? JSONDecoder().decode([String: String].self, from: line) else { fail("handover data unreadable") }
        var items: [String: Data] = [:]
        for (a, b64) in coded { guard let d = Data(base64Encoded: b64) else { fail("handover data unreadable") }; items[a] = d }
        // Phase 1: stage every item and read each back. The digest of what we read is what the sender compares.
        var held: [String: Data] = [:]
        for (a, d) in items {
            guard Staged.write(a, d), let back = Staged.read(a), back == d else { Staged.drop(Array(items.keys)); fail("could not stage \(a)") }
            held[a] = back
        }
        FileHandle.standardOutput.write(Data("staged \(VaultMove.digest(held))\n".utf8))
        // Phase 2: commit when the sender says so. If it never does (killed, crashed, or it found a mismatch), commit
        // only what the sender no longer holds, and drop the staged copy of everything it kept.
        var reply = Data()
        while reply.count < 16 {
            let b = input.readData(ofLength: 1)
            guard !b.isEmpty, b != Data("\n".utf8) else { break }
            reply.append(b)
        }
        let accounts = String(decoding: reply, as: UTF8.self) == "commit"
            ? items.keys.sorted()
            : VaultMove.orphanCommit(present: Dictionary(uniqueKeysWithValues: items.keys.map { a -> (String, Bool) in
                if case .missing = Keychain.stored(a) { return (a, false) }
                return (a, true)
            }))
        for a in accounts {
            guard let d = Staged.read(a) else { fail("staged \(a) is gone") }
            do { try Keychain.write(a, d) } catch { fail("\(error); the staged copies stay") }
            guard Keychain.read(a) == d else { fail("\(a) did not read back; the staged copies stay") }
        }
        Staged.drop(Array(items.keys))
        if String(decoding: reply, as: UTF8.self) == "commit" { FileHandle.standardOutput.write(Data("committed\n".utf8)); exit(0) }
        fail("the sender stopped before commit; kept \(accounts.count) item(s) only this build still held", code: 75)
    }
}
