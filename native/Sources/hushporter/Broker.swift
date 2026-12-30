import Foundation
import VaultCore

/// `hushporter run [--stdin TEMPLATE] NAME... -- program args`: gives keys to one program, never to the caller.
@MainActor
enum Broker {
    struct Request {
        var names: [String] = []
        var stdinTemplate: String?
        /// S19: what the agent says the run is for; shown on the approval card as "Agent says" and logged, each cut to
        /// 200 characters where it is used: the log masks it first.
        var reason: String?
        var argv: [String] = []
    }

    static func parse(_ args: [String]) -> Request? {
        var r = Request()
        var i = 0
        while i < args.count {
            let a = args[i]
            if a == "--" { r.argv = Array(args[(i + 1)...]); break }
            if a == "--stdin", i + 1 < args.count { r.stdinTemplate = args[i + 1]; i += 2; continue }
            if a == "--reason", i + 1 < args.count { r.reason = Display.safe(args[i + 1]); i += 2; continue }
            guard KeyName.isValid(a) else { return nil }
            r.names.append(a)
            i += 1
        }
        return r.names.isEmpty || r.argv.isEmpty ? nil : r
    }

    static func run(_ raw: [String], lineFilter: ((String, Data) -> Data)? = nil) -> Never {
        guard let req = parse(raw) else {
            fail("usage: hushporter run [--stdin 'TEMPLATE with {NAME}'] NAME... -- program [args]", code: 64)
        }
        let env = ProcessInfo.processInfo.environment
        guard let program = Program.resolve(req.argv[0], path: env["PATH"] ?? "/usr/bin:/bin") else {
            fail("cannot find \(req.argv[0]) on PATH", code: 127)
        }
        let args = Array(req.argv.dropFirst())
        // What goes to the program's stdin is part of what the person approves and what the log keeps.
        let commandLine = req.argv.joined(separator: " ") + (req.stdinTemplate.map { " <<< " + Display.safe($0) } ?? "")
        if Program.isGate(program) {
            Audit.log(.init(kind: "run", key: req.names.joined(separator: ","), program: program, command: commandLine, outcome: "refused", reason: Program.gateAdvice))
            PassStrike.note(consumer: nil)
            fail("refused: \(req.argv[0]): \(Program.gateAdvice)", code: 77)
        }
        // The command as typed counts too: `npx` resolves to npx-cli.js, which a list of names would miss.
        // One release (0.4.59): every named key already bound to Claude Code (that file) runs, with a warning.
        let claudeGrace = Program.isClaudeCode(program) && req.names.allSatisfy { Store.policy().keys[$0]?.programs.contains(program) == true }
        if let why = Program.refusal(req.argv[0]), !claudeGrace {
            Audit.log(.init(kind: "run", key: req.names.joined(separator: ","), program: program, command: commandLine, outcome: "refused", reason: why))
            PassStrike.note(consumer: nil)
            fail("refused: \(req.argv[0]): \(why)", code: 77)
        }
        if claudeGrace {
            FileHandle.standardError.write(Data("hushporter: warning: \(Program.claudeGraceWarning)\n".utf8))
            Audit.log(.init(kind: "run", key: req.names.joined(separator: ","), program: program, command: commandLine, outcome: "allowed", reason: "warning: " + Program.claudeGraceWarning))
        }
        // M5: one fingerprint for the pin check and for the check of what really starts.
        // P7: from the policy's cache while the file is unchanged.
        var cache = Store.policy().fingerprints ?? [:]
        let (fingerprint, slices) = Program.fingerprints(program, cache: &cache)
        let (policy, values) = authorize(req.names, program: program, args: args, commandLine: commandLine, reason: req.reason,
                                         fingerprint: fingerprint, cache: cache)
        let allow = req.names.flatMap { policy.keys[$0]?.envAllow ?? [] }
        let stdin = req.stdinTemplate.map { t in values.reduce(t) { $0.replacingOccurrences(of: "{\($1.0)}", with: $1.1) } + "\n" }
        exit(Spawn.run(program: program, args: args, argv0: req.argv[0], secrets: values, stdin: stdin, allow: allow,
                       lineFilter: lineFilter.map { f in { f(program, $0) } }, expect: slices))
    }

    /// Steps shared by `run` and `gate`: rules, unlock, approval, then the values. Exits on any refusal.
    static func authorize(_ names: [String], program: String, args: [String], commandLine: String, reason: String? = nil,
                          fingerprint known: String?? = nil, cache: [String: PinCache]? = nil) -> (Policy, [(String, String)]) {
        let claudeRan = ClaudeCommand.find(in: Proc.ancestors(of: getpid()))
        TermBeforeStart.arm {
            Audit.log(.init(kind: "run", key: names.joined(separator: ","), program: program, command: commandLine, outcome: "cancelled",
                            reason: "stopped (SIGTERM or SIGHUP) before the key was used"))
        }
        var policy = Store.policy()

        // 1. Rules first: a refusal needs no unlock.
        let fingerprint = known ?? Program.fingerprint(program)
        var toAsk: [String] = []
        var remember: [String] = []   // the keys of an "always"
        var changed: String?
        for name in names {
            switch policy.decide(key: name, program: program, args: args, fingerprint: fingerprint) {
            case .refuse(let why):
                Audit.log(.init(kind: "run", key: name, program: program, command: commandLine, outcome: "refused", reason: why))
                PassStrike.note(consumer: nil)
                fail("refused: \(name) for \(program): \(why)", code: 77)
            case .changed(let why):
                Audit.log(.init(kind: "run", key: name, program: program, command: commandLine, outcome: "asked", reason: why))
                toAsk.append(name); changed = why
            case .ask: toAsk.append(name)
            case .allow: break
            }
        }

        // 2. Locked: one Touch ID opens the window. Keys that ask each time get their own approval below.
        if Session.current() == nil {
            let ok = UnlockFlow.present(reason: commandLine, keys: names, program: program, claudeRan: claudeRan)
            if !ok {
                Audit.log(.init(kind: "unlock", program: program, command: commandLine, outcome: "cancelled"))
                fail("the vault is locked and the unlock was cancelled", code: 77)
            }
            try? Session.open(hours: policy.settings.unlockHours)
            Audit.log(.init(kind: "unlock", program: program, command: commandLine, outcome: "allowed"))
        }

        // 3. Per-use approval for keys not yet bound to this program, or set to ask every time. A use pass answers
        // for a key set to ask every time when this program is already bound to it, unchanged (Policy.passCovers);
        // never for an unbound or changed program. No holder, or any doubt: the panel, as before.
        var passID: String?
        let passable = toAsk.filter { policy.passCovers(key: $0, program: program, args: args, fingerprint: fingerprint) }
        if changed == nil, !passable.isEmpty, passable.count == toAsk.count, let id = PassClient.covers(.key) {
            passID = id   // the run's "allowed" line below carries it
            toAsk = []
        }
        if !toAsk.isEmpty {
            switch ApproveFlow.present(keys: toAsk, program: program, command: commandLine, claudeRan: claudeRan, policy: policy, changed: changed, agentSays: reason.map { String($0.prefix(200)) }) {
            case .cancelled:
                Audit.log(.init(kind: "run", key: toAsk.joined(separator: ","), program: program, command: commandLine, outcome: "cancelled"))
                fail("you declined \(toAsk.joined(separator: ", ")) for \(program)", code: 77)
            case .once: break
            case .always:
                remember = toAsk
            }
        }

        // 4. Fetch values. A missing one stops everything.
        var values: [(String, String)] = []
        for name in names {
            guard let v = Sources.value(name, policy: policy) else {
                Audit.log(.init(kind: "run", key: name, program: program, command: commandLine, outcome: "failed", reason: "value unavailable", values: values))
                fail("could not read \(name) (missing, or Bitwarden locked)", code: 74)
            }
            values.append((name, v))
        }

        // 5. A panel can be open for long, and this run can be held up. So the rules are read again, and what the person
        // changed meanwhile counts and stays: saving the copy from the start would undo it.
        policy = Store.policy()
        for name in names {
            let still = switch policy.decide(key: name, program: program, args: args, fingerprint: fingerprint) {
            case .allow: true
            case .refuse: false
            case .ask, .changed: toAsk.contains(name) || (passID != nil && policy.passCovers(key: name, program: program, args: args, fingerprint: fingerprint))
            }
            guard still, policy.keys[name] != nil else {
                Audit.log(.init(kind: "run", key: name, program: program, command: commandLine, outcome: "refused", reason: "its rule changed meanwhile", values: values))
                fail("refused: the rule for \(name) changed meanwhile; run it again", code: 77)
            }
            if remember.contains(name), policy.keys[name]!.mode == .automatic {
                if !policy.keys[name]!.programs.contains(program) { policy.keys[name]!.programs.append(program) }
                policy.keys[name]!.pins = (policy.keys[name]!.pins ?? [:]).merging([program: fingerprint].compactMapValues { $0 }) { $1 }
            }
            policy.keys[name]!.lastUsed = Date()
            // A binding approved before pins existed takes its pin now (trust on first use after the upgrade). One
            // allowed with a pin that differs can only be a pre-0.4.52 SHA-256 pin of these same bytes: re-pin by cdhash.
            let pin = policy.keys[name]!.pins?[program]
            if let fingerprint, policy.keys[name]!.programs.contains(program), pin == nil || (!toAsk.contains(name) && pin != fingerprint) {
                policy.keys[name]!.pins = (policy.keys[name]!.pins ?? [:]).merging([program: fingerprint]) { $1 }
            }
        }
        if let cache { policy.fingerprints = cache }
        try? Store.save(policy)
        Audit.log(.init(kind: "run", key: names.joined(separator: ","), program: program, command: commandLine, outcome: "allowed", reason: reason.map { "agent says: " + Audit.typed($0, values: values, limit: 200) }, pass: passID, values: values))
        return (policy, values)
    }

    static let gatePath = "/usr/local/libexec/hushporter/hushporter-gate"
    static let relayTokenName = "HUSHPORTER_RELAY_TOKEN"

    /// `hushporter gate [--port N] [--relay] NAME...` (SPEC-2): starts the installed swap proxy and hands it one grant
    /// per key on stdin. Hosts and headers come from the Touch ID policy, never from this command line.
    /// `pg NAME [--port N]` (N12): the gate in front of one Postgres server, for a key set up with `rule NAME postgres`.
    static func pg(_ raw: [String]) -> Never {
        let usage = "usage: hushporter pg NAME [--port N]   (set it up first: hushporter rule NAME postgres HOST[:PORT] USER [DATABASE] [tls|plain])"
        guard let name = raw.first, KeyName.isValid(name) else { fail(usage, code: 64) }
        let port = raw.firstIndex(of: "--port").flatMap { $0 + 1 < raw.count ? Int(raw[$0 + 1]) : nil }
        var st = stat()
        guard stat(gatePath, &st) == 0, st.st_uid == 0, st.st_mode & 0o022 == 0, Handover.isOurs(gatePath, identifier: "hushporter-gate") else {
            fail("refused: \(gatePath) is missing, not root-owned, or not signed like this build (run install.sh)", code: 77)
        }
        let policy = Store.policy()
        guard let r = policy.keys[name], let host = r.hosts.first, let g = r.gate, let user = g.pgUser else {
            fail("\(name) is not a Postgres key yet; run: hushporter rule \(name) postgres HOST[:PORT] USER [DATABASE]", code: 65)
        }
        let args = ["pg"] + (port.map { ["--port", String($0)] } ?? [])
        let (_, values) = authorize([name], program: gatePath, args: args, commandLine: (["hushporter", "pg"] + raw).joined(separator: " "))
        guard let value = values.first(where: { $0.0 == name })?.1 else { fail("refused", code: 77) }
        var line: [String: Any] = ["name": name, "value": value, "host": host, "user": user, "port": g.pgPort ?? 5432, "tls": g.pgTLS ?? "require"]
        if let d = g.pgDatabase { line["database"] = d }
        if let t = g.pgTempRole { line["tempRole"] = t }
        guard let d = try? JSONSerialization.data(withJSONObject: line) else { fail("cannot build the grant") }
        // RT-05: the vault's lock state reaches the Postgres gate the way it reaches `gate` (fd 3, "L" and "U"): a lock
        // closes every live session and refuses new ones; this process ending closes the pipe and stops the gate.
        var lockPipe: [Int32] = [0, 0]
        guard pipe(&lockPipe) == 0 else { fail("cannot make the lock channel") }
        let lockRead = lockPipe[0]
        GateLockWatch.channel = lockPipe[1]
        _ = fcntl(lockPipe[1], F_SETNOSIGPIPE, 1)
        _ = fcntl(lockPipe[1], F_SETFD, FD_CLOEXEC)
        let spawnArgs = args + ["--lock-fd", "3"], intake = String(decoding: d, as: UTF8.self) + "\n"
        Thread.detachNewThread {
            exit(Spawn.run(program: gatePath, args: spawnArgs, argv0: gatePath, secrets: values, stdin: intake,
                           onOutput: { GateLockWatch.begin() }, extraFD: (child: 3, from: lockRead)))
        }
        // GateLockWatch's timers and notifications run on the main run loop; the port keeps it from returning.
        RunLoop.main.add(Port(), forMode: .default)
        while true { RunLoop.main.run() }
    }

    static func gate(_ raw: [String]) -> Never {
        let usage = "usage: hushporter gate [--port N] [--relay] NAME..."
        var names: [String] = [], port: String?, relay = false
        var i = 0
        while i < raw.count {
            switch raw[i] {
            case "--port" where i + 1 < raw.count && Int(raw[i + 1]) != nil: port = raw[i + 1]; i += 2
            case "--relay": relay = true; i += 1
            case let n where KeyName.isValid(n): names.append(n); i += 1
            default: fail(usage, code: 64)
            }
        }
        guard !names.isEmpty else { fail(usage, code: 64) }
        // Only the installed, root-owned gate signed by this build's certificate. Its bindings pin its cdhash (M7),
        // so a reinstalled gate asks again.
        var st = stat()
        guard stat(gatePath, &st) == 0, st.st_uid == 0, st.st_mode & 0o022 == 0,
              Handover.isOurs(gatePath, identifier: "hushporter-gate") else {
            fail("refused: \(gatePath) is missing, not root-owned, or not signed like this build (run install.sh)", code: 77)
        }
        let policy = Store.policy()
        for n in names where (policy.keys[n]?.hosts ?? []).isEmpty {
            fail("refused: " + GateGrants.Failure.noHosts(n).description, code: 77)
        }
        // Before any Touch ID: a host with a port would go to 443 on another origin (lesson 4).
        for n in names { if let why = KeyRule.portRefusal(policy.keys[n]?.hosts ?? []) { fail("refused: \(n): " + why.replacingOccurrences(of: "NAME", with: n), code: 77) } }
        var args = ["serve"] + (port.map { ["--port", $0] } ?? [])
        if let n = policy.settings.gateNotify { args += ["--notify-command", n] }
        if let b = policy.settings.gateApproveBase { args += ["--approve-base", b] }
        if policy.settings.gateIntercept == true { args += ["--intercept"] }
        if let peers = policy.settings.gatePeers, !peers.isEmpty { args += ["--peers", peers.joined(separator: ",")] }
        let commandLine = (["hushporter", "gate"] + raw).joined(separator: " ")
        // S16: keys that only feed another key's header template are approved and handed over with it, not as grants.
        let inputs = GateGrants.referenced(policy, names)
        // One gate per state folder: refuse before any Touch ID, naming the running gate (hushporter-gate refuses too).
        if GateProbe.lockState() == .unusable { fail(GateProbe.unusableRefusal, code: 75) }
        if let other = GateProbe.running(known: Set(policy.keys.keys)) { fail(GateProbe.refusal(other), code: 75) }
        let (granted, values) = authorize(names + inputs, program: gatePath, args: args, commandLine: commandLine)
        let grants: String
        do { grants = try GateGrants.build(granted, values: values, grants: names) } catch { fail("refused: \(error)", code: 77) }
        var secrets = values
        var tokenFile: String?
        if relay, let consumers = policy.settings.relayConsumers, !consumers.isEmpty {
            // S15: one token per consumer, each with its limits, in one 0600 file the gate deletes once it listens.
            var list: [[String: Any]] = []
            for (name, rule) in consumers.sorted(by: { $0.key < $1.key }) {
                guard let t = Store.value(RelayRule.tokenKey(name)) else { fail("relay \(name) has no token; run: hushporter relay add \(name)", code: 65) }
                var e: [String: Any] = ["name": name, "token": t]
                if let o = rule.only { e["only"] = o }
                if let x = rule.except { e["except"] = x }
                if let h = rule.hosts { e["hosts"] = h }
                if let d = rule.dpop { e["dpop"] = d }
                list.append(e)
                secrets.append((RelayRule.tokenKey(name), t))
            }
            let f = FileManager.default.temporaryDirectory.appendingPathComponent("hushporter-relay-\(UUID().uuidString)").path
            guard let d = try? JSONSerialization.data(withJSONObject: list),
                  FileManager.default.createFile(atPath: f, contents: d, attributes: [.posixPermissions: 0o600]) else {
                fail("cannot write the relay token file")
            }
            tokenFile = f
            args += ["--listen", "0.0.0.0", "--relay-token-file", f]
        } else if relay {
            // S1: the relay token lives in the vault; the gate reads it from a 0600 file that is gone once it listens.
            var token = Store.value(relayTokenName)
            if token == nil {
                var bytes = [UInt8](repeating: 0, count: 32)
                guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { fail("no randomness") }
                token = bytes.map { String(format: "%02x", $0) }.joined()
                do { try Store.put(relayTokenName, token!) } catch { fail("\(error)") }
                var p = Store.policy()
                p.keys[relayTokenName] = KeyRule(mode: .ask, note: "relay token for hushporter gate --relay") // loc: data (stored in the rules)
                try? Store.save(p)
            }
            let f = FileManager.default.temporaryDirectory.appendingPathComponent("hushporter-relay-\(UUID().uuidString)").path
            guard FileManager.default.createFile(atPath: f, contents: Data(token!.utf8), attributes: [.posixPermissions: 0o600]) else {
                fail("cannot write the relay token file")
            }
            tokenFile = f
            secrets.append((relayTokenName, token!))
            args += ["--listen", "0.0.0.0", "--relay-token-file", f]
        }
        // S11: refresh tokens the provider rotates come back as framed lines; they are stored and never shown.
        let rotating = Set(names.filter { policy.keys[$0]?.gate?.processor == "oauth_refresh" })
        if !rotating.isEmpty { args += ["--rotation-lines"] }
        // Pass step 2: each refusal comes back framed and counts toward the three that end a use pass.
        args += ["--refuse-lines"]
        // Stand-in 9: the receipt key and the head the last run left, on a line of their own; each new head comes back
        // framed and is kept in the keychain.
        var intake = grants
        let receiptKey = ReceiptVault.key()
        if let receiptKey {
            intake += "\n" + ReceiptHeadLine.intake(key: receiptKey, head: ReceiptVault.head()) + "\n"
            secrets.append((ReceiptVault.keyAccount, receiptKey.map { String(format: "%02x", $0) }.joined()))
            args += ["--receipt-head-lines"]
        }
        // Stand-in 8: the Mac's approval panel. A request the gate holds for approval posts its card to a loopback
        // listener here; the answer is the person's, given with Touch ID in the card. The address holds a secret
        // token and goes to the gate on stdin only. With a notification command set (the phone link), that stays the
        // way approvals are asked and no panel is started.
        if policy.settings.gateNotify == nil {
            guard let token = ApproverPanel.newToken() else { fail("no randomness") }
            var show: ApproverPanel.CardShow = ApproverPanel.show
            #if DEBUG
            if let hook = ApproverTestHook.presenter() { show = { c, s, _, d in hook(c, s, d) } }
            #endif
            let presenter = ApproverPanel.passing(show)
            do {
                let listener = try ApproverListener(token: token, presenter: presenter)
                _ = try listener.start()
                ApproverPanel.listener = listener   // lives as long as the process
                intake += listener.intakeLine() + "\n"
            } catch { fail("cannot start the approval listener: \(error)", code: 77) }
            secrets.append(("APPROVER_TOKEN", token))   // so the output scrubber takes it out if it is ever echoed
        }
        // The panels are shown from the main thread, so the wait for the gate moves to another one; the process ends
        // with the gate's exit code from there.
        // Item 2a: the vault's lock state reaches the gate on a pipe only this process can write (fd 3 in the gate).
        var lockPipe: [Int32] = [0, 0]
        guard pipe(&lockPipe) == 0 else { fail("cannot make the lock channel") }
        let lockRead = lockPipe[0]
        GateLockWatch.channel = lockPipe[1]
        _ = fcntl(lockPipe[1], F_SETNOSIGPIPE, 1)
        _ = fcntl(lockPipe[1], F_SETFD, FD_CLOEXEC)
        args += ["--lock-fd", "3"]
        let program = gatePath
        let spawnArgs = args, spawnSecrets = secrets, spawnIntake = intake
        Thread.detachNewThread {
            let code = Spawn.run(program: program, args: spawnArgs, argv0: program, secrets: spawnSecrets, stdin: spawnIntake,
                                 onOutput: { if let tokenFile { unlink(tokenFile) }; GateLockWatch.begin() },
                                 lineFilter: { line in
                                     if let framed = RefusedLine.parse(line) {
                                         PassStrike.note(consumer: framed, wait: false)
                                         return Data()
                                     }
                                     if let framed = ReceiptHeadLine.parse(line) {
                                         if let (n, last) = framed { ReceiptVault.store(count: n, last: last) }
                                         return Data()
                                     }
                                     guard let framed = RotationLine.parse(line) else { return line }
                                     if let (n, v) = framed, rotating.contains(n) {
                                         do { try Store.put(n, v); Audit.log(.init(kind: "rule", key: n, outcome: "allowed", reason: "refresh token rotated by the provider, stored")) }
                                         catch { FileHandle.standardError.write(Data("hushporter: could not store the rotated refresh token for \(n): \(error)\n".utf8)) }
                                     }
                                     return Data()
                                 },
                                 extraFD: (child: 3, from: lockRead))
            if let tokenFile { unlink(tokenFile) }
            exit(code)
        }
        ApproverPanel.serve()
    }
}

@_silgen_name("csops") private func csops(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, _ usersize: Int) -> Int32

/// Starts the program with the keys and passes its output through the scrubber.
/// SIGTERM or SIGHUP while an approval or unlock panel waits: the panel's question is cancelled, the cancellation is
/// written down, and the program never starts. Spawn.run takes over the signals before it starts the program.
enum TermBeforeStart {
    nonisolated(unsafe) private static var sources: [DispatchSourceSignal] = []
    static func arm(_ record: @escaping () -> Void) {
        guard sources.isEmpty else { return }
        for sig in [SIGTERM, SIGHUP] {
            signal(sig, SIG_IGN)
            let s = DispatchSource.makeSignalSource(signal: sig, queue: .global())
            s.setEventHandler {
                record()
                FileHandle.standardError.write(Data("hushporter: stopped before the program started; nothing was run\n".utf8))
                exit(128 + sig)
            }
            s.resume()
            sources.append(s)
        }
    }
    static func disarm() { sources.forEach { $0.cancel() }; sources = [] }
}

enum Spawn {
    /// The cdhash of the code a running (or suspended) process was started from, as the kernel recorded it.
    static func runningCDHash(_ pid: pid_t) -> String? {
        var h = [UInt8](repeating: 0, count: 20)
        guard csops(pid, 5 /* CS_OPS_CDHASH */, &h, h.count) == 0, h.contains(where: { $0 != 0 }) else { return nil }
        return h.map { String(format: "%02x", $0) }.joined()
    }

    /// `stdin`, when given, is written to the program and the keys stay out of its environment.
    /// `onOutput` runs on the first stdout chunk (the gate has read its token file by then).
    /// `expect` (M5): the cdhashes of the file's slices, taken with the pin check. A Mach-O program is started
    /// suspended and runs only if the kernel's cdhash of what it really loaded is one of them, so a file swapped while
    /// an approval waited is killed before its first instruction. Empty: not a signed Mach-O, nothing to compare. A script's pin is the SHA-256 of its bytes, which its interpreter reads later:
    /// not covered here.
    static func run(program: String, args: [String], argv0 args0: String, secrets: [(String, String)], stdin: String?,
                    allow: [String] = [], onOutput: (() -> Void)? = nil, lineFilter: ((Data) -> Data)? = nil, expect: [String] = [],
                    onStart: ((pid_t) -> Void)? = nil, extraFD: (child: Int32, from: Int32)? = nil) -> Int32 {
        // H4: -q must come first to keep curl from reading a .curlrc the caller wrote (a proxy, a config, -k).
        let name = (program as NSString).lastPathComponent
        // RT-11 (3): a psql -f file is read once here, checked, and handed over on standard input, so a file swapped
        // after the check is never what psql reads.
        var args = args
        var feed: [UInt8]? = nil
        switch ListedProgram.pinnedInput(name, args) {
        case .none: break
        case .refused(let why):
            FileHandle.standardError.write(Data("hushporter: refused: \(why)\n".utf8))
            return 77
        case .pinned(let pinnedArgs, let bytes):
            guard stdin == nil else {
                FileHandle.standardError.write(Data("hushporter: refused: psql -f cannot be pinned on this path\n".utf8))
                return 77
            }
            args = pinnedArgs
            feed = bytes
        }
        let argv = [program] + (Program.isCurl(program) ? ["-q"] + args : ListedProgram.leadingArgs(name) + args)
        // The caller's environment is never passed whole; keys go in after. A listed
        // program (git, psql, ...) gets only the variables on its list: a denylist let GIT_EDITOR, GIT_EXTERNAL_DIFF
        // and BROWSER run a program with the key (2026-10-29).
        let caller = ProcessInfo.processInfo.environment
        // CRIT-08: never add caller's symlink directory to child PATH; only the real target binary's directory.
        // A script's interpreter (`#!/usr/bin/env node`) is found from where the program really is, never from the
        // caller's PATH (1.0.1: without this no npm-installed CLI started).
        let dirs = [(program as NSString).deletingLastPathComponent] + SafeEnv.interpreterDirs(program: program)
        // X4 (SPEC 7.8): built for every program, not only the listed ones: a filter let EDITOR, PAGER and BROWSER
        // through to any other bound program. The log names only the steering variables among those left out.
        var (env, stripped) = SafeEnv.built(caller, name: name, dirs: dirs, allow: allow)
        stripped = stripped.filter(SafeEnv.isSteering)
        #if DEBUG
        // The leak and gate checks hand their test hooks (HUSHPORTER_GATE_TEST_UPSTREAM...) to the debug gate this way.
        for (k, v) in caller where k.hasPrefix("HUSHPORTER_") { env[k] = v }
        #endif
        if !stripped.isEmpty { Audit.log(.init(kind: "run", program: program, outcome: "allowed", reason: "stripped \(stripped.count): " + stripped.joined(separator: " "))) }
        // Listed programs (git, psql, ...): settings that keep config files the caller can write from running anything.
        for (k, v) in ListedProgram.env(name) { env[k] = v }
        if stdin == nil { for (k, v) in secrets { env[k] = v } }
        let out = Pipe(), err = Pipe()
        let input: Pipe? = stdin != nil || feed != nil ? Pipe() : nil

        // posix_spawn, suspended. Only 0, 1 and 2 reach the child (as Foundation's Process does); signals at default.
        var fa: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        if let input { posix_spawn_file_actions_adddup2(&fa, input.fileHandleForReading.fileDescriptor, 0) }
        else { posix_spawn_file_actions_addinherit_np(&fa, 0) }
        posix_spawn_file_actions_adddup2(&fa, out.fileHandleForWriting.fileDescriptor, 1)
        posix_spawn_file_actions_adddup2(&fa, err.fileHandleForWriting.fileDescriptor, 2)
        if let x = extraFD { posix_spawn_file_actions_adddup2(&fa, x.from, x.child) }
        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        var all = sigset_t(), none = sigset_t()
        sigfillset(&all); sigemptyset(&none)
        posix_spawnattr_setsigdefault(&attr, &all)
        posix_spawnattr_setsigmask(&attr, &none)
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
        // Termination is handled from here on, before the child exists: a SIGTERM that comes first starts nothing.
        // After it is forwarded, a child that ignores it is killed 5 s later (the gate once outlived its wrapper's
        // kill, 2026-10-29). Ctrl-C is only forwarded: an interactive program decides what it means.
        nonisolated(unsafe) var running = true
        nonisolated(unsafe) var child: pid_t = 0
        nonisolated(unsafe) var stoppedBy: Int32 = 0
        TermBeforeStart.disarm()
        for sig in [SIGINT, SIGTERM, SIGHUP] { signal(sig, SIG_IGN) }
        let sources = [SIGINT, SIGTERM, SIGHUP].map { sig -> DispatchSourceSignal in
            let src = DispatchSource.makeSignalSource(signal: sig, queue: .global())
            src.setEventHandler {
                guard running else { return }
                guard child > 0 else { exit(128 + sig) }
                kill(child, sig)
                guard sig != SIGINT else { return }
                stoppedBy = sig
                DispatchQueue.global().asyncAfter(deadline: .now() + 5) { if running { kill(child, SIGKILL) } }
            }
            src.resume()
            return src
        }
        let cArgs = argv.map { strdup($0) } + [nil]
        let cEnv = env.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { cArgs.forEach { free($0) }; cEnv.forEach { free($0) } }
        var pid: pid_t = 0
        let rc = posix_spawn(&pid, program, &fa, &attr, cArgs, cEnv)
        if rc == 0 { child = pid }
        try? out.fileHandleForWriting.close(); try? err.fileHandleForWriting.close(); try? input?.fileHandleForReading.close()
        guard rc == 0 else {
            FileHandle.standardError.write(Data("hushporter: cannot start \(program): \(String(cString: strerror(rc)))\n".utf8))
            return 126
        }
        if !expect.isEmpty {
            let loaded = runningCDHash(pid)
            guard let loaded, expect.contains(loaded) else {
                kill(pid, SIGKILL)
                var st: Int32 = 0
                waitpid(pid, &st, 0)
                Audit.log(.init(kind: "run", program: program, outcome: "refused",
                                reason: "the file changed after the pin check (loaded \(loaded?.prefix(16) ?? "unreadable"), checked \(expect.map { $0.prefix(16) }.joined(separator: ",")))"))
                FileHandle.standardError.write(Data("hushporter: refused: \(program) changed after it was checked; it was stopped before it ran\n".utf8))
                return 77
            }
        }

        let scrubOut = Scrubber(secrets: secrets.map { (name: $0.0, value: $0.1) })
        let scrubErr = Scrubber(secrets: secrets.map { (name: $0.0, value: $0.1) })
        scrubOut.withholdDecoded = true; scrubErr.withholdDecoded = true
        let group = DispatchGroup()
        func pump(_ pipe: Pipe, _ s: Scrubber, _ to: FileHandle, first: (() -> Void)? = nil, lines: ((Data) -> Data)? = nil) {
            group.enter()
            DispatchQueue.global().async {
                let h = pipe.fileHandleForReading
                var first = first
                var held = Data()
                // With a line filter (S21), whole lines only: JSON-RPC is one message per line.
                func emit(_ d: Data, end: Bool) {
                    guard let lines else { to.write(d); return }
                    held.append(d)
                    while let nl = held.firstIndex(of: 0x0A) {
                        to.write(lines(Data(held[held.startIndex...nl])))
                        held = Data(held[(nl + 1)...])
                    }
                    if end, !held.isEmpty { to.write(lines(held)); held = Data() }
                }
                // RT-08: while the program is quiet, what can no longer start a value goes out every 250 ms. Feed and
                // flush take one lock, so the output keeps its order.
                let order = NSLock()
                let idle = DispatchSource.makeTimerSource(queue: .global())
                idle.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250))
                idle.setEventHandler {
                    order.lock(); defer { order.unlock() }
                    let d = s.flushIdle()
                    if !d.isEmpty { emit(d, end: false) }
                }
                idle.resume()
                while true {
                    let chunk = h.availableData
                    if chunk.isEmpty { break }
                    order.lock()
                    first?(); first = nil
                    s.feed(chunk) { emit($0, end: false) }
                    order.unlock()
                }
                idle.cancel()
                order.lock()
                s.finish { emit($0, end: false) }
                emit(Data(), end: true)
                order.unlock()
                // Stand-in 7.8 step 9: a stream the scrub stopped says so, once, on standard error.
                if s.isCut { FileHandle.standardError.write(Data("[output withheld: a secret was still readable in it after scrubbing]\n".utf8)) }
                group.leave()
            }
        }
        pump(out, scrubOut, .standardOutput, first: onOutput, lines: lineFilter)
        pump(err, scrubErr, .standardError)
        kill(pid, SIGCONT)
        onStart?(pid)
        if let input, let bytes = feed ?? stdin.map({ Array($0.utf8) }) {
            let w = input.fileHandleForWriting.fileDescriptor
            _ = fcntl(w, F_SETNOSIGPIPE, 1)   // a program that exits without reading its stdin must not kill us
            var off = 0
            while off < bytes.count {
                let n = bytes[off...].withUnsafeBytes { Darwin.write(w, $0.baseAddress, $0.count) }
                if n <= 0 { break }
                off += n
            }
            try? input.fileHandleForWriting.close()
        }
        var status: Int32 = 0
        while waitpid(pid, &status, 0) < 0, errno == EINTR {}
        running = false
        // A grandchild can keep the pipes open after a stopped child is gone: do not wait on it for long.
        if stoppedBy != 0 { _ = group.wait(timeout: .now() + 1) } else { group.wait() }
        // Keeps the signal sources alive to here. `_ = sources` did not: an optimised build released them right after
        // set-up, which cancelled them while SIG_IGN stayed, so TERM, HUP and INT were swallowed for the whole run and
        // `kill` never stopped `hushporter run` or `hushporter gate` (found on the installed 0.5.0-rc.3, 2026-12-09).
        withExtendedLifetime(sources) {}
        if stoppedBy != 0 { return 128 + stoppedBy }
        let sig = status & 0x7F
        return sig == 0 ? (status >> 8) & 0xFF : 128 + sig
    }
}

func fail(_ message: String, code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("hushporter: \(message)\n".utf8))
    FullPassAsk.Journaled.dropUnmade()   // pass step 5: changes a full pass journaled but this command did not make
    exit(code)
}

/// Pass step 2: a refused request tells the menu bar app's pass holder (three end a use pass). Nothing is said when no
/// app answers; the holder counts only while a pass runs, and only for the bound gate and consumer or for a refused
/// `run` (no consumer).
enum PassStrike {
    static func note(consumer: String?, wait: Bool = true) {
        let send = { _ = PassClient.ask(.refused(consumer: consumer), timeout: 1) }
        if wait { send() } else { DispatchQueue.global().async(execute: send) }
    }
}
