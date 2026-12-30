import Foundation
import VaultCore

// hushporter: one binary, several roles. As SUDO_ASKPASS / SSH_ASKPASS it is called with the prompt as its
// only argument, so any first argument that is not a known command means "askpass". No command prints a value.

let appVersion = "1.0.3"

@MainActor
func askpass(prompt: String) -> Never {
    guard let asker = Proc.asker() else { fail("cannot read the process that asked, or it changed while being read") }
    let parent = asker.pid
    let verdict = Asker.judge(path: asker.path)
    let claudeRan = ClaudeCommand.find(in: Proc.ancestors(of: parent))
    if case .refused(let path) = verdict {
        Audit.log(.init(kind: "askpass", program: path, command: claudeRan, outcome: "refused", reason: "not sudo, ssh or git"))
        fail("refused: \(path) is not sudo, ssh or git, so no password prompt was shown")
    }
    // sudo's own argv, minus sudo's flags, is the command that runs as root.
    let root: String
    if verdict == .sudo {
        root = (["sudo"] + asker.args.dropFirst().drop(while: { $0.hasPrefix("-") })).joined(separator: " ")
    } else {
        root = asker.args.joined(separator: " ")
    }
    let touchID = verdict == .sudo && PromptKind.of(prompt) == .secret && Store.policy().settings.touchIDForSudo
        && Keychain.read(MacPassword.account) != nil
    let answer = PanelHost.run { finish in
        AskView(asker: verdict, prompt: prompt, rootCommand: root, claudeRan: claudeRan, touchID: touchID, finish: finish)
    }
    guard let answer else {
        Audit.log(.init(kind: "askpass", program: asker.path, command: root, outcome: "cancelled"))
        exit(1)
    }
    Audit.log(.init(kind: "askpass", program: asker.path, command: root, outcome: "allowed", reason: touchID ? "touch id" : nil))
    FileHandle.standardOutput.write(Data((answer + "\n").utf8))
    exit(0)
}

@MainActor
func add(_ args: [String]) -> Never {
    guard let name = args.first, KeyName.isValid(name) else { fail("usage: hushporter add NAME [--from-file FILE [KEY] | --stdin] [--host HOST] [--reason TEXT]", code: 64) }
    // S17: an agent's request_key names the host it wants the key for and why; the panel shows both.
    let opt = { (flag: String) in args.firstIndex(of: flag).flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil } }
    let host = opt("--host").map { $0.lowercased() }.flatMap { $0.range(of: "^[a-z0-9.-]{1,253}$", options: .regularExpression) != nil ? $0 : nil }
    let reason = opt("--reason").map { String(Display.safe($0).prefix(200)) }
    let policy = Store.policy()
    let replacing = Keychain.read(name) != nil
    var mode: KeyRule.Mode = policy.keys[name]?.mode ?? .automatic
    // The panels below say where the key may go afterwards when this command adds a host.
    let hostRow = host.map { h in [("May go to", ((policy.keys[name]?.hosts ?? []).filter { $0 != h } + [h]).joined(separator: ", "))] } ?? []
    var addedVia = "cli add"   // the add panel; a file or a paste says so below
    // Pass step 3: a full pass covers a value the agent supplies (a file, stdin); it never widens an existing key.
    var byPass = false
    if args.count >= 3 && args[1] == "--from-file" {
        // Migration: the value goes file to keychain inside this process. Neither Claude nor a log sees it.
        let file = (args[2] as NSString).expandingTildeInPath
        let key = args.count >= 4 ? args[3] : name
        guard let text = try? String(contentsOfFile: file, encoding: .utf8), let value = DotEnv.parse(text)[key], !value.isEmpty else {
            fail("no \(key) in \(file)", code: 65)
        }
        guard name == MacPassword.account || !KeyShape.tooShort(value) else {
            fail("refused: \(key) in \(file) is under \(KeyShape.minLength) characters, too short to be a key", code: 65)
        }
        var rows = [("From", "\(file) : \(key)"), ("Into", "vault : \(name)")] + hostRow
        if replacing { rows.append(("Replaces", "the value \(name) has now")) }
        if let w = KeyShape.warning(name: name, value: value) { rows.append(("Check", w)) }
        guard let o = FullPassAsk.gate(.put, key: name, panel: {
            ConfirmFlow.present(symbol: "tray.and.arrow.down.fill", title: "Move \(name) into your vault?",
                                subtitle: "The value is copied from the file into your keychain. Delete the file afterwards to finish the move.",
                                rows: rows,
                                action: "Move with Touch ID", reason: "move \(name) into your vault")
        }) else { fail("cancelled", code: 77) }
        byPass = FullPassAsk.isCovered(o)
        do { try Store.put(name, value) } catch { fail("\(error)") }
        addedVia = "cli add, from a file"
    } else if args.contains("--stdin") {
        // S17: the mod caught a key pasted into a prompt and hands it over here on stdin; it never reached the model.
        let value = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty, !KeyShape.tooShort(value) else { fail("refused: too short to be a key", code: 65) }
        var rows = [("Into", "vault : \(name)")] + hostRow
        if let w = KeyShape.warning(name: name, value: value) { rows.append(("Check", w)) }
        if replacing { rows.append(("Replaces", "the value \(name) has now")) }
        guard let o = FullPassAsk.gate(.put, key: name, panel: {
            ConfirmFlow.present(symbol: "tray.and.arrow.down.fill", title: "Store the key you pasted as \(name)?",
                                subtitle: "Hushporter took it out of your message before Claude saw it. Store it, and Claude uses it by name.",
                                rows: rows, action: "Store with Touch ID", reason: "store \(name) in your vault")
        }) else { fail("cancelled", code: 77) }
        byPass = FullPassAsk.isCovered(o)
        do { try Store.put(name, value) } catch { fail("\(error)") }
        addedVia = "cli add, pasted"
    } else {
        let asked = [host.map { "for \($0)" }, reason].compactMap { $0 }.joined(separator: ": ").nonEmpty
        guard let reply = PanelHost.run(width: 400, { finish in AddKeyView(name: name, replacing: replacing, agentSays: asked, finish: finish) }) else { fail("cancelled", code: 77) }
        let parts = reply.split(separator: "\n", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { fail("cancelled", code: 77) }
        FullPassAsk.record(.put, key: name)   // the person typed it; a running full pass journals it, sealing the old value
        do { try Store.put(name, parts[1]) } catch { fail("\(error)") }
        mode = parts[0] == "ask" ? .ask : .automatic
    }
    do { if let note = try recordStored(name, replacing: replacing, mode: mode, via: addedVia) { print(note) } } catch { fail("\(error)") }
    if let host {
        var p = Store.policy()
        if !(p.keys[name]?.hosts.contains(host) ?? true) {
            // A full pass never sends an existing key somewhere new without its widen panel.
            if byPass && replacing && !(p.keys[name]?.hosts.isEmpty ?? true) {
                print("not added: \(host); a full pass does not widen \(name). To allow it: hushporter rule \(name) hosts " +
                      ((p.keys[name]?.hosts ?? []) + [host]).joined(separator: " "))
            } else { p.keys[name]?.hosts.append(host); try? Store.save(p) }
        }
    }
    print("\(replacing ? "replaced" : "added") \(name)")
    exit(0)
}

/// After a value is stored (`add`, the window's Edit): the key reads the keychain from now on, a replacement counts as
/// a rotation, and the audit log says so. Returns a note when the key stopped reading a Bitwarden item.
func recordStored(_ name: String, replacing: Bool, mode: KeyRule.Mode? = nil, via: String) throws -> String? {
    var policy = Store.policy()
    var r = policy.keys[name] ?? KeyRule()
    r.mode = (name == MacPassword.account || name == Sources.bitwardenMaster) ? .ask : (mode ?? r.mode)
    if replacing { r.rotated = Date() }
    // The value just stored is the one to use. A key linked to a Bitwarden item kept reading the item and ignored
    // every replacement (GITHUB_TOKEN kept sending the github login's password, 2026-10-24).
    var note: String?
    if case .bitwarden(let item, let field) = r.source {
        note = "\(name) no longer reads Bitwarden item \(item) (\(field)); it uses the value you just stored"
    }
    if r.item != nil { note = "\(name) no longer reads a store item; it uses the value you just stored" }
    r.source = .keychain
    r.item = nil
    policy.keys[name] = r
    try Store.save(policy)
    Audit.log(.stored(name, replacing: replacing, via: via, parent: via.hasPrefix("cli") ? Proc.asker()?.path : nil))
    return note
}

/// `import FILE...`: every KEY=value in the given .env files, one panel listing the names, one Touch ID. Values go
/// file to keychain in this process. Files are left in place: scripts may still read them.
@MainActor
func importFiles(_ paths: [String]) -> Never {
    var found: [(name: String, value: String, file: String)] = []
    var skipped: [String] = []
    for raw in paths {
        let path = (raw as NSString).expandingTildeInPath
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { skipped.append(raw); continue }
        let env = DotEnv.parse(text).filter { !$0.value.isEmpty }
        if env.isEmpty { skipped.append((path as NSString).lastPathComponent); continue }
        for (k, v) in env.sorted(by: { $0.key < $1.key }) {
            if let i = found.firstIndex(where: { $0.name == k }) {
                if found[i].value == v { continue }
                // Same name, different value: keep both, the second named after its file.
                let stem = ((path as NSString).lastPathComponent as NSString).deletingPathExtension.uppercased()
                    .replacingOccurrences(of: #"[^A-Z0-9]"#, with: "_", options: .regularExpression)
                found.append((name: "\(k)_\(stem)", value: v, file: path))
            } else {
                found.append((name: k, value: v, file: path))
            }
        }
    }
    // M8: values under the minimum are not keys; they stay in their files and are named below.
    let short = found.filter { KeyShape.tooShort($0.value) }.map(\.name)
    found.removeAll { KeyShape.tooShort($0.value) }
    guard !found.isEmpty else { fail("no KEY=value lines in those files" + (short.isEmpty ? "" : " long enough to be keys (skipped: \(short.joined(separator: ", ")))"), code: 65) }
    let odd = found.filter { KeyShape.warning(name: $0.name, value: $0.value) != nil }.map(\.name)
    let files = Set(found.map { ($0.file as NSString).lastPathComponent }).sorted()
    var rows: [(String, String)] = [("Keys", found.map(\.name).joined(separator: ", ")), ("From", files.joined(separator: ", "))]
    if !skipped.isEmpty { rows.append(("Skipped", skipped.joined(separator: ", ") + " (not KEY=value)")) }
    if !short.isEmpty { rows.append(("Too short", short.joined(separator: ", ") + " (under \(KeyShape.minLength) characters, left out)")) }
    if !odd.isEmpty { rows.append(("Check", odd.joined(separator: ", ") + " do not look like their provider's keys")) }
    // Pass step 3: each key counts against the full pass's budget. The first one it does not cover shows the panel
    // for the rest, which are then journaled as the person's.
    var byPass = 0
    for f in found {
        guard FullPassAsk.isCovered(FullPassAsk.ask(.put, key: f.name)) else { break }
        byPass += 1
    }
    if byPass < found.count {
        guard ConfirmFlow.present(symbol: "tray.and.arrow.down.fill", title: "Move \(found.count) keys into your vault?",
                                  subtitle: "Copied from the files into your keychain. The files stay until your scripts use the vault.",
                                  rows: rows, action: "Move", reason: "move \(found.count) keys into your vault") else { fail("cancelled", code: 77) }
        for f in found.dropFirst(byPass) { FullPassAsk.record(.put, key: f.name) }
    }
    var p = Store.policy()
    for f in found {
        do { try Store.put(f.name, f.value) } catch { fail("\(error)") }
        var r = p.keys[f.name] ?? KeyRule()
        r.note = (f.file as NSString).lastPathComponent
        p.keys[f.name] = r
    }
    do { try Store.save(p) } catch { fail("\(error)") }
    Audit.log(.init(kind: "store", key: "\(found.count) keys", outcome: "allowed", reason: "imported from \(files.joined(separator: ", "))",
                    via: "import", parent: Proc.asker().map { String(($0.path as NSString).lastPathComponent.prefix(64)) }))
    print("moved \(found.count) keys: " + found.map(\.name).joined(separator: " "))
    if !skipped.isEmpty { print("skipped: " + skipped.joined(separator: " ")) }
    if !short.isEmpty { print("too short to be keys, left in their files: " + short.joined(separator: " ")) }
    exit(0)
}

@MainActor
func forget(_ name: String) -> Never {
    guard KeyName.isValid(name), Keychain.read(name) != nil || Store.policy().keys[name] != nil else { fail("no key named \(name)", code: 65) }
    guard FullPassAsk.gate(.forget, key: name, panel: {
        ConfirmFlow.present(symbol: "trash.fill", title: "Forget \(name)?", subtitle: "Removes the key from your vault. Programs that used it will need it added again.",
                            rows: [("Key", name)], action: "Forget with Touch ID", reason: "remove \(name) from your vault")
    }) != nil else { fail("cancelled", code: 77) }
    removeKey(name)
    print("forgot \(name)")
    exit(0)
}

/// The value and its rule, gone. Shared by `forget` and the window's Remove.
func removeKey(_ name: String, via: String? = nil) {
    Keychain.delete(name)
    var p = Store.policy()
    p.keys[name] = nil
    try? Store.save(p)
    Audit.log(.init(kind: "forget", key: name, outcome: "allowed", reason: via))
}

/// `check NAME` (S10): one Touch ID, one GET with the key to its first bound host, alive or rejected. The value goes
/// keychain to request inside this process; only the status is printed.
@MainActor
func checkKey(_ name: String) -> Never {
    let policy = Store.policy()
    guard let r = policy.keys[name] else { fail("no key named \(name)", code: 65) }
    guard let host = r.hosts.first else { fail("\(name) has no hosts; set them first with: hushporter rule \(name) hosts HOST...", code: 65) }
    let g = r.gate ?? GateRule()
    guard g.signer == nil, g.processor == nil else { fail("\(name) is signed or minted by the gate, so it cannot be sent as is; test it through the gate", code: 65) }
    let probe = KeyProbe.probe(host: host)
    guard ConfirmFlow.present(symbol: "stethoscope", title: "Test \(name)?",
                              subtitle: "Sends one request with the key to its own host and reports whether the host accepts it.",
                              rows: [("Key", name), ("Request", "GET https://\(host)\(probe.path)")],
                              action: "Test with Touch ID", reason: "test \(name) against \(host)") else { fail("cancelled", code: 77) }
    guard let value = Sources.value(name, policy: policy) else { fail("\(name) has no value stored", code: 65) }
    probeKey(name, host: host, gate: g, value: value, base: "https://\(host)")
}

/// Everything `check NAME` does after Touch ID: the request, the audit line, the printed verdict.
func probeKey(_ name: String, host: String, gate g: GateRule, value: String, base: String) -> Never {
    let probe = KeyProbe.probe(host: host)
    guard let url = URL(string: base + probe.path) else { fail("bad host \(host)", code: 65) }
    var req = URLRequest(url: url, timeoutInterval: 20)
    for (k, v) in probe.headers { req.setValue(v, forHTTPHeaderField: k) }
    req.setValue((g.format ?? "Bearer {value}").replacingOccurrences(of: "{value}", with: value), forHTTPHeaderField: g.header ?? "Authorization")
    let status = NoRedirect.status(req)
    let verdict = KeyProbe.verdict(status)
    let said: String
    switch verdict {
    case .alive: said = "alive"
    case .rejected: said = "rejected: the key may be expired, revoked or missing a permission"
    case .unclear: said = status == 0 ? "no answer" : (probe.known ? "unclear" : "unclear (no known test request for \(host); \(host)/ was tried)")
    }
    Audit.log(.init(kind: "check", key: name, program: host, outcome: verdict == .alive ? "allowed" : "failed", reason: "\(status) \(said)"))
    print("\(name): \(host) answered \(status), \(said)")
    exit(verdict == .alive ? 0 : verdict == .rejected ? 1 : 2)
}

#if DEBUG
/// Leak check only (`check --test-send NAME HOST BASE`, value on stdin): `probeKey` against a local upstream, no
/// vault and no panel. Compiled out of release.
func testSend(_ args: [String]) -> Never {
    guard args.count == 3, let value = readLine(strippingNewline: true), !value.isEmpty else { fail("usage: check --test-send NAME HOST BASE < value", code: 64) }
    probeKey(args[0], host: args[1], gate: GateRule(), value: value, base: args[2])
}
#endif

/// One request, no proxy, no cookies, no cache, system anchors only (Stand-in 7.7), and redirects returned instead of
/// followed so the key never goes to a second host. 0 when nothing answered.
enum NoRedirect {
    static func status(_ r: URLRequest) -> Int {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.httpCookieAcceptPolicy = .never
        cfg.urlCache = nil
        let session = URLSession(configuration: cfg, delegate: SystemTrustNoRedirect(), delegateQueue: nil)
        let done = DispatchSemaphore(value: 0)
        var status = 0
        session.dataTask(with: r) { _, resp, _ in status = (resp as? HTTPURLResponse)?.statusCode ?? 0; done.signal() }.resume()
        done.wait()
        session.invalidateAndCancel()
        return status
    }
}

/// `rule gate notify EXE | approve-base URL | clear`: the gate's approval hook, Touch ID to set.
@MainActor
func gateRule(_ args: [String]) -> Never {
    var p = Store.policy()
    let what: String
    switch (args.first, args.count) {
    case ("notify", 2):
        let exe = (args[1] as NSString).expandingTildeInPath
        guard exe.hasPrefix("/"), FileManager.default.isExecutableFile(atPath: exe) else { fail("notify needs the full path of an executable", code: 64) }
        p.settings.gateNotify = exe; what = "the gate runs \(exe) when a request needs your approval"
    case ("approve-base", 2):
        guard let u = URL(string: args[1]), u.scheme == "https" || u.host == "127.0.0.1" || u.host == "localhost" else { fail("approve-base must be https (or localhost)", code: 64) }
        p.settings.gateApproveBase = args[1]; what = "approval links start with \(args[1])"
    case ("intercept", 2) where ["on", "off"].contains(args[1]):
        p.settings.gateIntercept = args[1] == "on" ? true : nil
        what = args[1] == "on" ? "the gate also intercepts HTTPS for bound hosts (loopback only)" : "the gate does not intercept"
    case ("peers", 2):
        let list = args[1] == "off" ? [] : args[1].split(separator: ",").map(String.init)
        p.settings.gatePeers = list.isEmpty ? nil : list
        what = list.isEmpty ? "any local process may talk to the gate" : "only \(list.joined(separator: ", ")) and what they start may talk to the gate"
    case ("clear", 1):
        p.settings.gateNotify = nil; p.settings.gateApproveBase = nil; what = "the gate has no approval hook"
    default: fail("usage: hushporter rule gate notify EXE | approve-base URL | intercept on|off | peers PROG,PROG|off | clear", code: 64)
    }
    guard ConfirmFlow.present(symbol: "checklist", title: "Change the gate's approval hook?", subtitle: what,
                              rows: [("Rule", (["gate"] + args).joined(separator: " "))],
                              action: "Confirm with Touch ID", reason: "change the gate's approval hook") else { fail("cancelled", code: 77) }
    do { try Store.save(p) } catch { fail("\(error)") }
    Audit.log(.init(kind: "rule", key: "gate", outcome: "allowed", reason: args.joined(separator: " ")))
    print(what)
    exit(0)
}

@MainActor
func rule(_ args: [String]) -> Never {
    if args.first == "gate" { gateRule(Array(args.dropFirst())) }
    guard args.count >= 2, KeyName.isValid(args[0]) else {
        fail("usage: hushporter rule NAME ask|automatic | hosts HOST... | unbind PROGRAM | subcommands PROGRAM 'sub cmd'...|clear | bitwarden ITEM [FIELD] | item ITEM_ID FIELD_ID | env-allow [VAR...]"
             + " | header H | format 'Bearer {value}' (or 'Basic {base64:{key:USER}:{value}}') | add-header H TEMPLATE | drop-header H | env VAR | base-env VAR [PATH] | scope [methods M,M] [paths /p,/q] [rate N] [hours 09-18|any] [quota N]"
             + " | sign sigv4 ACCESS_KEY_ID | mint KIND TOKEN_URL CLIENT_ID [BODY] [--audience HTTPS_ISSUER] [--subject SUBJECT] | approve on|off [SECONDS] | expires ISO8601|never | always-ask on|off"
             + "\n       hushporter rule gate notify EXE | approve-base URL | intercept on|off | clear", code: 64)
    }
    var p = Store.policy()
    let name = args[0]
    var r = p.keys[name] ?? KeyRule()
    let what: String
    switch args[1] {
    case "ask", "automatic":
        r.mode = args[1] == "ask" ? .ask : .automatic
        what = "\(name) now \(args[1] == "ask" ? "asks every time" : "is automatic for programs you approve")"
    case "hosts":
        r.hosts = Array(args.dropFirst(2)).map { $0.lowercased() }
        if let why = KeyRule.portRefusal(r.hosts) { fail(why.replacingOccurrences(of: "NAME", with: name), code: 64) }
        what = "\(name) may go to \(r.hosts.isEmpty ? "any host" : r.hosts.joined(separator: ", ")) through curl"
    case "unbind" where args.count >= 3:
        r.programs.removeAll { $0 == args[2] || ($0 as NSString).lastPathComponent == args[2] }
        r.pins = r.pins?.filter { r.programs.contains($0.key) }
        what = "\(args[2]) now asks before it gets \(name)"
    case "subcommands" where args.count >= 4:
        // S32: `rule NAME subcommands gh "api" "repo view"`, or `clear` to lift the list.
        let prog = args[2]
        var m = r.subcommands ?? [:]
        if args[3] == "clear" { m[prog] = nil } else {
            let prefixes = args.dropFirst(3).map { $0.split(separator: " ").map(String.init) }
            guard prefixes.allSatisfy({ !$0.isEmpty && !$0[0].hasPrefix("-") }) else { fail("each subcommand starts with a word, not a flag", code: 64) }
            m[prog] = prefixes
        }
        r.subcommands = m.isEmpty ? nil : m
        let base = (prog as NSString).lastPathComponent
        what = args[3] == "clear" ? "\(base) may run any subcommand with \(name)"
            : "\(name) reaches \(base) only as: " + (m[prog] ?? []).map { ([base] + $0).joined(separator: " ") }.joined(separator: ", ")
    case "env-allow":
        let vars = Array(args.dropFirst(2)).map { $0.uppercased() }
        guard vars.allSatisfy(SafeEnv.isAllowable) else { fail("refused: DYLD_*, LD_* and NODE_OPTIONS load code into the program and are never allowed", code: 64) }
        r.envAllow = vars.isEmpty ? nil : vars
        what = vars.isEmpty ? "\(name)'s programs get no steering variables" : "\(name)'s programs may receive \(vars.joined(separator: ", "))"
    // How `hushporter gate` presents the key (SPEC-2). The hosts are `rule NAME hosts`.
    case "header" where args.count == 3:
        r.gate = r.gate ?? GateRule(); r.gate!.header = args[2]
        what = "the gate sends \(name) in the \(args[2]) header"
    case "placeholder-prefix" where args.count == 3:
        // N1: `rule OPENAI_API_KEY placeholder-prefix sk-proj-` for SDKs that refuse a key without its prefix.
        guard args[2] == "none" || args[2].range(of: "^[A-Za-z0-9_-]{0,15}[_-]$", options: .regularExpression) != nil else { fail("a prefix is up to 16 letters, digits, - or _, and ends in - or _", code: 64) }
        r.gate = r.gate ?? GateRule(); r.gate!.placeholderPrefix = args[2] == "none" ? nil : args[2]
        what = args[2] == "none" ? "\(name)'s placeholder has no prefix" : "\(name)'s placeholder starts with \(args[2])"
    case "query" where args.count == 3:
        // Stand-in 5.2: `rule GOOGLE_MAPS_KEY query key`, or `none` for a header site again.
        guard args[2] == "none" || args[2].range(of: "^[A-Za-z0-9_.-]{1,64}$", options: .regularExpression) != nil else { fail("a query parameter name is 1 to 64 of A-Z a-z 0-9 _ . -", code: 64) }
        r.gate = r.gate ?? GateRule(); r.gate!.query = args[2] == "none" ? nil : args[2]
        what = args[2] == "none" ? "the gate sends \(name) in a header" : "the gate sends \(name) as the \(args[2]) query parameter"
    case "body-handles" where args.count == 3 && ["pass", "refuse"].contains(args[2]):
        // C41: `rule ANTHROPIC_API_KEY body-handles pass` for an agent whose request body is its transcript.
        r.gate = r.gate ?? GateRule(); r.gate!.bodyHandles = args[2] == "pass" ? "pass" : nil
        what = args[2] == "pass" ? "requests that use \(name) may quote handles in their body; the gate passes them unswapped" : "a handle in a request body is refused for \(name)"
    case "add-header" where args.count == 4:
        // S16: `rule API add-header X-Account-Id '{key:API_ACCOUNT}'`. A template, never a literal secret.
        r.gate = r.gate ?? GateRule(); r.gate!.headers = (r.gate!.headers ?? [:]).merging([args[2]: args[3]]) { $1 }
        what = "the gate adds \(args[2]) to every \(name) request"
    case "drop-header" where args.count == 3:
        r.gate?.headers?[args[2]] = nil
        if r.gate?.headers?.isEmpty == true { r.gate?.headers = nil }
        what = "the gate no longer adds \(args[2]) for \(name)"
    case "format" where args.count == 3:
        guard args[2].contains("{value}") else { fail("the format needs {value}", code: 64) }
        // As the gate has it: with a letter or a digit right next to it, the handle is not found. {base64:...} it builds.
        guard args[2].contains("{key:") || args[2].contains("{base64:") || args[2].range(of: "[A-Za-z0-9]\\{value\\}|\\{value\\}[A-Za-z0-9]", options: .regularExpression) == nil else {
            fail("a letter or a digit right next to {value} hides the key's stand-in from the gate; put a space or a sign between them", code: 64)
        }
        r.gate = r.gate ?? GateRule(); r.gate!.format = args[2]
        what = "the gate sends \(name) as \(args[2])"
    case "env" where args.count == 3 && KeyName.isValid(args[2]):
        r.gate = r.gate ?? GateRule(); r.gate!.env = args[2]
        what = "the gate writes \(name)'s placeholder as \(args[2])"
    case "base-env" where (3...4).contains(args.count) && KeyName.isValid(args[2]):
        r.gate = r.gate ?? GateRule(); r.gate!.baseEnv = args[2]; r.gate!.basePath = args.count == 4 ? args[3] : nil
        what = "the gate writes \(args[2]) as the base URL for \(name)"
    case "scope" where args.count >= 4 && args.count % 2 == 0:
        var g = r.gate ?? GateRule()
        for j in stride(from: 2, to: args.count, by: 2) {
            let list = args[j + 1].split(separator: ",").map(String.init)
            switch args[j] {
            case "methods": g.methods = list.map { $0.uppercased() }
            case "paths": g.pathPrefixes = list
            case "rate": guard let n = Int(args[j + 1]), n >= 0 else { fail("rate is requests per minute", code: 64) }; g.perMinute = n
            case "hours":
                guard args[j + 1] == "any" || Gate24.valid(args[j + 1]) else { fail("hours look like 09-18, or 22-06 across midnight, or any", code: 64) }
                g.hours = args[j + 1] == "any" ? nil : args[j + 1]
            case "quota": guard let n = Int(args[j + 1]), n >= 0 else { fail("quota is requests per gate run, 0 for none", code: 64) }; g.quota = n == 0 ? nil : n
            default: fail("scope takes methods, paths, rate, hours and quota", code: 64)
            }
        }
        r.gate = g
        what = "the gate limits \(name) to " + [g.methods.map { "methods " + $0.joined(separator: ",") },
                                                 g.pathPrefixes.map { "paths " + $0.joined(separator: ",") },
                                                 g.perMinute.map { "\($0) a minute" }, g.hours.map { "hours \($0)" },
                                                 g.quota.map { "\($0) per gate run" }].compactMap { $0 }.joined(separator: ", ")
    case "sign" where (3...4).contains(args.count) && ["hmac-sha256", "jwt-hs256"].contains(args[2]):
        // S8: `rule HOOK_SECRET sign hmac-sha256 ['{timestamp}.']`, `rule API sign jwt-hs256 '{"iss":"me"}'`.
        r.gate = r.gate ?? GateRule(); r.gate!.signer = args[2].replacingOccurrences(of: "-", with: "_"); r.gate!.mintBody = args.count == 4 ? args[3] : nil
        if args[2] == "jwt-hs256", let c = r.gate!.mintBody, (try? JSONSerialization.jsonObject(with: Data(c.utf8)) as? [String: Any]) == nil { fail("jwt-hs256 claims must be a JSON object", code: 64) }
        what = args[2] == "hmac-sha256" ? "the gate signs each \(name) request body with HMAC-SHA256 in its header" : "the gate sends a 5-minute HS256 JWT signed with \(name)"
    case "sign" where args.count == 4 && args[2] == "sigv4":
        r.gate = r.gate ?? GateRule(); r.gate!.signer = "sigv4"; r.gate!.accessKeyId = args[3]
        what = "the gate re-signs AWS requests for access key \(args[3]) with \(name)"
    case "mint":
        var gate = r.gate ?? GateRule()
        if let why = gate.setMint(Array(args.dropFirst(2))) { fail(why, code: 64) }
        r.gate = gate
        what = "the gate mints short-lived tokens from \(name) at \(args[3])"
    case "login" where (4...5).contains(args.count):
        // N7: https://SITE USERNAME [TOTP_KEY]
        guard LoginFill.host(of: args[2]) != nil, !args[3].isEmpty, args.count == 4 || KeyName.isValid(args[4]) else {
            fail("usage: hushporter rule NAME login https://SITE USERNAME [TOTP_KEY]", code: 64)
        }
        r.login = LoginRule(site: args[2], username: args[3], totpKey: args.count == 5 ? args[4] : nil)
        what = "\(name) logs the browser in to \(LoginFill.host(of: args[2])!) as \(args[3]); an agent asks with: hushporter fill \(name)"
    case "pg-temp-role" where args.count == 3:
        // N10: ROLE|off. Sessions get a temporary member of ROLE; narrowing, so no Touch ID is needed to turn it on.
        guard args[2] == "off" || args[2].range(of: "^[a-z_][a-z0-9_]{0,62}$", options: .regularExpression) != nil, r.gate?.pgUser != nil else {
            fail("usage: hushporter rule NAME pg-temp-role ROLE|off   (NAME must be a Postgres key)", code: 64)
        }
        r.gate!.pgTempRole = args[2] == "off" ? nil : args[2]
        what = args[2] == "off" ? "\(name) sessions log in as \(r.gate!.pgUser!)" : "each \(name) session logs in as a temporary member of \(args[2]), dropped when it ends"
    case "postgres" where (4...6).contains(args.count):
        // N12: HOST[:PORT] USER [DATABASE] [tls|plain]; plain is for a server on this Mac only.
        let hp = args[2].split(separator: ":", maxSplits: 1).map(String.init)
        let host = hp[0].lowercased()
        guard host.range(of: "^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", options: .regularExpression) != nil, !host.contains(".."),
              hp.count == 1 || Int(hp[1]).map({ (1...65535).contains($0) }) == true,
              args[3].range(of: "^[A-Za-z0-9_.@-]{1,63}$", options: .regularExpression) != nil else { fail("usage: hushporter rule NAME postgres HOST[:PORT] USER [DATABASE] [tls|plain]", code: 64) }
        let rest = Array(args.dropFirst(4))
        let mode = rest.last.flatMap { ["tls", "plain"].contains($0) ? $0 : nil }
        let db = rest.first { $0 != "tls" && $0 != "plain" }
        guard mode != "plain" || ["127.0.0.1", "::1", "localhost"].contains(host) else { fail("plain TCP is only for a server on this Mac; a remote server needs TLS", code: 64) }
        r.hosts = [host]
        r.gate = r.gate ?? GateRule()
        r.gate!.pgPort = hp.count == 2 ? Int(hp[1]) : nil; r.gate!.pgUser = args[3]; r.gate!.pgDatabase = db; r.gate!.pgTLS = mode == "plain" ? "disable" : "require"
        what = "\(name) logs in to Postgres at \(host):\(r.gate!.pgPort ?? 5432) as \(args[3]) (\(mode == "plain" ? "plain TCP" : "TLS")); start it with: hushporter pg \(name)"
    case "approve" where (3...4).contains(args.count) && ["on", "off"].contains(args[2]):
        r.gate = r.gate ?? GateRule(); r.gate!.approve = args[2] == "on"
        r.gate!.approveRemember = args.count == 4 ? min(Int(args[3]) ?? 0, 3600) : nil
        what = args[2] == "on" ? "the gate holds each \(name) request for your approval" : "the gate sends \(name) without asking"
    case "expires" where args.count == 3:
        r.gate = r.gate ?? GateRule()
        if args[2] == "never" { r.gate!.expiresAt = nil; what = "the gate grant for \(name) does not expire" } else {
            guard let d = ISO8601DateFormatter().date(from: args[2]) else { fail("expires takes ISO 8601, like 2026-12-31T23:59:59Z, or never", code: 64) }
            r.gate!.expiresAt = d; what = "the gate refuses \(name) after \(args[2])"
        }
    case "always-ask" where args.count == 3 && ["on", "off"].contains(args[2]):
        // Pass step 2: never while a pass runs; Touch ID both ways (below).
        if let why = RuleChange.alwaysAskRefusal(pass: PassClient.ask(.status, timeout: 2)) { fail("refused: \(why)", code: 77) }
        r.alwaysAsk = args[2] == "on" ? true : nil
        what = args[2] == "on" ? "\(name) always asks: no pass answers for it, and its rules change only with Touch ID"
                               : "\(name) no longer always asks: a pass may answer for it as its rules allow"
    case "bitwarden" where args.count >= 3:
        r.source = .bitwarden(item: args[2], field: args.count >= 4 ? args[3] : "password")
        r.item = nil
        what = "\(name) now comes from Bitwarden item \(args[2])"
    case "item" where args.count == 4:
        // Ids only on argv; the value never is. The field must exist and be one an agent may use (hidden).
        guard let store = try? KeychainStoreKeys.open(), store.problems.isEmpty else { fail("the store is not readable or failed its checks", code: 65) }
        guard let it = try? store.item(args[2]), let f = it.fields.first(where: { $0.id == args[3] }) else { fail("no such item or field", code: 65) }
        guard f.isHidden else { fail("only a hidden field can be a key", code: 64) }
        r.item = ItemLink(item: args[2], field: args[3]); r.source = .keychain
        what = "\(name) now reads field \(args[3]) of store item \(args[2])"
    default: fail("unknown rule \(args[1])", code: 64)
    }
    if let why = RuleChange.alwaysAskDishonest(r) { fail("refused: \(why.replacingOccurrences(of: "NAME", with: name))", code: 64) }
    // Widening needs Touch ID; narrowing does not, except on an "always ask" key (RuleChange). A full pass covers
    // what FullPass.classify allows; widening an existing key gets its own panel.
    let touch = RuleChange.needsTouchID(args, alwaysAsk: p.keys[name]?.alwaysAsk == true, role: p.keys[name]?.gate?.pgTempRole)
    let usual = {
        ConfirmFlow.present(symbol: "checklist", title: "Change the rule for \(name)?", subtitle: what,
                            rows: [("Key", name), ("Rule", args.dropFirst().joined(separator: " "))],
                            action: "Confirm with Touch ID", reason: "change the rule for \(name)")
    }
    switch FullPassAsk.ask(.rule, key: name, args: args) {
    case .covered: break
    case .panel(let widen?, _):
        guard FullPassAsk.widen(name, adds: widen, rule: Array(args.dropFirst())) else { fail("cancelled", code: 77) }
        FullPassAsk.record(.rule, key: name, args: args)
    case .panel(nil, _):
        if touch { guard usual() else { fail("cancelled", code: 77) } }
        FullPassAsk.record(.rule, key: name, args: args)
    case .none:
        if touch { guard usual() else { fail("cancelled", code: 77) } }
    }
    p.keys[name] = r
    do { try Store.save(p) } catch { fail("\(error)") }
    Audit.log(.init(kind: "rule", key: name, outcome: "allowed", reason: args.dropFirst().joined(separator: " ")))
    print(what)
    exit(0)
}

@MainActor
func status(json: Bool) -> Never {
    let s = Status.collect()
    if json {
        FileHandle.standardOutput.write((try? JSONEncoder.iso.encode(s)) ?? Data("{}".utf8))
        print()
    } else {
        print(s.unlockedUntil.map { "unlocked until \(DateFormatter.localizedString(from: $0, dateStyle: .none, timeStyle: .short))" } ?? "locked")
        if let line = SetupGuide.statusLine(s.setup) { print(line) }
        if s.vaultUnreadable == true { print("hushporter: \(Store.unreadableMessage); no keys can be shown or changed until then") }
        for k in s.keys {
            let bound = k.programs.isEmpty ? "" : " for " + k.programs.map { ($0 as NSString).lastPathComponent }.joined(separator: ", ")
            // N11: age, use and expiry, so stale and expiring keys stand out.
            let days = { (d: Date) in Int(Date().timeIntervalSince(d) / 86_400) }
            var tags = ["added \(days(k.added)) d ago" + (k.needsRotation ? ", rotate" : "")]
            tags.append(k.lastUsed.map { "last used \(days($0)) d ago" } ?? "never used")
            if let e = k.expires { tags.append(e < Date() ? "gate grant expired" : "gate grant expires in \(max(0, -days(e))) d") }
            if !k.stored { tags.append("no value stored") }
            print("  \(k.name)  \(k.mode)\(bound)  ·  " + tags.joined(separator: "  ·  "))
        }
    }
    exit(0)
}

Loc.loadSettingOnFirstUse { Store.policy().settings.language }
let argv = CommandLine.arguments
let rest = Array(argv.dropFirst(min(2, argv.count)))
// RT-13: disable core dumps immediately at startup so vault secrets never land in /cores/.
do {
    var zero = rlimit(rlim_cur: 0, rlim_max: 0)
    _ = setrlimit(RLIMIT_CORE, &zero)
}
// Only the installed build moves 0.2's state folder: a development build must not take it from a running 0.2.
if Proc.realPath(getpid()) == Handover.installed { Audit.moveLegacy() }
AuditChain.install()
// The state folder holds the audit log, gate placeholders and sockets: private to the user, whatever made it first
// (it was 755 on this Mac, readable by every other user; found by the N14 live test).
if let st = try? FileManager.default.attributesOfItem(atPath: Audit.dir.path), (st[.posixPermissions] as? Int ?? 0) & 0o077 != 0,
   (st[.ownerAccountID] as? Int) == Int(getuid()) {
    chmod(Audit.dir.path, 0o700)
}
/// M19: help for a command word, or the list; exits.
func help(_ word: String?, code: Int32 = 0) -> Never {
    if let word, let t = Help.text(for: word) {
        FileHandle.standardError.write(Data((code == 0 ? "" : "hushporter: \(word) needs other arguments\n").utf8))
        print(t); exit(code)
    }
    if let word { FileHandle.standardError.write(Data("hushporter: unknown command \(word)\n\n".utf8)); print(Help.overview); exit(64) }
    print(Help.overview); exit(code)
}

MainActor.assumeIsolated {
    let first = argv.count > 1 ? argv[1] : ""
    // M19: help before anything runs: `COMMAND --help` must never reach COMMAND (backup took it for a file name).
    if ["help", "--help", "-h"].contains(first) { help(rest.first) }
    // Only before `--`: `run KEY -- gh --help` is gh's help, not run's.
    if Help.isCommandWord(first), rest.prefix(while: { $0 != "--" }).contains(where: { $0 == "--help" || $0 == "-h" }), Help.text(for: first) != nil { help(first) }
    switch first {
    case "--version": print("hushporter \(appVersion)"); exit(0)
    case let o where o.hasPrefix("chrome-extension://"): BrowserCommand.host(origin: o)   // Chrome starts the native host
    case "fill": BrowserCommand.fill(rest)
    case "ssh-ca" where rest.first == "new": SSHCertCommand.newCA(Array(rest.dropFirst()))
    case "ssh-cert": SSHCertCommand.sign(rest)
    case "team": TeamCommand.run(rest)
    case "integrations": IntegrationsCommand.run(rest)
    case "export": ExportBundleCommand.run(rest)
    case "sync": SyncCommand.run(rest)
    case "license": LicenseCommand.run(rest)
    case "browser" where rest.first == "install": BrowserCommand.install(Array(rest.dropFirst()))
    case "run": Broker.run(rest)
    case "gate": Broker.gate(rest)
    case "update": UpdateCommand.run(rest)
    case "claude": ClaudeLauncher.run(rest)
    case "pg": Broker.pg(rest)
    case "add": add(rest)
    #if DEBUG
    // The Stand-in run binding suite (protocol/conformance/cli.mjs): the suite's config, never the vault.
    case "--config": StandinRun.main(rest)
    // The import leak check: the real helper, engine and store code on planted exports, with a test store and no panel.
    case "import" where rest.first == "--test-run" && rest.count == 3: ImportFlow.testRun(folder: rest[1], store: rest[2])
    #endif
    case "import" where rest == ["--sources"]: ImportCommand.sources()
    case "import" where rest.isEmpty: ImportFlow.run(files: [])
    case "import" where !rest.isEmpty: ImportCommand.files(rest)
    case "forget" where !rest.isEmpty: forget(rest[0])
    case "rule": rule(rest)
    // Names and hosts only (2026-10-29): a key whose hosts carry a port is shown with why it is refused.
    case "list" where rest == ["--hosts"]: HostsList.lines(Store.policy()).forEach { print($0) }; exit(0)
    case "list": status(json: false)
    case "status": status(json: rest.first == "--json")
    case "has" where !rest.isEmpty: print(KeyName.has(rest[0], read: { Keychain.read($0) }) ? "found" : "missing"); exit(0)
    case "lock":
        // A use pass ends first (it would give back the window it found); then the lock.
        _ = PassClient.ask(.end, timeout: 1)
        Session.lock(); Audit.log(.init(kind: "lock", outcome: "allowed")); print("locked"); exit(0)
    case "pass": PassCommand.run(rest)
    case "unlock":
        if Session.current() != nil { print("already unlocked"); exit(0) }
        guard Auth.confirm("unlock your vault") else { fail("cancelled", code: 77) }
        try? Session.open(hours: Store.policy().settings.unlockHours)
        Audit.log(.init(kind: "unlock", outcome: "allowed")); print("unlocked"); exit(0)
    case "hours" where !rest.isEmpty:
        guard let h = Double(rest[0]), h > 0, h <= 24 else { fail("hours must be between 0 and 24", code: 64) }
        var p = Store.policy()
        let hrs = { (x: Double) in x == x.rounded() ? "\(Int(x)) h" : "\(x) h" }
        if p.settings.raisesUnlock(to: h) {
            guard ConfirmFlow.present(symbol: "clock.badge.exclamationmark", title: "Keep your vault unlocked longer?",
                                      subtitle: "Every agent session can use your keys without asking for this long after one Touch ID.",
                                      rows: [("Now", "\(hrs(p.settings.unlockHours))"), ("New", "\(hrs(h))")],
                                      action: "Allow with Touch ID", reason: "keep your vault unlocked for \(hrs(h))") else {
                Audit.log(.init(kind: "rule", outcome: "denied", reason: "unlock window \(h) h"))
                fail("cancelled; the unlock window stays \(hrs(p.settings.unlockHours))", code: 77)
            }
        }
        p.settings.unlockHours = h; try? Store.save(p)
        Audit.log(.init(kind: "rule", outcome: "allowed", reason: "unlock window \(h) h"))
        print("unlock window \(h) h"); exit(0)
    case "handover" where !rest.isEmpty: Handover.send(to: rest[0])
    case "receive": Handover.receive()
    case "bw": Bitwarden.passthrough(rest)
    case "check" where rest.first == "--selftest": Check.selftest()
    #if DEBUG
    // The spoofed-argv[0] test: what this build takes as its own path (the kernel's), whatever argv[0] says.
    case "self-path-selftest": print(SelfPath.executable ?? "nil"); print(SelfPath.folder?.path ?? "nil"); exit(0)
    case "panel-selftest": PanelHost.selftest()
    case "handover-selftest": Handover.selftest(rest)
    case "touch-selftest": PanelHost.touchSelftest()
    case "serve-selftest": PanelHost.serveSelftest()
    case "card-selftest": PanelHost.cardSelftest()
    // scripts/termcheck: Spawn.run with no keys around a test program, so SIGTERM handling can be measured.
    case "spawn-selftest" where !rest.isEmpty:
        exit(Spawn.run(program: rest[0], args: Array(rest.dropFirst()), argv0: rest[0], secrets: [], stdin: nil))
    // scripts/termcheck: a panel that is never answered, then the program; SIGTERM during the panel must start nothing.
    case "panel-then-spawn" where rest.count >= 1:
        PanelHost.selftestThenSpawn(rest)
    case "check" where rest.first == "--test-send": testSend(Array(rest.dropFirst()))
    // H5: the environment the fake bw of the env check receives (a made-up value in the extra slot, as unlock passes).
    // M5: the spawn check. Fingerprint, then wait while the check swaps the file (as an approval panel would wait),
    // then start it the way `run` does.
    case "check" where rest.first == "--test-spawn" && rest.count >= 2:
        // The cache as `run` keeps it in the policy, here in the test state folder.
        let cf = Audit.dir.appendingPathComponent("fingerprints.json")
        var cache = (try? Data(contentsOf: cf)).flatMap { try? JSONDecoder.iso.decode([String: PinCache].self, from: $0) } ?? [:]
        let prog = rest[1], slices = Program.fingerprints(prog, cache: &cache).slices
        try? FileManager.default.createDirectory(at: Audit.dir, withIntermediateDirectories: true)
        try? JSONEncoder.iso.encode(cache).write(to: cf)
        if let w = ProcessInfo.processInfo.environment["HUSHPORTER_SPAWN_TEST_WAIT"] {
            FileManager.default.createFile(atPath: w + ".ready", contents: nil)
            for _ in 0..<150 where !FileManager.default.fileExists(atPath: w) { usleep(100_000) }
        }
        exit(Spawn.run(program: prog, args: Array(rest.dropFirst(2)), argv0: prog, secrets: [("PLANT", ProcessInfo.processInfo.environment["HUSHPORTER_SPAWN_TEST_VALUE"] ?? "fixture-spawn-value-1234")],
                       stdin: ProcessInfo.processInfo.environment["HUSHPORTER_SPAWN_TEST_STDIN"], expect: slices))
    // The listed-program escape check: the last two steps of `run` for a program whose subcommand matched its list,
    // the listed-program refusal and then the spawn, with a made-up key named PLANT. Exit 77 when refused.
    case "check" where rest.first == "--test-listed" && rest.count >= 2:
        let prog = rest[1], args = Array(rest.dropFirst(2))
        if let why = ListedProgram.refusal((prog as NSString).lastPathComponent, args) {
            FileHandle.standardError.write(Data("refused: \(why)\n".utf8)); exit(77)
        }
        // HUSHPORTER_LISTED_TEST_KEY names the key (GH_TOKEN for gh, which runs nothing without one); PLANT by default.
        let keyName = ProcessInfo.processInfo.environment["HUSHPORTER_LISTED_TEST_KEY"] ?? "PLANT"
        exit(Spawn.run(program: prog, args: args, argv0: prog, secrets: [(keyName, "fixture-listed-value-5678")], stdin: nil))
    // L5 and P9: the zxcvbn score of stdin, and how long it took.
    case "check" where rest.first == "--test-score":
        let v = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
        let t = Date(); let sc = Strength.score(v)
        print("score \(sc.map(String.init) ?? "none") in \(Int(Date().timeIntervalSince(t) * 1000)) ms"); exit(0)
    case "check" where rest.first == "--test-bw":
        let (rc, _) = Bitwarden.run(["status"], env: ["ASKPASS_BW_PASSWORD": "fixture-not-a-password"]); print("bw exit \(rc)"); exit(0)
    #endif
    case "check" where rest.count == 1 && KeyName.isValid(rest[0]): checkKey(rest[0])
    case "store" where rest.first == "status":
        // Counts and the open checks only: no titles, usernames, URLs or values.
        do {
            let s = try KeychainStoreKeys.open()
            if s.problems.isEmpty { print("store: \(s.itemIds.count) items, step \(s.step), checks passed") }
            else { print("store: checks failed: " + s.problems.map(\.description).joined(separator: "; ")); exit(65) }
        } catch { fail("store: \(error)") }
        exit(0)
    case "check": Check.run(rest)
    case "scan": ScanCommand.run(rest)
    case "find": FindCommand.run(rest)
    case "audit" where rest == ["verify"]: AuditChain.verify()
    case "agents": AgentsCommand.run(rest)
    case "uninstall": UninstallCommand.run(rest)
    case "doctor" where rest == ["agents"]: DoctorCommand.run()
    case "relay": RelayCommand.run(rest)
    case "mcp": McpWrap.run(rest)
    case "api": ApiCommand.run(rest)
    case "connect": ConnectCommand.run(rest)
    case "ssh-agent": SSHAgentCommand.run(rest)
    case "honeytoken": HoneyCommand.run(rest)
    case "scrub": ScrubCommand.run(rest)
    case "generate": Place.generate(rest)
    case "put": Place.put(rest)
    case "scope" where rest.count == 2 && rest[0] == "suggest" && KeyName.isValid(rest[1]): ScopeCommand.suggest(rest[1])
    case "backup" where rest.first != "--help": RecoveryCommand.backup(rest)
    case "restore" where !rest.isEmpty && rest.first != "--help": RecoveryCommand.restore(rest)
    case "incident" where !rest.isEmpty && rest.first != "--help": RecoveryCommand.incident(rest)
    case "recovery" where !rest.isEmpty && rest.first != "--help": RecoveryCommand.recovery(rest)
    case "export-bitwarden" where rest.count == 1: Backup.exportBitwarden((rest[0] as NSString).expandingTildeInPath)
    case "rename" where rest.count == 2: Backup.rename(rest[0], rest[1])
    case "mark" where rest.count == 3 && ["done", "undo"].contains(rest[2]):
        // `mark ITEM_ID twoFactor done`: a fix the check cannot see (2FA kept outside Bitwarden). Names only.
        Accounts.setDone("\(rest[0])|\(rest[1])", rest[2] == "done"); print("\(rest[2]) \(rest[1]) for \(rest[0])"); exit(0)
    case "app": VaultApp.run()
    case "receipts" where rest == ["reset"]: ReceiptReset.run()
    #if DEBUG
    case "a11y-dump": A11yDump.run(rest)
    #endif
    case "setup" where rest == ["touch"]: SetupCommand.touch()
    // M14: the Get Started card from made-up state only; handled before the normal snapshot, which reads the vault model.
    case "snapshot" where rest.count >= 2 && rest.contains("--setup"):
        var lang = "en"
        if let i = rest.firstIndex(of: "--lang") {
            guard i + 1 < rest.count, ["en", "sr-Cyrl", "sr-Latn"].contains(rest[i + 1]) else { fail("snapshot --lang takes en, sr-Cyrl or sr-Latn", code: 64) }
            lang = rest[i + 1]
        }
        SetupSample.run(rest[0], lang: lang)
    case "snapshot" where !rest.isEmpty && rest.contains("--approval"):
        // `--lang en|sr-Cyrl|sr-Latn` draws the cards in that language (English when absent).
        var lang = "en"
        if let i = rest.firstIndex(of: "--lang") {
            guard i + 1 < rest.count, ["en", "sr-Cyrl", "sr-Latn"].contains(rest[i + 1]) else { fail("snapshot --lang takes en, sr-Cyrl or sr-Latn", code: 64) }
            lang = rest[i + 1]
        }
        Snapshot.approvalCards(rest[0], lang: lang)
    #if DEBUG
    case "snapshot" where rest.count >= 3 && rest[1] == "--audit":
        // `snapshot DIR --audit GROUP [--lang L]`: the E1 picture set from made-up data; debug builds only.
        var lang = "en"
        if let i = rest.firstIndex(of: "--lang") {
            guard i + 1 < rest.count, ["en", "sr-Cyrl", "sr-Latn"].contains(rest[i + 1]) else { fail("snapshot --lang takes en, sr-Cyrl or sr-Latn", code: 64) }
            lang = rest[i + 1]
        }
        AuditSnapshot.run(rest[0], group: rest[2], lang: lang)
    #endif
    case "snapshot" where !rest.isEmpty && rest.contains("--recovery"): RecoverySnapshot.run(rest[0])
    case "snapshot" where !rest.isEmpty && rest.contains("--full-pass"): FullPassSnapshot.run(rest[0])
    case "snapshot" where !rest.isEmpty && rest.contains("--pass"): PassSnapshot.run(rest[0])
    case "snapshot" where !rest.isEmpty: Snapshot.run(rest[0], demo: rest.contains("--demo"))
    default:
        // A bare word from anything but sudo, ssh or git is a command typed wrong, not a prompt: say so with help (a
        // known command here got arguments it does not take). sudo -p with a bare word still reaches the prompt.
        if Help.isCommandWord(first), Proc.asker().map({ if case .refused = Asker.judge(path: $0.path) { return true }; return false }) ?? true {
            help(first, code: 64)
        }
        askpass(prompt: argv.count > 1 ? argv[1] : "Password:")
    }
}

/// The shape `rule NAME scope hours` accepts; the gate reads it with the same rule.
enum Gate24 {
    static func valid(_ s: String) -> Bool {
        let p = s.split(separator: "-").compactMap { Int($0) }
        return s.split(separator: "-").count == 2 && p.count == 2 && (0...24).contains(p[0]) && (0...24).contains(p[1]) && p[0] != p[1]
    }
}
