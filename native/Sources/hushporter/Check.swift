import CryptoKit
import Foundation
import JavaScriptCore
import VaultCore

/// `check`: the six health reports. Passwords are read from Bitwarden into this process, hashed and scored here, and
/// dropped when it exits. Only names, usernames, domains and report names are written (health.json, mode 0600).
enum Check {
    static var file: URL { Audit.dir.appendingPathComponent("health.json") }
    static var dataDir: URL { Audit.dir.appendingPathComponent("data", isDirectory: true) }
    static let hibpKey = "HIBP_API_KEY"

    /// Public lists, refreshed weekly. All MIT except HIBP's breach list, which HIBP publishes for free reuse (CC BY 4.0).
    static let lists: [(String, String)] = [
        ("2fa.json", "https://api.2fa.directory/v3/all.json"),
        ("delete.json", "https://raw.githubusercontent.com/jdm-contrib/jdm/master/_data/sites.json"),
        ("change.json", "https://raw.githubusercontent.com/apple/password-manager-resources/main/quirks/change-password-URLs.json"),
        ("shared.json", "https://raw.githubusercontent.com/apple/password-manager-resources/main/quirks/shared-credentials.json"),
        ("breaches.json", "https://haveibeenpwned.com/api/v3/breaches"),
    ]

    static func load() -> HealthReport? {
        guard let d = try? Data(contentsOf: file) else { return nil }
        return try? JSONDecoder.iso.decode(HealthReport.self, from: d)
    }

    @MainActor
    static func run(_ args: [String]) -> Never {
        let quiet = args.contains("--quiet")
        if Session.current() == nil {
            guard !args.contains("--if-unlocked") else { if !quiet { print("locked: skipped") }; exit(0) }
            guard Auth.confirm("unlock your vault to check your passwords") else { fail("cancelled", code: 77) }
            try? Session.open(hours: Store.policy().settings.unlockHours)
            Audit.log(.init(kind: "unlock", outcome: "allowed", reason: "health check"))
        }
        let r = perform()
        Audit.log(.init(kind: "check", outcome: r.skipped.isEmpty ? "allowed" : "failed",
                        reason: "\(r.findings.count) findings in \(r.logins) logins" + (r.skipped.isEmpty ? "" : "; skipped: " + r.skipped.joined(separator: "; "))))
        if !quiet {
            print("checked \(r.logins) logins: " + Report.allCases.map { "\($0.rawValue) \(r.counts[$0.rawValue] ?? 0)" }.joined(separator: ", "))
            for s in r.skipped { print("skipped: \(s)") }
            if let u = r.unprovenKeys, !u.isEmpty { print("keys no host has accepted yet: \(u.joined(separator: ", ")) (test one with: hushporter check NAME)") }
        }
        exit(0)
    }

    /// S10: keys with hosts that have no 2xx in the gate log and no passing `check NAME` in the vault log.
    static func unprovenKeys(_ p: Policy) -> [String] {
        let gateLog = (try? String(contentsOf: Audit.dir.appendingPathComponent("gate/audit.log"), encoding: .utf8)) ?? ""
        let alive = Set(Status.recent(limit: .max).filter { $0.kind == "check" && $0.outcome == "allowed" }.compactMap(\.key))
        return KeyProbe.unproven(boundKeys: p.keys.filter { !$0.value.hosts.isEmpty }.map(\.key), gateLog: gateLog, checkedAlive: alive)
    }

    static func perform() -> HealthReport {
        var skipped: [String] = []
        let data = datasets(&skipped)
        let breaches = breachList(&skipped)
        let policy = Store.policy()
        var logins: [Login] = []
        if policy.settings.passwordSource == "keychain" {
            skipped.append("passwords: source is keychain only (add Bitwarden in Preferences for password reports)")
        } else if let s = Bitwarden.session() {
            _ = Bitwarden.run(["sync"], env: ["BW_SESSION": s])
            let (rc, out) = Bitwarden.run(["list", "items"], env: ["BW_SESSION": s])
            _ = Bitwarden.run(["lock"], env: ["BW_SESSION": s])
            if rc == 0 { logins = Login.parse(Data(out.utf8)) } else { skipped.append("passwords: bw list items failed (\(rc))") }
        } else {
            skipped.append("passwords: could not unlock Bitwarden (signed in? BITWARDEN_MASTER stored?)")
        }
        let exposed = pwned(logins, &skipped)
        let strength = Strength.scores(logins, &skipped)
        let previous = Set(load()?.findings.map(\.id) ?? [])
        var r = Health.evaluate(logins, data: data, breaches: breaches, exposed: exposed, strength: strength,
                                source: logins.isEmpty ? "none" : "bitwarden", skipped: skipped,
                                dismissed: Accounts.doneSet())
        r.newFindings = r.findings.filter { !previous.contains($0.id) && !$0.reports.isEmpty }.count
        r.unprovenKeys = unprovenKeys(policy)
        save(r)
        return r
    }

    static func save(_ r: HealthReport) {
        try? FileManager.default.createDirectory(at: Audit.dir, withIntermediateDirectories: true)
        guard let d = try? JSONEncoder.iso.encode(r) else { return }
        FileManager.default.createFile(atPath: file.path, contents: d, attributes: [.posixPermissions: 0o600])
    }

    // MARK: network

    /// Stand-in 7.7 (b): no proxy, no cookies, system anchors only, and a request carrying the HIBP key follows no
    /// redirect (it would carry the key to the redirect's host).
    static func get(_ url: String, headers: [String: String] = [:], carriesKey: Bool = false, timeout: TimeInterval = 20) -> (Int, Data?) {
        guard let u = URL(string: url) else { return (0, nil) }
        return Fetch.get(u, headers: headers.merging(["User-Agent": "hushporter-health-check"]) { a, _ in a }, followRedirects: !carriesKey, timeout: timeout)
    }

    static func datasets(_ skipped: inout [String]) -> Datasets {
        try? FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        var raw: [String: Data] = [:]
        for (name, url) in lists {
            let f = dataDir.appendingPathComponent(name)
            let age = (try? f.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate).map { Date().timeIntervalSince($0) } ?? .infinity
            if age > 7 * 86_400 {
                let (code, d) = get(url, timeout: 60)
                if code == 200, let d, d.count > 1000 { try? d.write(to: f, options: .atomic) } else if age == .infinity { skipped.append("list \(name): download failed (\(code))") }
            }
            raw[name] = try? Data(contentsOf: f)
        }
        var d = Datasets()
        d.twoFactor = raw["2fa.json"].map(Datasets.parseTwoFactor) ?? [:]
        d.deletion = raw["delete.json"].map(Datasets.parseDeletion) ?? [:]
        d.changePassword = raw["change.json"].map(Datasets.parseChangePassword) ?? [:]
        d.sharedLogin = raw["shared.json"].map(Datasets.parseShared) ?? [:]
        d.breachDomain = raw["breaches.json"].map(Datasets.parseBreaches) ?? [:]
        return d
    }

    /// Breaches per address: the pasted haveibeenpwned lists, refreshed through the HIBP API when a key is stored.
    static func breachList(_ skipped: inout [String]) -> [Breach] {
        let key = Store.value(hibpKey)
        var out: [Breach] = []
        for a in Accounts.raw() {
            if let key, let email = a.email.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) {
                let (code, d) = get("https://haveibeenpwned.com/api/v3/breachedaccount/\(email)?truncateResponse=false", headers: ["hibp-api-key": key], carriesKey: true)
                if code == 200, let d, let rows = try? JSONSerialization.jsonObject(with: d) as? [[String: Any]] {
                    out += rows.compactMap { r in
                        guard let n = r["Name"] as? String else { return nil }
                        return Breach(email: a.email, name: n, date: (r["BreachDate"] as? String).flatMap { Login.date($0 + "T00:00:00Z") },
                                      passwords: (r["DataClasses"] as? [String] ?? []).contains("Passwords"))
                    }
                    continue
                }
                if code != 404 { skipped.append("HIBP for \(a.email): \(code == 401 ? "key refused" : "HTTP \(code)"), used the pasted list") }
                else { continue }
            }
            out += a.breaches.compactMap { b in
                guard b.count >= 3 else { return nil }
                let date = b[1].count == 7 ? b[1] + "-01" : b[1]
                return Breach(email: a.email, name: b[0], date: Login.date(date + "T00:00:00Z"), passwords: b[2].contains("Passwords"))
            }
        }
        return out
    }

    /// Pwned Passwords range API: only the first 5 hex characters of each SHA-1 leave the Mac (k-anonymity), padded.
    static func pwned(_ logins: [Login], _ skipped: inout [String]) -> [String: Int] {
        guard !logins.isEmpty else { return [:] }
        let hashes = Dictionary(uniqueKeysWithValues: logins.map { ($0.id, Health.sha1($0.password)) })
        let prefixes = Array(Set(hashes.values.map { String($0.prefix(5)) }))
        let lock = NSLock()
        nonisolated(unsafe) var bodies: [String: String] = [:]
        nonisolated(unsafe) var failed = 0
        DispatchQueue.concurrentPerform(iterations: prefixes.count) { i in
            let (code, d) = get("https://api.pwnedpasswords.com/range/\(prefixes[i])", headers: ["Add-Padding": "true"])
            lock.lock(); defer { lock.unlock() }
            if code == 200, let d { bodies[prefixes[i]] = String(decoding: d, as: UTF8.self) } else { failed += 1 }
        }
        if failed > 0 { skipped.append("exposed: \(failed) of \(prefixes.count) lookups failed") }
        return hashes.compactMapValues { h in bodies[String(h.prefix(5))].map { Health.pwnedCount(range: $0, hash: h) } }
    }
}

/// zxcvbn 4.4.2 (MIT, Dropbox), the strength meter Bitwarden uses, run in JavaScriptCore. The script sits next to the
/// binary, root-owned; its SHA-256 is pinned here so a swapped file is refused instead of run.
enum Strength {
    static let sha256 = "f42c651f40506acb6b662490f338dd47a5951d3312039c4ab8fe5090484f351a"

    static var script: URL? {
        // Next to this build as the kernel sees it, never next to argv[0].
        guard let exe = SelfPath.folder else { return nil }
        #if DEBUG
        // Development: native/Resources, a few levels above the build products.
        let dev = (1...5).map { n in (0..<n).reduce(exe) { u, _ in u.deletingLastPathComponent() }.appendingPathComponent("Resources/zxcvbn.js") }
        #else
        let dev: [URL] = []
        #endif
        return ([exe.appendingPathComponent("zxcvbn.js")] + dev).first { FileManager.default.fileExists(atPath: $0.path) }
    }

    /// The pinned zxcvbn function, or why it is not there.
    static func scorer() -> (JSValue?, String?) {
        guard let url = script, let d = try? Data(contentsOf: url) else { return (nil, "weak: zxcvbn.js not installed") }
        guard SHA256.hash(data: d).map({ String(format: "%02x", $0) }).joined() == sha256 else { return (nil, "weak: zxcvbn.js changed, refused") }
        guard let ctx = JSContext() else { return (nil, "weak: no JavaScript context") }
        ctx.evaluateScript("var module = undefined, exports = undefined, define = undefined; var self = this;")
        ctx.evaluateScript(String(decoding: d, as: UTF8.self))
        guard let fn = ctx.objectForKeyedSubscript("zxcvbn"), !fn.isUndefined else { return (nil, "weak: zxcvbn did not load") }
        return (fn, nil)
    }

    /// P9: zxcvbn's matching grows fast with length, and past 100 characters the score is 4 anyway, so only the start
    /// is scored (a pasted 50 KB blob took seconds).
    static func score(_ fn: JSValue, _ password: String, inputs: [String] = []) -> Int {
        Int(fn.call(withArguments: [String(password.prefix(100)), inputs])?.objectForKeyedSubscript("score")?.toInt32() ?? 4)
    }

    /// One value's score, or nil when zxcvbn is not there (L5: the add panel).
    static func score(_ value: String) -> Int? {
        guard let fn = scorer().0 else { return nil }
        return score(fn, value)
    }

    static func scores(_ logins: [Login], _ skipped: inout [String]) -> [String: Int] {
        guard !logins.isEmpty else { return [:] }
        let (f, why) = scorer()
        guard let fn = f else { skipped.append(why ?? "weak: zxcvbn did not load"); return [:] }
        var out: [String: Int] = [:]
        for l in logins {
            // The same user inputs Bitwarden passes: the username's parts and the item name.
            let inputs = (l.username.split(whereSeparator: { "@._-".contains($0) }) + l.name.split(separator: " ")).map(String.init)
            out[l.id] = score(fn, l.password, inputs: inputs)
        }
        return out
    }
}

/// `check --selftest`: the network and strength paths on planted logins, no vault needed. "password" must come back
/// exposed and weak, a random 32-character one neither: if not, the check itself is broken, not the vault.
extension Check {
    static func selftest() -> Never {
        let strong = (0..<32).map { _ in "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%".randomElement()! }
        let logins = [Login(id: "weak", name: "Planted", username: "planted@example.com", uris: ["http://example.com"], password: "password", hasTOTP: false, passwordChanged: nil),
                      Login(id: "strong", name: "Planted", username: "planted@example.com", uris: ["https://example.org"], password: String(strong), hasTOTP: false, passwordChanged: nil)]
        var skipped: [String] = []
        let data = datasets(&skipped)
        let exposed = pwned(logins, &skipped)
        let strength = Strength.scores(logins, &skipped)
        let checks: [(String, Bool)] = [
            ("lists: 2fa \(data.twoFactor.count), delete \(data.deletion.count), change \(data.changePassword.count), shared \(data.sharedLogin.count), breaches \(data.breachDomain.count)",
             data.twoFactor.count > 1000 && data.deletion.count > 1000 && data.changePassword.count > 100 && data.sharedLogin.count > 50 && data.breachDomain.count > 500),
            ("exposed: planted 'password' seen \(exposed["weak"] ?? -1) times, random one \(exposed["strong"] ?? -1)", (exposed["weak"] ?? 0) > 1000 && exposed["strong"] == 0),
            ("weak: planted 'password' score \(strength["weak"] ?? -1), random one \(strength["strong"] ?? -1)", strength["weak"] == 0 && strength["strong"] == 4),
        ]
        for (line, ok) in checks { print("\(ok ? "PASS" : "FAIL") \(line)") }
        for s in skipped { print("skipped: \(s)") }
        exit(checks.allSatisfy(\.1) ? 0 : 1)
    }
}
