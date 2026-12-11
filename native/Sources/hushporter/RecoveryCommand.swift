import CryptoKit
import Foundation
import Security
import VaultCore

/// `backup`, `restore`, `incident` and `recovery` (recovery spec sections 3 to 5), as commands with plain output. The logic
/// is VaultCore (`BackupJob`, `RestorePlanner`, `RestoreRun`, `RestoreDrill`, `IncidentRunner`); this file reads the vault,
/// asks for Touch ID and the secrets, and prints names, counts and reasons. No value, passphrase or kit code is printed.
@MainActor
enum RecoveryCommand {
    static let backupUsage = "usage: hushporter backup | backup --scheduled | backup FILE | backup status [--json] | places | add-place DIR | remove-place DIR | off | on | drill | launchagent"

    static func say(_ lines: [String]) { lines.forEach { print($0) } }

    // MARK: backup

    static func backup(_ a: [String]) -> Never {
        switch a.first {
        case nil: runJob(.now)
        case "--scheduled" where a.count == 1: runJob(.scheduled)
        case "status": status(json: a.dropFirst() == ["--json"])
        case "places" where a.count == 1: places()
        case "add-place" where a.count == 2: addPlace(a[1])
        case "remove-place" where a.count == 2: removePlace(a[1])
        case "off" where a.count == 1: setOff(true)
        case "on" where a.count == 1: setOff(false)
        case "drill" where a.count == 1: drill()
        case "launchagent" where a.count == 1:
            print(BackupLaunchAgent.plist(executable: Handover.installed), terminator: "")
            exit(0)
        case let f? where a.count == 1 && !f.hasPrefix("-"): oneOff((f as NSString).expandingTildeInPath)
        default: fail(backupUsage, code: 64)
        }
    }

    /// One run at a time: the menu bar app and the job can both ask.
    private static func lock() -> Int32? {
        let dir = testDirOrState
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let fd = open(dir.appendingPathComponent("backup.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
        guard fd >= 0, flock(fd, LOCK_EX | LOCK_NB) == 0 else { return nil }
        return fd
    }

    private static var testDirOrState: URL { RecoveryEnv.testDir ?? Audit.dir }

    /// The scheduled job's lines also go to its own log: launchd sends both streams to /dev/null (`BackupLaunchAgent`).
    private static func jobLog(_ mode: BackupJob.Mode, _ lines: [String]) {
        if mode == .scheduled { BackupLaunchAgent.log(lines, in: testDirOrState) }
    }

    private static func jobFail(_ mode: BackupJob.Mode, _ message: String, code: Int32 = 1) -> Never {
        jobLog(mode, [message])
        fail(message, code: code)
    }

    private static func runJob(_ mode: BackupJob.Mode) -> Never {
        guard RecoveryEnv.mayWrite else { fail("only the installed build writes backups; run ./install.sh first", code: 78) }
        guard lock() != nil else { jobLog(mode, ["another backup is running"]); print("another backup is running"); exit(0) }
        let v = RecoveryEnv.vault()
        guard let st = RecoveryEnv.recovery(v) else {
            if mode == .scheduled { jobFail(mode, "no recovery kit yet: run hushporter recovery setup", code: 78) }
            RecoveryKit.setup()   // spec 3: backup with no kit opens the kit setup first
            exit(0)
        }
        do {
            let s = RecoveryEnv.settings(v)
            let (report, rec) = try BackupJob.run(vault: v, recovery: st, settings: s, record: RecoveryEnv.record(v), folders: RecoveryEnv.folders(s),
                                                  mode: mode, appVersion: appVersion)
            try RecoveryEnv.saveRecord(rec, v)
            if report.wroteAny { v.audit("backup written to \(report.results.filter { if case .wrote = $0.outcome { return true } else { return false } }.count) place(s)") }
            jobLog(mode, report.lines())
            say(report.lines())
            exit(report.failedAny ? 1 : 0)
        } catch { jobFail(mode, "backup failed: \(error)") }
    }

    /// `backup FILE`: one file, sealed to the kit's key. No passphrase is typed; Touch ID asks first, as before.
    private static func oneOff(_ path: String) -> Never {
        let v = RecoveryEnv.vault()
        guard let st = RecoveryEnv.recovery(v) else {
            fail("no recovery kit yet: run hushporter recovery setup, then back up (the older passphrase-only file is no longer written)", code: 78)
        }
        guard RecoveryEnv.confirm(title: "Back up your vault?", subtitle: "Every key and rule, sealed to your recovery kit. No passphrase is needed to write it.",
                                  rows: [("To", path)], action: "Back up with Touch ID", reason: "back up your vault to a file") else { fail("cancelled", code: 77) }
        do {
            let data = try Backup2.seal(try BackupCollector.contents(from: v), writer: BackupWriter(st), appVersion: appVersion)
            guard FileManager.default.createFile(atPath: path, contents: data, attributes: [.posixPermissions: 0o600]) else { fail("could not write \(path)") }
            v.audit("backup written to a file")
            print("backed up to \(path) (sealed to your recovery kit)")
            exit(0)
        } catch { fail("backup failed: \(error)") }
    }

    private static func status(json: Bool) -> Never {
        let now = Date()
        let s = RecoveryEnv.status(now: now)
        if json {
            FileHandle.standardOutput.write((try? JSONEncoder.iso.encode(s)) ?? Data("{}".utf8))
            print()
        } else {
            print("backup: \(s.line(now: now)) (\(s.state))" + (s.drillDue ? "; a restore drill is due" : ""))
        }
        exit(0)
    }

    private static func places() -> Never {
        let v = RecoveryEnv.vault()
        guard let s = RecoveryEnv.settings(v), !s.places.isEmpty else { print("no backup places: add one with hushporter backup add-place DIR"); exit(0) }
        let rec = RecoveryEnv.record(v)
        for p in s.places {
            let st = rec.places[p.path]
            let now = Date()
            var line = "\(p.label)  \(p.path)  "
            if !DiskPlace(p).isPresent() { line += "waiting for the disk" }
            else if let f = st?.failure { line += "failing: \(f)" }
            else if let l = st?.lastSuccess { line += "backed up \(Age.phrase(from: l, to: now))" }
            else { line += "no backup yet" }
            print(line + (st.map { "  (\($0.files.count) kept)" } ?? ""))
        }
        print("cadence: " + (s.cadence == .daily ? "daily" : "after a change, at least weekly") + "; drill: " + (s.drillDays.map { "every \($0) days" } ?? "off") + (s.off ? "; BACKUPS ARE OFF" : ""))
        exit(0)
    }

    private static func addPlace(_ raw: String) -> Never {
        let path = (raw as NSString).expandingTildeInPath
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue else { fail("\(path) is not a folder", code: 66) }
        let v = RecoveryEnv.vault()
        var s = RecoveryEnv.settings(v) ?? BackupSettings()
        guard s.canAdd(path) else { fail(s.places.contains { $0.path == path } ? "\(path) is already a backup place" : "two places at most; remove one first", code: 65) }
        guard RecoveryEnv.confirm(title: "Add a backup place?", subtitle: "Backups are sealed, so the folder can be anywhere, including a cloud folder.",
                                  rows: [("Folder", path)], action: "Add with Touch ID", reason: "add the backup place \(path)") else { fail("cancelled", code: 77) }
        let external = path.hasPrefix("/Volumes/")
        s.places.append(.init(path: path, volumeUUID: external ? DiskPlace.volumeUUID(of: path) : nil, name: external ? path.split(separator: "/").dropFirst().first.map(String.init) : nil))
        do { try RecoveryEnv.saveSettings(s, v) } catch { fail("\(error)") }
        v.audit("backup place added")
        print("added \(path)")
        exit(0)
    }

    private static func removePlace(_ raw: String) -> Never {
        let path = (raw as NSString).expandingTildeInPath
        let v = RecoveryEnv.vault()
        guard var s = RecoveryEnv.settings(v), s.places.contains(where: { $0.path == path }) else { fail("\(path) is not a backup place", code: 65) }
        let old = s
        s.places.removeAll { $0.path == path }
        if BackupSettings.lowersProtection(from: old, to: s) {
            let last = s.places.isEmpty
            guard RecoveryEnv.confirm(title: last ? "Remove your last backup place?" : "Remove this backup place?",
                                      subtitle: last ? "Backups already there stay. No new backup is written anywhere until you add a place." : "Backups already there stay. New ones stop going to it.",
                                      rows: [("Folder", path)], action: "Remove with Touch ID", reason: "remove the backup place \(path)", destructive: last) else { fail("cancelled", code: 77) }
        }
        do { try RecoveryEnv.saveSettings(s, v) } catch { fail("\(error)") }
        v.audit("backup place removed")
        print("removed \(path); its files were left where they are")
        exit(0)
    }

    private static func setOff(_ off: Bool) -> Never {
        let v = RecoveryEnv.vault()
        let old = RecoveryEnv.settings(v)
        var s = old ?? BackupSettings()
        s.off = off
        if BackupSettings.lowersProtection(from: old, to: s) {
            guard RecoveryEnv.confirm(title: "Turn backups off?", subtitle: "Nothing is written until you turn them on again. A lost or wiped Mac then loses what changed since the last backup.",
                                      rows: [], action: "Turn off with Touch ID", reason: "turn backups off", destructive: true) else { fail("cancelled", code: 77) }
        }
        do { try RecoveryEnv.saveSettings(s, v) } catch { fail("\(error)") }
        v.audit(off ? "backups turned off" : "backups turned on")
        print(off ? "backups are off" : "backups are on")
        exit(0)
    }

    // MARK: drill

    /// The newest backup in each place: by name, the files that are ours.
    static func newest(in s: BackupSettings) -> [(place: BackupSettings.Place, file: String)] {
        s.places.compactMap { p in
            guard DiskPlace(p).isPresent(), let names = try? FileManager.default.contentsOfDirectory(atPath: (p.path as NSString).expandingTildeInPath) else { return nil }
            let ours = names.compactMap { n in BackupName.parse(n).map { (n, $0.date) } }.sorted { ($0.1, $0.0) > ($1.1, $1.0) }
            return ours.first.map { (p, $0.0) }
        }
    }

    private static func drill() -> Never {
        let v = RecoveryEnv.vault()
        guard let s = RecoveryEnv.settings(v), !s.places.isEmpty else { fail("no backup place yet: hushporter backup add-place DIR", code: 66) }
        let found = newest(in: s)
        guard !found.isEmpty else { fail("no backup found in any place that can be reached now", code: 66) }
        guard let (pass, kit) = RecoverySecrets.passphraseAndKit() else { fail(RecoverySecrets.noTerminal, code: 77) }
        var rec = RecoveryEnv.record(v)
        var allPass = true
        for (p, name) in found {
            let url = URL(fileURLWithPath: (p.path as NSString).expandingTildeInPath).appendingPathComponent(name)
            do {
                let o = try Backup2.open(try Data(contentsOf: url), passphrase: pass, kitCode: kit)
                let r = try RestoreDrill.compare(backup: o.contents, header: o.header, vault: v)
                print("\(p.label): \(r.summary())")
                rec.lastDrillFile = name
            } catch { allPass = false; print("\(p.label): the drill failed. \(error)") }
        }
        rec.lastDrill = Date(); rec.lastDrillPassed = allPass
        try? RecoveryEnv.saveRecord(rec, v)
        v.audit(allPass ? "restore drill passed, backup \(found.first.map { shortID($0.file) } ?? "")" : "restore drill failed")
        exit(allPass ? 0 : 1)
    }

    static func shortID(_ file: String) -> String { String(file.dropFirst("hushporter-".count).prefix(20)) }

    // MARK: restore

    static func restore(_ a: [String]) -> Never {
        var args = a
        let dry = args.firstIndex(of: "--dry-run").map { args.remove(at: $0); return true } ?? false
        let foreign = args.firstIndex(of: "--from-another-vault").map { args.remove(at: $0); return true } ?? false
        func take(_ flag: String) -> String? { args.firstIndex(of: flag).flatMap { i in i + 1 < args.count ? { let v = args[i + 1]; args.removeSubrange(i...i + 1); return v }() : nil } }
        let mode = take("--mode")
        let keys = take("--keys").map { Set($0.split(separator: ",").map(String.init)) }
        let logins = take("--logins").map { Set($0.split(separator: ",").map(String.init)) }
        guard args.count == 1 else { fail("usage: hushporter restore FILE [--dry-run] [--mode whole|add-missing|replace --keys A,B --logins ID,ID] [--from-another-vault]", code: 64) }
        let path = (args[0] as NSString).expandingTildeInPath
        guard let data = FileManager.default.contents(atPath: path) else { fail("cannot read \(path)", code: 66) }
        switch BackupFile.format(of: data) {
        case .unknown: fail(Backup2.Failure.notABackup.description, code: 65)
        case .v1:
            guard mode == nil, keys == nil, logins == nil, !foreign else {
                fail("format 1 backups accept restore FILE or restore FILE --dry-run. The requested options require format 2.", code: 64)
            }
            print("older format, made before your recovery kit: it opens with the passphrase alone")
            if dry { Backup.preview(data) }
            #if DEBUG
            if RecoveryEnv.testDir != nil { fail("the older format is not part of the test vault", code: 64) }
            #endif
            Backup.restore(path)
        case .v2: break
        }
        guard let (pass, kit) = RecoverySecrets.passphraseAndKit() else { fail(RecoverySecrets.noTerminal, code: 77) }
        let opened: Backup2.Opened
        do { opened = try Backup2.open(data, passphrase: pass, kitCode: kit) } catch { fail("\(error)", code: 65) }
        let id = String(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined().prefix(8)).uppercased()
        let v = RecoveryEnv.vault()
        do {
            let snap = try BackupCollector.snapshot(of: v)
            let m: RestoreMode
            switch mode ?? "" {
            case "": m = RestorePlanner.recommendedMode(for: snap)
            case "whole": m = .whole
            case "add-missing": m = .addMissing
            case "replace": m = .replaceChosen(keys: keys ?? [], items: logins ?? [])
            default: fail("--mode takes whole, add-missing or replace", code: 64)
            }
            let c = opened.contents
            let plan = RestorePlanner.plan(backup: c, vault: snap, mode: m, allowForeign: foreign)
            // One sentence and nothing else: a foreign backup nobody allowed is not described, planned or offered.
            if plan.refused { fail(BackupOrigin.refusal(vault: snap), code: 65) }
            // Names below come from the file: shown through Display.safe. The card, not these lines, is what Touch ID approves.
            let safe = Display.safe
            print("backup \(id): made on \(safe(c.madeOn.name)) (\(safe(c.madeOn.model))), \(RestoreDrill.displayDate(opened.header.created)), Hushporter \(safe(opened.header.appVersion))")
            if plan.origin == .foreign { print(m == .whole ? "from another vault: its rules and recovery kit replace this vault's" : "from another vault: only keys and items are added") }
            let itemCount = c.counts.logins  // Format 2 keeps this field name for all store item types.
            let itemNoun = itemCount == 1 ? "item" : "items"
            print("holds \(c.counts.keys) keys, \(c.counts.rules) rules, \(c.counts.relayConsumers) relay consumers, \(itemCount) \(itemNoun), \(c.counts.attachments) attachments, \(c.counts.decoys) decoys")
            print("mode: " + { switch m { case .whole: return "whole vault"; case .addMissing: return "add missing"; case .replaceChosen: return "replace chosen" } }())
            for l in plan.keys {
                let state: String
                switch l.state {
                case .onlyInBackup: state = "only in the backup"
                case .same: state = "same"
                case .onlyHere: state = "only on this device"
                case .different(let newer): state = "different" + (newer == nil ? "" : newer! ? " (the backup is newer)" : " (the backup is older)")
                }
                print("  \(safe(l.name)): \(state)\(l.writes ? "  -> will be written" : "")")
            }
            say(plan.auditLines(backupID: id).map { "will be: " + $0 })
            if dry { print("dry run: nothing was written"); exit(0) }
            let card = plan.card(backup: c, vault: snap)
            guard RecoveryEnv.confirm(symbol: plan.origin == .foreign ? "exclamationmark.triangle.fill" : "arrow.counterclockwise", card: card)
            else { fail("cancelled", code: 77) }
            let report = try RestoreRun.apply(plan: plan, backup: c, sink: v, backupID: id, fingerprint: { Program.fingerprint($0) })
            say(report.lines().map(Display.safe))
            exit(0)
        } catch { fail("restore failed: \(error)") }
    }

    // MARK: incident

    static func incident(_ a: [String]) -> Never {
        var args = a
        let confirm = args.firstIndex(of: "--confirm").map { args.remove(at: $0); return true } ?? false
        let v = RecoveryEnv.vault()
        if args.first == "consumer", args.count == 2 {
            do {
                if confirm, !RecoveryEnv.confirm(symbol: "antenna.radiowaves.left.and.right", title: "Remove relay \(args[1])?", subtitle: "Its rule, token and DPoP key are removed from this vault.",
                                                  rows: [("Relay", args[1])], action: "Remove with Touch ID", reason: "remove the relay consumer \(args[1]) after a loss") { fail("cancelled", code: 77) }
                say(try IncidentRunner.removeConsumer(args[1], vault: v, confirm: confirm))
                print("its last receipts: not shown by this build; see ~/.local/state/hushporter/gate/receipts.jsonl")
                exit(0)
            } catch { fail("\(error)") }
        }
        guard args.count == 1 else { fail("usage: hushporter incident FILE [--confirm] | incident consumer NAME [--confirm]", code: 64) }
        let path = (args[0] as NSString).expandingTildeInPath
        guard let data = FileManager.default.contents(atPath: path) else { fail("cannot read \(path)", code: 66) }
        guard BackupFile.format(of: data) == .v2 else { fail("an incident needs a backup made with a recovery kit", code: 65) }
        guard let (pass, kit) = RecoverySecrets.passphraseAndKit() else { fail(RecoverySecrets.noTerminal, code: 77) }
        do {
            let c = try Backup2.open(data, passphrase: pass, kitCode: kit).contents
            if confirm, BackupOrigin.of(c.sealedBy, vault: try BackupCollector.snapshot(of: v)) == .foreign {
                fail("This backup was not made by this vault, so nothing was rotated.", code: 65)
            }
            let now = IncidentPlanner.digests(keys: try v.keyValues(),
                                              accounts: (["_receipts": try v.account("_receipts"), "_team": try v.account("_team")] as [String: Data?]).compactMapValues { $0 },
                                              items: try v.storeItems())
            let plan = IncidentPlanner.plan(backup: c, now: now)
            if !confirm {
                say(IncidentRunner.report(plan: plan).map(Display.safe))
                print("nothing was changed or sent. To do the automatic steps on this device (new relay tokens, a new receipt key): add --confirm")
                exit(0)
            }
            guard RecoveryEnv.confirm(symbol: "exclamationmark.shield.fill", card: plan.card(backup: c)) else { fail("cancelled", code: 77) }
            let steps = try IncidentRunner.run(plan: plan, backup: c, vault: v, revoker: LinkOnlyRevoker(), confirm: true, randomToken: {
                var b = [UInt8](repeating: 0, count: 32)
                precondition(SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess)
                return Data(b)
            })
            say(IncidentRunner.report(plan: plan, steps: steps).map(Display.safe))
            exit(0)
        } catch { fail("\(error)", code: 65) }
    }

    // MARK: recovery

    static func recovery(_ a: [String]) -> Never {
        switch a.first {
        case "status" where a.count == 1:
            let v = RecoveryEnv.vault()
            guard let st = RecoveryEnv.recovery(v) else { print("recovery kit: not set up (hushporter recovery setup)"); exit(0) }
            let f = DateFormatter(); f.dateStyle = .medium; f.timeStyle = .none
            print("recovery kit: set up")
            print("vault ID: \(st.vaultID.display)")
            print("kit made: \(f.string(from: st.created))")
            print("paper kit last confirmed: " + (st.kitConfirmed.map { f.string(from: $0) } ?? "never"))
            exit(0)
        case "setup" where a.count == 1: RecoveryKit.setup(); exit(0)
        case "kit" where a.count == 1: RecoveryKit.showAgain(); exit(0)
        case "passphrase", "new-kit":
            fail("recovery \(a[0]) is not in this build yet; the kit setup panel and `recovery kit` are", code: 64)
        #if DEBUG
        case "test-init" where a.count == 1: testInit()
        #endif
        default: fail("usage: hushporter recovery status | setup | kit", code: 64)
        }
    }

    #if DEBUG
    /// Debug builds with HUSHPORTER_TEST_VAULT only: a made-up vault and a made-up kit, so scripts/recoverycheck can run the
    /// real commands. The passphrase, the secret and every value below are fixed fakes that open nothing real.
    static let fakePassphrase = "fake passphrase for tests only 1234"
    static let fakeSecret = RecoveryCode.Secret(bytes: Data("SAMPLE-NOT-REAL!".utf8))!
    static func testInit() -> Never {
        guard RecoveryEnv.testDir != nil else { fail("recovery test-init needs HUSHPORTER_TEST_VAULT (a debug build, a test folder)", code: 64) }
        let v = RecoveryEnv.vault()
        do {
            var st = try RecoverySetup.create(passphrase: fakePassphrase, secret: fakeSecret, score: { _ in 4 }, rounds: 600_000)
            st.kitConfirmed = Date()
            try v.putAccount("_recovery", try st.encoded())
            for (n, val) in [("FAKE_API_KEY", "fake-value-aaaaaaaa"), ("FAKE_OTHER_KEY", "fake-value-bbbbbbbb"), (RelayRule.tokenKey("ci"), "fake-relay-token-cccc")] { try v.putKey(n, Data(val.utf8)) }
            var p = try v.policy()
            p.keys["FAKE_API_KEY"] = KeyRule(mode: .ask, programs: ["/usr/bin/curl"], hosts: ["api.example.com"])
            p.keys["FAKE_OTHER_KEY"] = KeyRule(mode: .automatic, hosts: ["api.cloudflare.com"])
            p.keys[RelayRule.tokenKey("ci")] = KeyRule(mode: .ask)
            p.settings.relayConsumers = ["ci": RelayRule(only: ["FAKE_API_KEY"], dpop: String(repeating: "A", count: 43))]
            try v.savePolicy(p)
            try v.putAccount("_receipts", Data(repeating: 9, count: 32))
            print("fake kit code: \(RecoveryCode.format(fakeSecret))")
            print("fake passphrase: \(fakePassphrase)")
            exit(0)
        } catch { fail("\(error)") }
    }
    #endif
}
