import Foundation
import Testing
@testable import VaultCore

/// The orchestration around the format: the backup job, restore apply, the drill, the incident, the job definition and the
/// status words. Everything runs on a `MemoryVault` and temp folders; no keychain, no panel.
struct RecoveryRunTests {
    typealias Fx = RecoveryFixture

    final class Revoker: ParentRevoker {
        var calls: [String] = []
        func revoke(key: String, processor: String) -> ParentRevocation { calls.append(key); return .openPage("https://example.test/\(key)") }
    }

    static func temp(_ n: String = "place") throws -> URL {
        let u = FileManager.default.temporaryDirectory.appendingPathComponent("hp-\(n)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }

    /// A vault holding `Fx.full`, with the recovery state in `_recovery`.
    static func vault(_ st: RecoveryState) throws -> MemoryVault {
        let c = try Fx.full(recovery: st)
        let v = MemoryVault()
        v.keys = c.keys; v.policyValue = c.policy; v.policyValue.fingerprints = Fx.policy().fingerprints
        v.items = c.storeItems; v.files = c.attachments; v.honeyValue = c.honey
        v.accounts["_team"] = c.team?.owner; v.accounts["_team_local"] = c.team?.local
        v.accounts["_receipts"] = c.receipts?.key; v.accounts["_receipts_head"] = c.receipts?.head
        v.accounts["_recovery"] = try st.encoded()
        v.archive = c.auditArchive
        return v
    }

    static func settings(_ dirs: [URL]) -> BackupSettings {
        var s = BackupSettings()
        s.places = dirs.map { .init(path: $0.path, name: $0.lastPathComponent) }
        return s
    }

    static func open(_ file: Data, _ st: RecoveryState) throws -> Backup2.Opened {
        try Backup2.open(file, passphrase: Fx.phrase, kitCode: Fx.code(st), bounds: Fx.cheap)
    }

    /// What the vault holds, through a real file sealed by its kit and opened again: this vault's own backup.
    static func sealed(_ v: MemoryVault, _ st: RecoveryState) throws -> Contents2 {
        try open(try Backup2.seal(try BackupCollector.contents(from: v), writer: BackupWriter(st), appVersion: "t", now: Fx.when), st).contents
    }

    static func onlyFile(_ dir: URL) throws -> Data {
        let names = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        return try Data(contentsOf: dir.appendingPathComponent(names[0]))
    }

    // MARK: the job

    @Test func aFirstScheduledRunWritesOneFileThatOpensWithTheKitAndNoPassphraseWasNeeded() throws {
        let st = try Fx.state()
        let dir = try Self.temp()
        let v = try Self.vault(st)
        let (report, rec) = try BackupJob.run(vault: v, recovery: st, settings: Self.settings([dir]), record: .init(),
                                              folders: [DiskPlace(.init(path: dir.path))], mode: .scheduled, appVersion: "0.4.61", now: Fx.when)
        #expect(report.wroteAny)
        let names = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(names == [BackupName.make(Fx.when, vaultID: st.vaultID)])
        let data = try Data(contentsOf: dir.appendingPathComponent(names[0]))
        let o = try Self.open(data, st)
        #expect(o.contents.keys == v.keys)
        #expect(o.contents.recovery == st)
        #expect(o.header.vaultID == st.vaultID.hex)
        let attrs = try FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent(names[0]).path)
        #expect((attrs[.posixPermissions] as? Int) == 0o600)
        #expect(!names.contains { $0.hasPrefix(".hushporter-tmp") })
        let place = try #require(rec.places[dir.path])
        #expect(place.files.map(\.name) == names)
        #expect(place.lastSuccess == Fx.when)
        #expect(place.failure == nil)
    }

    @Test func aSecondRunWithNothingChangedWritesNothingAndAChangeWaitsFifteenMinutes() throws {
        let st = try Fx.state()
        let dir = try Self.temp()
        let v = try Self.vault(st)
        let s = Self.settings([dir])
        let folders = [DiskPlace(.init(path: dir.path))]
        var (_, rec) = try BackupJob.run(vault: v, recovery: st, settings: s, record: .init(), folders: folders, mode: .scheduled, appVersion: "t", now: Fx.when)
        let t1 = Fx.when.addingTimeInterval(3600)
        let (r2, rec2) = try BackupJob.run(vault: v, recovery: st, settings: s, record: rec, folders: folders, mode: .scheduled, appVersion: "t", now: t1)
        #expect(r2.nothingToDo)
        rec = rec2
        v.keys["NEW_KEY"] = Data("fixture-new".utf8)
        let t2 = t1.addingTimeInterval(600)
        (_, rec) = try BackupJob.run(vault: v, recovery: st, settings: s, record: rec, folders: folders, mode: .scheduled, appVersion: "t", now: t2)
        let (r3, rec3) = try BackupJob.run(vault: v, recovery: st, settings: s, record: rec, folders: folders, mode: .scheduled, appVersion: "t", now: t2.addingTimeInterval(14 * 60))
        #expect(r3.nothingToDo)
        let (r4, _) = try BackupJob.run(vault: v, recovery: st, settings: s, record: rec3, folders: folders, mode: .scheduled, appVersion: "t", now: t2.addingTimeInterval(15 * 60))
        #expect(r4.wroteAny)
    }

    @Test func aLinkOrAFIFOWithOurNameIsNeverReadOrPruned() throws {
        let dir = try Self.temp()
        let place = DiskPlace(.init(path: dir.path))
        let st = try Fx.state()
        let real = BackupName.make(Fx.when, vaultID: st.vaultID)
        _ = try place.write(name: real, data: Data("fixture-bytes".utf8))
        let link = BackupName.make(Fx.when.addingTimeInterval(60), vaultID: st.vaultID)
        let fifo = BackupName.make(Fx.when.addingTimeInterval(120), vaultID: st.vaultID)
        try FileManager.default.createSymbolicLink(atPath: dir.appendingPathComponent(link).path, withDestinationPath: dir.appendingPathComponent(real).path)
        #expect(mkfifo(dir.appendingPathComponent(fifo).path, 0o600) == 0)
        // Before the fix this read blocked forever on the FIFO; now only the plain file is listed.
        #expect(try place.list().map(\.name) == [real])
    }

    @Test func keyUseAloneIsNotAChange() throws {
        let st = try Fx.state()
        let v = try Self.vault(st)
        let a = try BackupCollector.digest(of: v)
        v.policyValue.keys["EXAMPLE_KEY"]?.lastUsed = Fx.when.addingTimeInterval(500)
        v.policyValue.fingerprints = nil
        v.accounts["_receipts_head"] = Data("{\"count\":99}".utf8)
        #expect(try BackupCollector.digest(of: v) == a)
        v.keys["EXAMPLE_KEY"] = Data("a-new-value".utf8)
        #expect(try BackupCollector.digest(of: v) != a)
    }

    @Test func offOrNoPlaceMeansNothingIsWritten() throws {
        let st = try Fx.state()
        let v = try Self.vault(st)
        let (r, _) = try BackupJob.run(vault: v, recovery: st, settings: nil, record: .init(), folders: [], mode: .now, appVersion: "t")
        #expect(r.skipped?.contains("no backup place") == true)
        var s = BackupSettings(); s.places = [.init(path: "/nowhere")]; s.off = true
        let (r2, _) = try BackupJob.run(vault: v, recovery: st, settings: s, record: .init(), folders: [], mode: .now, appVersion: "t")
        #expect(r2.skipped == "backups are off")
    }

    @Test func aMissingDiskIsWaitingAndAFolderThatCannotBeWrittenFailsWithAReasonKeepingOlderFiles() throws {
        let st = try Fx.state()
        let v = try Self.vault(st)
        let dir = try Self.temp()
        let gone = FileManager.default.temporaryDirectory.appendingPathComponent("hp-gone-\(UUID().uuidString)")
        var s = Self.settings([dir]); s.places.append(.init(path: gone.path, name: "Away disk"))
        let folders: [PlaceFolder] = [DiskPlace(.init(path: dir.path)), DiskPlace(.init(path: gone.path))]
        let (r, rec) = try BackupJob.run(vault: v, recovery: st, settings: s, record: .init(), folders: folders, mode: .now, appVersion: "t", now: Fx.when)
        #expect(r.results.map(\.outcome).contains(.away))
        #expect(r.wroteAny)
        let st1 = BackupSchedule.status(now: Fx.when.addingTimeInterval(86_400), places: rec.schedulePlaces(s) { DiskPlace($0).isPresent() })
        #expect(st1.state == .waiting("Away disk"))
        let st2 = BackupSchedule.status(now: Fx.when.addingTimeInterval(4 * 86_400), places: rec.schedulePlaces(s) { DiskPlace($0).isPresent() })
        if case .failing = st2.state {} else { Issue.record("a disk away for 4 days should be failing") }
        let before = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        chmod(dir.path, 0o500)
        defer { chmod(dir.path, 0o700) }
        let (r2, rec2) = try BackupJob.run(vault: v, recovery: st, settings: Self.settings([dir]), record: rec, folders: [DiskPlace(.init(path: dir.path))],
                                           mode: .now, appVersion: "t", now: Fx.when.addingTimeInterval(60))
        #expect(r2.failedAny)
        #expect(rec2.places[dir.path]?.failure == "permission denied")
        chmod(dir.path, 0o700)
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == before)
    }

    @Test func aBackupRemovedByHandIsReportedMissingOnTheNextRun() throws {
        let st = try Fx.state()
        let v = try Self.vault(st)
        let dir = try Self.temp()
        let s = Self.settings([dir])
        let folders = [DiskPlace(.init(path: dir.path))]
        let (_, rec) = try BackupJob.run(vault: v, recovery: st, settings: s, record: .init(), folders: folders, mode: .now, appVersion: "t", now: Fx.when)
        for n in try FileManager.default.contentsOfDirectory(atPath: dir.path) { try FileManager.default.removeItem(at: dir.appendingPathComponent(n)) }
        let (r, rec2) = try BackupJob.run(vault: v, recovery: st, settings: s, record: rec, folders: folders, mode: .scheduled, appVersion: "t", now: Fx.when.addingTimeInterval(60))
        #expect(r.drift.missing.count == 1)
        #expect(r.lines().contains { $0.contains("removed from a place") })
        #expect(rec2.drift.count == 1)
    }

    @Test func pruningRunsOnlyOnOurFilesAndKeepsTheNewest() throws {
        let st = try Fx.state()
        let v = try Self.vault(st)
        let dir = try Self.temp()
        let s = Self.settings([dir])
        let folders = [DiskPlace(.init(path: dir.path))]
        try Data("not ours".utf8).write(to: dir.appendingPathComponent("notes.txt"))
        var rec = BackupStateRecord()
        for i in 0..<20 {
            (_, rec) = try BackupJob.run(vault: v, recovery: st, settings: s, record: rec, folders: folders, mode: .now, appVersion: "t", now: Fx.when.addingTimeInterval(Double(i) * 60))
        }
        let left = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { BackupName.parse($0) != nil }
        #expect(left.count == 14)
        #expect(FileManager.default.fileExists(atPath: dir.appendingPathComponent("notes.txt").path))
        #expect(left.contains(BackupName.make(Fx.when.addingTimeInterval(19 * 60), vaultID: st.vaultID)))
    }

    @Test func theStateRecordHoldsNoValue() throws {
        let st = try Fx.state()
        let v = try Self.vault(st)
        let dir = try Self.temp()
        let (_, rec) = try BackupJob.run(vault: v, recovery: st, settings: Self.settings([dir]), record: .init(),
                                         folders: [DiskPlace(.init(path: dir.path))], mode: .now, appVersion: "t", now: Fx.when)
        let json = String(decoding: try rec.encoded(), as: UTF8.self)
        for k in v.keys.values { #expect(!json.contains(String(decoding: k, as: UTF8.self))) }
        #expect(BackupStateRecord.decode(try rec.encoded()) == rec)
    }

    // MARK: restore and drill

    @Test func aWholeRestoreIntoAnEmptyVaultBringsBackWhatTheTableSaysAndNeverTheAuditKeyOrFingerprints() throws {
        let st = try Fx.state()
        let src = try Self.vault(st)
        let dir = try Self.temp()
        _ = try BackupJob.run(vault: src, recovery: st, settings: Self.settings([dir]), record: .init(), folders: [DiskPlace(.init(path: dir.path))], mode: .now, appVersion: "t", now: Fx.when)
        let opened = try Self.open(try Self.onlyFile(dir), st).contents

        let target = MemoryVault()
        target.accounts["_audit"] = Data("this-mac-chain-key".utf8)
        var mine = Policy()
        var b = BackupSettings(); b.places = [.init(path: "/Volumes/Other")]
        mine.settings.backup = b
        mine.fingerprints = ["/bin/x": PinCache(stamp: FileStamp(dev: 9, ino: 9, size: 9, mtime: 9, ctime: 9), fingerprint: "cdhash:ME", slices: [])]
        target.policyValue = mine
        let snapshot = try BackupCollector.snapshot(of: target)
        let plan = RestorePlanner.plan(backup: opened, vault: snapshot, mode: RestorePlanner.recommendedMode(for: snapshot))
        #expect(plan.mode == .whole)
        let report = try RestoreRun.apply(plan: plan, backup: opened, sink: target, backupID: "ABCD", fingerprint: { $0 == "/usr/bin/curl" ? "cdhash:AABBCC" : nil })

        #expect(target.keys == src.keys)
        #expect(target.items == src.items)
        #expect(target.files == src.files)
        #expect(target.honeyValue == src.honeyValue)
        #expect(target.accounts["_team"] == src.accounts["_team"])
        #expect(target.accounts["_receipts"] == src.accounts["_receipts"])
        #expect(target.accounts["_audit"] == Data("this-mac-chain-key".utf8))
        #expect(!target.written.contains("_audit"))
        #expect(target.receiptLogStarts == [src.accounts["_receipts_head"]])
        #expect(target.policyValue.fingerprints == mine.fingerprints)
        #expect(target.policyValue.settings.backup == mine.settings.backup)
        #expect(target.policyValue.keys == src.policyValue.keys)
        #expect(target.policyValue.settings.relayConsumers == src.policyValue.settings.relayConsumers)
        #expect(target.auditLines.first == "restored from backup ABCD")
        #expect(report.auditLines.contains("restored 3 keys from backup ABCD"))
        #expect(report.repin.contains { $0.program == "/usr/bin/curl" && $0.status == .same })
        #expect(report.repin.contains { $0.program == "/opt/homebrew/bin/gh" && $0.status == .missing })
        let text = report.lines().joined(separator: "\n")
        #expect(text.contains("not installed here"))
        #expect(text.contains("programs to install: gh"))
        #expect(text.contains("rules stay bound to the code hash"))
        #expect(text.contains("the audit chain key (_audit)"))
    }

    @Test func addMissingOnAFullVaultChangesNothingElse() throws {
        let st = try Fx.state()
        let src = try Self.vault(st)
        let backup = try Self.sealed(src, st)
        let target = try Self.vault(st)
        target.keys["EXAMPLE_KEY"] = Data("this-mac-has-a-newer-value".utf8)
        target.keys["OTHER_KEY"] = nil
        let snap = try BackupCollector.snapshot(of: target)
        let plan = RestorePlanner.plan(backup: backup, vault: snap, mode: RestorePlanner.recommendedMode(for: snap))
        _ = try RestoreRun.apply(plan: plan, backup: backup, sink: target, backupID: "X", fingerprint: { _ in nil })
        #expect(target.keys["EXAMPLE_KEY"] == Data("this-mac-has-a-newer-value".utf8))
        #expect(target.keys["OTHER_KEY"] == src.keys["OTHER_KEY"])
    }

    @Test func theDrillWritesNothingAndSaysWhatChanged() throws {
        let st = try Fx.state()
        let src = try Self.vault(st)
        let dir = try Self.temp()
        _ = try BackupJob.run(vault: src, recovery: st, settings: Self.settings([dir]), record: .init(), folders: [DiskPlace(.init(path: dir.path))], mode: .now, appVersion: "t", now: Fx.when)
        let o = try Self.open(try Self.onlyFile(dir), st)
        src.keys["OTHER_KEY"] = Data("changed-after-the-backup".utf8)
        let writesBefore = src.written
        let r = try RestoreDrill.compare(backup: o.contents, header: o.header, vault: src)
        #expect(src.written == writesBefore)
        #expect(src.auditLines.isEmpty)
        #expect(r.changedKeys == 1)
        #expect(r.matching.keys == 2)
        #expect(r.matching.relayConsumers == 1)
        #expect(r.matching.logins == 1)
        let s = r.summary()
        #expect(s.hasPrefix("The backup from "))
        #expect(s.contains("opens. 2 keys, 3 rules, 1 relay consumer and 1 item match."))
        #expect(s.contains("1 key changed since then (the next backup takes it)."))
    }

    @Test func mixedItemRestoreAndDrillReportItemCounts() throws {
        let kit = try Fx.state()
        let source = MemoryVault()
        source.items = ItemType.allCases.map { VaultItem(type: $0, title: $0.rawValue, now: Fx.when) }
        let ciphertext = try Backup2.seal(BackupCollector.contents(from: source), writer: BackupWriter(kit),
                                          appVersion: "1.0.0", now: Fx.when)
        let opened = try Self.open(ciphertext, kit)
        let target = MemoryVault()
        let plan = RestorePlanner.plan(backup: opened.contents, vault: try BackupCollector.snapshot(of: target), mode: .whole)
        let report = try RestoreRun.apply(plan: plan, backup: opened.contents, sink: target, backupID: "mixed", fingerprint: { _ in nil })
        let count = source.items.count
        #expect(report.auditLines.contains("restored \(count) items from backup mixed"))
        for index in target.items.indices where [.note, .card].contains(target.items[index].type) {
            target.items[index].title += " changed"
        }
        let drill = try RestoreDrill.compare(backup: opened.contents, header: opened.header, vault: target)
        #expect(drill.summary().contains("\(count - 2) items match. 2 items changed since then"))
    }

    // MARK: incident

    @Test func anIncidentWithoutConfirmChangesAndSendsNothing() throws {
        let st = try Fx.state()
        let src = try Self.vault(st)
        let backup = try BackupCollector.contents(from: src)
        let target = try Self.vault(st)
        let revoker = Revoker()
        let now = IncidentPlanner.digests(keys: target.keys, accounts: ["_receipts": target.accounts["_receipts"]!, "_team": target.accounts["_team"]!], items: target.items)
        let plan = IncidentPlanner.plan(backup: backup, now: now)
        let steps = try IncidentRunner.run(plan: plan, backup: backup, vault: target, revoker: revoker, confirm: false, randomToken: { Data(repeating: 7, count: 32) })
        #expect(target.written.isEmpty)
        #expect(target.auditLines.isEmpty)
        #expect(revoker.calls.isEmpty)
        #expect(steps.contains { $0.outcome == .planned })
        let report = IncidentRunner.report(plan: plan, steps: steps).joined(separator: "\n")
        #expect(report.contains("Find My"))
        #expect(report.contains("automatic with --confirm"))
        #expect(report.contains("Relay token for ci"))
    }

    @Test func withConfirmTheRelayTokenAndReceiptKeyAreNewAndTheRowsTick() throws {
        let st = try Fx.state()
        let src = try Self.vault(st)
        var backup = try Self.sealed(src, st)
        var rule = KeyRule(); var g = GateRule(); g.processor = "github_app"; rule.gate = g
        backup.policy.keys["APP_KEY"] = rule
        let target = try Self.vault(st)
        let revoker = Revoker()
        let token = RelayRule.tokenKey("ci")
        let oldToken = target.keys[token]
        let oldReceipt = target.accounts["_receipts"]
        func plan() -> IncidentPlan {
            IncidentPlanner.plan(backup: backup, now: IncidentPlanner.digests(keys: target.keys, accounts: ["_receipts": target.accounts["_receipts"]!, "_team": target.accounts["_team"]!], items: target.items))
        }
        #expect(plan().done == 0)
        let steps = try IncidentRunner.run(plan: plan(), backup: backup, vault: target, revoker: revoker, confirm: true, randomToken: { Data(repeating: 7, count: 32) })
        #expect(target.keys[token] != oldToken)
        #expect(target.accounts["_receipts"] != oldReceipt)
        #expect(target.receiptLogStarts == [backup.receipts?.head])
        #expect(steps.contains { $0.id == "relay:ci" && $0.outcome == .done })
        #expect(target.policyValue.settings.relayConsumers?["ci"]?.dpop == "thumbprint-fixture")
        #expect(revoker.calls == ["APP_KEY"])
        #expect(steps.contains { if case .manual(let l) = $0.outcome, l == "https://example.test/APP_KEY" { return true } else { return false } })
        let after = plan()
        #expect(after.rows.first { $0.id == "relay:ci" }?.done == true)
        #expect(after.rows.first { $0.id == "receipts" }?.done == true)
        #expect(after.rows.first { $0.id == "team" }?.done == false)
        #expect(after.rows.first { $0.id == "decoys" }?.automation == .notApplicable)
    }

    @Test func removingARelayConsumerDropsItsRuleTokenAndDPoPKeyOnlyWithConfirm() throws {
        let st = try Fx.state()
        let v = try Self.vault(st)
        let dry = try IncidentRunner.removeConsumer("CI", vault: v, confirm: false)
        #expect(dry.last == "nothing changed: add --confirm to do it")
        #expect(v.written.isEmpty)
        #expect(v.policyValue.settings.relayConsumers?["ci"] != nil)
        let done = try IncidentRunner.removeConsumer("ci", vault: v, confirm: true)
        #expect(done.contains { $0.contains("never held them") })
        #expect(v.policyValue.settings.relayConsumers == nil)
        #expect(v.keys[RelayRule.tokenKey("ci")] == nil)
        #expect(v.policyValue.keys[RelayRule.tokenKey("ci")] == nil)
        #expect(try IncidentRunner.removeConsumer("nobody", vault: v, confirm: true) == ["no relay consumer named nobody"])
    }

    // MARK: the job definition and the status words

    @Test func theLaunchAgentIsAValidPlistThatRunsTheScheduledBackupEveryThirtyMinutes() throws {
        let text = BackupLaunchAgent.plist(executable: "/usr/local/libexec/hushporter/hushporter")
        let d = try #require(PropertyListSerialization.propertyList(from: Data(text.utf8), format: nil) as? [String: Any])
        #expect(d["Label"] as? String == "hushporter.backup")
        #expect(d["ProgramArguments"] as? [String] == ["/usr/local/libexec/hushporter/hushporter", "backup", "--scheduled"])
        #expect(d["StartInterval"] as? Int == 1800)
        #expect(d["RunAtLoad"] as? Bool == false)
        let odd = BackupLaunchAgent.plist(executable: "/a & b/<h>")
        let d2 = try #require(PropertyListSerialization.propertyList(from: Data(odd.utf8), format: nil) as? [String: Any])
        #expect((d2["ProgramArguments"] as? [String])?.first == "/a & b/<h>")
    }

    @Test func theStatusWordsForEveryState() throws {
        let now = Fx.when
        var s = BackupSettings(); s.places = [.init(path: "/tmp/a", name: "Samsung T7")]
        func rec(success: TimeInterval?, failure: String? = nil) -> BackupStateRecord {
            var r = BackupStateRecord(); var p = BackupStateRecord.PlaceState()
            p.lastSuccess = success.map { now.addingTimeInterval(-$0) }; p.failure = failure; p.lastFailure = failure == nil ? nil : now
            r.places["/tmp/a"] = p
            return r
        }
        let here: (BackupSettings.Place) -> Bool = { _ in true }
        let ok = BackupStatus.make(settings: s, record: rec(success: 7200), kitSetUp: true, now: now, present: here)
        #expect(ok.state == "ok"); #expect(ok.line(now: now) == "Backed up 2 hours ago"); #expect(ok.markDot(now: now) == .none)
        let late = BackupStatus.make(settings: s, record: rec(success: 11 * 86_400), kitSetUp: true, now: now, present: here)
        #expect(late.state == "late"); #expect(late.line(now: now) == "Last backup 11 days ago"); #expect(late.markDot(now: now) == .none)
        let later = BackupStatus.make(settings: s, record: rec(success: 15 * 86_400), kitSetUp: true, now: now, present: here)
        #expect(later.markDot(now: now) == .orange)
        let failing = BackupStatus.make(settings: s, record: rec(success: 100, failure: "disk full"), kitSetUp: true, now: now, present: here)
        #expect(failing.state == "failing"); #expect(failing.line(now: now) == "Backup failing: Samsung T7: disk full"); #expect(failing.markDot(now: now) == .red)
        var away = rec(success: 100); away.places["/tmp/a"]?.absentSince = now
        let waiting = BackupStatus.make(settings: s, record: away, kitSetUp: true, now: now, present: { _ in false })
        #expect(waiting.state == "waiting"); #expect(waiting.line(now: now) == "Backup waiting for disk Samsung T7")
        #expect(BackupStatus.make(settings: s, record: nil, kitSetUp: false, now: now, present: here).line(now: now) == "No backups yet")
        #expect(BackupStatus.make(settings: nil, record: nil, kitSetUp: true, now: now, present: here).state == "off")
        #expect(ok.drillDue)
        var r2 = rec(success: 7200); r2.lastDrill = now.addingTimeInterval(-7 * 86_400)
        #expect(!BackupStatus.make(settings: s, record: r2, kitSetUp: true, now: now, present: here).drillDue)
        let json = String(decoding: try JSONEncoder().encode(ok), as: UTF8.self)
        #expect(json.contains("\"state\"") && json.contains("\"drillDue\"") && json.contains("\"places\""))
    }

    @Test func nobodyCanAddAThirdPlaceOrTheSamePlaceTwice() {
        var s = BackupSettings(); s.places = [.init(path: "/a")]
        #expect(!s.canAdd("/a")); #expect(s.canAdd("/b"))
        s.places.append(.init(path: "/b"))
        #expect(!s.canAdd("/c"))
    }
}

@Suite("KDF calibration")
struct KDFCalibrationTests {
    @Test("rounds scale to the target and stay inside the allowed range")
    func calibration() {
        // 200,000 rounds in 0.2 s means 1,000,000 per second.
        #expect(RecoveryKeys.calibratedRounds(target: 1.0, probe: 200_000, time: { _ in 0.2 }) == 1_000_000)
        // A very fast Mac is capped at the top of the range; a very slow one is held at the bottom.
        #expect(RecoveryKeys.calibratedRounds(target: 1.0, probe: 200_000, time: { _ in 0.0001 }) == Sealing.allowedRounds.upperBound)
        #expect(RecoveryKeys.calibratedRounds(target: 1.0, probe: 200_000, time: { _ in 60 }) == Sealing.allowedRounds.lowerBound)
        // A broken clock (zero or negative) never produces a value outside the range.
        let r = RecoveryKeys.calibratedRounds(time: { _ in 0 })
        #expect(Sealing.allowedRounds.contains(r))
    }

    @Test("the real measure returns a positive time")
    func measure() { #expect(RecoveryKeys.measure(10_000) > 0) }
}
