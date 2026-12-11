import Foundation
import Testing
@testable import VaultCore

/// Recovery spec 6.5 for the whole run: a planted vault value V (as a key and as a login password), the passphrase P and the
/// kit code S never show up in any line the commands print, in any error text, in the state record, in the backup file or in
/// the job definition, in any of the forms the scrubber knows. The positive control finds V in the opened plaintext, and
/// the checker is shown to catch a leaky line, so a pass cannot come from a checker that looks at nothing.
struct BackupRunLeakTests {
    typealias Fx = RecoveryFixture

    static func needles(v: String, p: String, s: String) -> [Data] {
        var out = BackupLeakTests.forms(v) + BackupLeakTests.forms(p) + BackupLeakTests.forms(s)
        out += BackupLeakTests.forms(s.replacingOccurrences(of: "-", with: ""))
        return out
    }

    static func leaks(_ text: String, _ needles: [Data]) -> Bool {
        let d = Data(text.utf8)
        return needles.contains { d.range(of: $0) != nil }
    }

    @Test func noPrintedLineErrorOrStateHoldsAPlantedValuePassphraseOrKitCode() throws {
        let v = "hp-planted-" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let p = "hp-pass-" + UUID().uuidString + " čćžšđ"
        let st = try Fx.state(phrase: p)
        let s = Fx.code(st)
        let needles = Self.needles(v: v, p: p, s: s)

        // A vault with V as a key and as a login password.
        let vault = try RecoveryRunTests.vault(st)
        vault.keys["PLANTED_KEY"] = Data(v.utf8)
        vault.policyValue.keys["PLANTED_KEY"] = KeyRule(mode: .ask, hosts: ["api.example.com"])
        var item = Fx.item("Planted login", id: "item-planted", secret: v, attachment: nil)
        item.set(item.field(.password)!.id, Data(v.utf8))
        vault.items.append(item)

        let dir = try RecoveryRunTests.temp("leak")
        var out: [String] = []
        let (report, rec) = try BackupJob.run(vault: vault, recovery: st, settings: RecoveryRunTests.settings([dir]), record: .init(),
                                              folders: [DiskPlace(.init(path: dir.path))], mode: .now, appVersion: "t", now: Fx.when)
        out += report.lines()
        out.append(String(decoding: try rec.encoded(), as: UTF8.self))
        out.append(BackupStatus.make(settings: RecoveryRunTests.settings([dir]), record: rec, kitSetUp: true, now: Fx.when, present: { _ in true }).line(now: Fx.when))
        out.append(BackupLaunchAgent.plist(executable: "/usr/local/libexec/hushporter/hushporter"))

        // The file itself holds none of them.
        let file = try RecoveryRunTests.onlyFile(dir)
        for n in needles { #expect(file.range(of: n) == nil) }

        // Open, drill, restore, incident.
        let opened = try Backup2.open(file, passphrase: p, kitCode: s, bounds: Fx.cheap)
        let plain = try Backup2.plistEncoder.encode(opened.contents)
        #expect(plain.range(of: Data(v.utf8)) != nil, "positive control: V is in the opened plaintext")
        out.append(try RestoreDrill.compare(backup: opened.contents, header: opened.header, vault: vault).summary())

        let target = MemoryVault()
        let snap = try BackupCollector.snapshot(of: target)
        let plan = RestorePlanner.plan(backup: opened.contents, vault: snap, mode: .whole)
        let restored = try RestoreRun.apply(plan: plan, backup: opened.contents, sink: target, backupID: "ABCD", fingerprint: { _ in nil })
        out += restored.lines()
        out += target.auditLines
        #expect(target.keys["PLANTED_KEY"] == Data(v.utf8), "the restore did bring the value back into the vault")

        let now = IncidentPlanner.digests(keys: target.keys, accounts: ["_receipts": target.accounts["_receipts"]!], items: target.items)
        let ip = IncidentPlanner.plan(backup: opened.contents, now: now)
        let steps = try IncidentRunner.run(plan: ip, backup: opened.contents, vault: target, revoker: LinkOnlyRevoker(), confirm: true, randomToken: { Data(repeating: 1, count: 32) })
        out += IncidentRunner.report(plan: ip, steps: steps)
        out.append(ip.checklist())
        out += try IncidentRunner.removeConsumer("ci", vault: target, confirm: true)
        out += target.auditLines

        // Every failure a person can meet says only the plain sentence.
        let wrongKit = Fx.code(try Fx.state())
        var errors: [String] = []
        for (pp, kk) in [("not the passphrase", s), (p, wrongKit), (p, "H1-AAAAA"), (p, "")] {
            do { _ = try Backup2.open(file, passphrase: pp, kitCode: kk, bounds: Fx.cheap) } catch { errors.append("\(error)") }
        }
        var damaged = file; damaged[damaged.count - 100] ^= 1
        do { _ = try Backup2.open(damaged, passphrase: p, kitCode: s, bounds: Fx.cheap) } catch { errors.append("\(error)") }
        #expect(errors.count == 5)
        out += errors

        for line in out { #expect(!Self.leaks(line, needles), "a printed line or error holds a planted string") }

        // The checker is not blind: a line that does hold V, P or S is caught in every form.
        #expect(Self.leaks("key is \(v)", needles))
        #expect(Self.leaks("passphrase \(p)", needles))
        #expect(Self.leaks("code \(s)", needles))
        #expect(Self.leaks(Data(v.utf8).base64EncodedString(), needles))
        #expect(Self.leaks(s.replacingOccurrences(of: "-", with: ""), needles))
    }

    @Test func theRecoveryStateNeverPrintsItsSecret() throws {
        let st = try Fx.state()
        let code = Fx.code(st)
        for text in ["\(st)", String(reflecting: st), "\(RecoveryCode.Secret(bytes: st.secret)!)"] {
            #expect(!text.contains(code))
            #expect(!text.contains(code.replacingOccurrences(of: "-", with: "")))
        }
    }
}
