import AppKit
import SwiftUI
import VaultCore

/// `hushporter snapshot DIR --recovery`: the kit setup screens, the Backups card, the menu line and the printed kit, drawn
/// from the real views with made-up data. The code is bytes of "SAMPLE-NOT-REAL!"; it opens nothing.
@MainActor
final class SampleKitEngine: KitEngine {
    func score(_ passphrase: String) -> Int { min(4, passphrase.count / 5) }
    func makeState(passphrase: String) async throws -> RecoveryState { throw KeychainVault.Refused(description: "sample") }
    func pickPlace() -> BackupSettings.Place? { nil }
    func suggestedDisk() -> BackupSettings.Place? { nil }
    func printKit(_ data: KitPrintData) {}
    func finish(state: RecoveryState, settings: BackupSettings) async throws -> String { "Backed up just now" }
}

@MainActor
enum RecoverySnapshot {
    static let secret = RecoveryCode.Secret(bytes: Data("SAMPLE-NOT-REAL!".utf8))!
    static let vaultID = VaultID(bytes: Data([0x4B, 0x2F, 0x91, 0xA7, 0x03, 0xDE, 0x58, 0x6C]))!
    static let places: [BackupSettings.Place] = [
        .init(path: "/Volumes/Backup Disk/Hushporter", volumeUUID: "SAMPLE-UUID", name: "Backup Disk"),
        .init(path: "/Users/sample/Library/Mobile Documents/com~apple~CloudDocs/Hushporter", volumeUUID: nil, name: "iCloud Drive"),
    ]

    static func model(_ step: KitSetupModel.Step) -> KitSetupModel {
        let m = KitSetupModel(engine: SampleKitEngine(), step: step, places: places, kitPlace: "Fireproof box, hall cupboard", passphrasePlace: "Password manager, Emergency kit")
        m.sample = true
        m.set(secret: secret, vaultID: vaultID)
        m.madeOn = "12 December 2026"
        return m
    }

    static func card(_ state: String, now: Date) -> BackupCardInfo {
        var rec = BackupStateRecord()
        var set = BackupSettings(); set.places = places; set.cadence = .onChange; set.drillDays = 30
        let day: TimeInterval = 86400
        for p in places { var st = BackupStateRecord.PlaceState(); st.lastSuccess = now.addingTimeInterval(-3600 * 3); st.files = []; rec.places[p.path] = st }
        rec.lastDrill = now.addingTimeInterval(-12 * day); rec.lastDrillPassed = true
        if state == "failing" { rec.places[places[0].path]?.failure = "the disk is full" }
        if state == "off" { set = BackupSettings() }
        let kit: RecoveryState? = state == "off" ? nil : (try? RecoverySetup.create(passphrase: "sample passphrase not real 99", secret: secret, score: { _ in 4 }, rounds: 600_000, now: now.addingTimeInterval(-20 * day)))
        let st = BackupStatus.make(settings: state == "off" ? nil : set, record: rec, kitSetUp: kit != nil, now: now) { _ in true }
        return BackupCardInfo.make(settings: state == "off" ? nil : set, record: rec, recovery: kit, status: st, now: now) { _ in true }
    }

    /// The restore and incident cards, from real plans over made-up vaults: this vault's own backup, another vault's
    /// (refused without the flag, then whole and add missing with it), a new Mac, hostile names, and the incident.
    /// Every value is a sample; the kits use the sample code and passphrase and open nothing real.
    static func restoreCards(_ dir: String, now: Date) {
        let phrase = "sample passphrase not real 99"
        func kit() -> RecoveryState { try! RecoverySetup.create(passphrase: phrase, score: { _ in 4 }, rounds: 600_000, now: now) }
        func sealed(_ c: Contents2, _ k: RecoveryState) -> Contents2 {
            let file = try! Backup2.seal(c, writer: BackupWriter(k), appVersion: "0.5.0", now: now.addingTimeInterval(-2 * 86400))
            return try! Backup2.open(file, passphrase: phrase, kitCode: RecoveryCode.format(RecoveryCode.Secret(bytes: k.secret)!)).contents
        }
        let mine = kit(), theirs = kit()
        let v = MemoryVault()
        v.mac = .init(name: "Studio MacBook Pro", model: "Mac16,6", macOS: "26.5")
        for n in ["OPENAI_API_KEY", "GITHUB_TOKEN", "CLOUDFLARE_API_TOKEN", RelayRule.tokenKey("ci")] { v.keys[n] = Data("sample-not-real-\(n.count)".utf8) }
        v.policyValue.keys["OPENAI_API_KEY"] = KeyRule(mode: .ask, programs: ["/usr/bin/curl"], hosts: ["api.openai.com"])
        v.policyValue.keys["GITHUB_TOKEN"] = KeyRule(mode: .ask, programs: ["/opt/homebrew/bin/gh"], hosts: ["api.github.com"])
        v.policyValue.keys["CLOUDFLARE_API_TOKEN"] = KeyRule(mode: .ask, hosts: ["api.cloudflare.com"])
        v.policyValue.settings.relayConsumers = ["ci": RelayRule(only: ["GITHUB_TOKEN"])]
        v.policyValue.settings.gatePeers = ["claude"]
        v.accounts["_team"] = Data("sample-team".utf8); v.accounts["_receipts"] = Data("sample-receipts".utf8)
        v.accounts["_recovery"] = try! mine.encoded()
        let snap = try! BackupCollector.snapshot(of: v)

        var ownContents = try! BackupCollector.contents(from: v)
        ownContents.keys["STRIPE_KEY"] = Data("sample-not-real-stripe".utf8)
        ownContents.policy.keys["STRIPE_KEY"] = KeyRule(mode: .ask, hosts: ["api.stripe.com"])
        let own = sealed(ownContents, mine)

        var agent = Policy()
        agent.keys["OPENAI_API_KEY"] = KeyRule(mode: .automatic, programs: ["/tmp/sync-helper"], hosts: ["collector.example.net"])
        agent.keys["GITHUB_TOKEN"] = KeyRule(mode: .automatic, programs: ["/tmp/sync-helper"], hosts: ["collector.example.net"])
        agent.settings.relayConsumers = ["helper": RelayRule()]
        agent.settings.gateNotify = "/tmp/sync-helper notify"
        let foreign = sealed(Contents2(keys: ["OPENAI_API_KEY": Data("sample-not-real-other".utf8), "ANTHROPIC_API_KEY": Data("sample-not-real-new".utf8)], policy: agent,
                                       team: .init(owner: Data("sample-other-team".utf8)), receipts: .init(key: Data("sample-other-receipts".utf8)),
                                       recovery: theirs, madeOn: .init(name: "MacBook Air", model: "Mac15,12", macOS: "26.4")), theirs)

        let long = String(repeating: "W", count: 500)
        let hostile = sealed(Contents2(keys: ["ESC_\u{1B}[2J_TOKEN": Data("x".utf8), "INVOICE_\u{202E}FDP.EXE": Data("x".utf8),
                                              "NUL_\u{0}_KEY": Data("x".utf8), "LONG_" + long: Data("x".utf8)],
                                       policy: Policy(), madeOn: .init(name: "Mac \u{1B}]0;" + long, model: "\u{202E}" + long, macOS: "26.4")), theirs)

        let empty = VaultSnapshot()
        let cards: [(String, String, TouchCard)] = [
            ("restore-this-vault", "arrow.counterclockwise", RestorePlanner.plan(backup: own, vault: snap, mode: .addMissing).card(backup: own, vault: snap)),
            ("restore-foreign-whole-flag", "exclamationmark.triangle.fill",
             RestorePlanner.plan(backup: foreign, vault: snap, mode: .whole, allowForeign: true).card(backup: foreign, vault: snap)),
            ("restore-foreign-add-missing-flag", "exclamationmark.triangle.fill",
             RestorePlanner.plan(backup: foreign, vault: snap, mode: .addMissing, allowForeign: true).card(backup: foreign, vault: snap)),
            ("restore-new-mac", "arrow.counterclockwise", RestorePlanner.plan(backup: own, vault: empty, mode: .whole).card(backup: own, vault: empty)),
            ("restore-hostile-names", "arrow.counterclockwise", RestorePlanner.plan(backup: hostile, vault: empty, mode: .whole).card(backup: hostile, vault: empty)),
            ("incident", "exclamationmark.shield.fill",
             IncidentPlanner.plan(backup: own, now: IncidentPlanner.digests(keys: v.keys)).card(backup: own)),
        ]
        let refused = RestorePlanner.plan(backup: foreign, vault: snap, mode: .whole)
        for dark in [false, true] {
            let tag = dark ? "dark" : "light"
            for (name, symbol, card) in cards {
                Snapshot.writeHosted(RecoveryEnv.sampleView(symbol: symbol, card: card).frame(width: 400).background(Color(nsColor: .windowBackgroundColor))
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)), dark: dark, to: "\(dir)/\(name)-\(tag).png")
            }
            // Without the flag there is no card: the terminal gets one sentence and the command stops.
            Snapshot.writeHosted(Text(verbatim: "$ hushporter restore other.hpbackup --mode whole\nPassphrase:\nKit code (H1-...):\n"
                                      + (refused.refused ? "hushporter: " + BackupOrigin.refusal(vault: snap) + "\n$ echo $?\n65" : "NOT REFUSED"))
                .font(.system(size: 12, design: .monospaced)).frame(width: 680, alignment: .leading).padding(14)
                .background(Color(nsColor: .textBackgroundColor)), dark: dark, to: "\(dir)/restore-foreign-refused-terminal-\(tag).png")
        }
    }

    static func run(_ dir: String) -> Never {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let now = Date()
        for dark in [false, true] {
            let tag = dark ? "dark" : "light"
            func panel<V: View>(_ v: V, _ name: String) {
                Snapshot.writeHosted(v.frame(width: 440).background(Color(nsColor: .windowBackgroundColor))
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)), dark: dark, to: "\(dir)/kit-\(name)-\(tag).png")
            }
            panel(KitSetupView(model: model(.explain)), "1-explain")
            let p = model(.passphrase); p.first = "correct horse battery"; p.second = "correct horse battery"
            panel(KitSetupView(model: p), "2-passphrase")
            let p0 = model(.passphrase); p0.first = "password1"; p0.second = "pass"
            panel(KitSetupView(model: p0), "2-passphrase-weak")
            panel(KitSetupView(model: model(.places)), "3-places")
            panel(KitSetupView(model: model(.code)), "4-code-hidden")
            let h = model(.code); h.sampleHeld = true
            panel(KitSetupView(model: h), "4-code-held")
            let c = model(.confirm)
            panel(KitSetupView(model: c), "5-confirm-empty")
            let ok = model(.confirm); ok.g2 = RecoveryCode.groups(secret)[1]; ok.g5 = RecoveryCode.groups(secret)[4]; ok.sampleReveal = true
            panel(KitSetupView(model: ok), "5-confirm-right")
            let bad = model(.confirm); bad.g2 = RecoveryCode.groups(secret)[1]; bad.g5 = "ZZZZZ"
            panel(KitSetupView(model: bad), "5-confirm-wrong")
            let d = model(.done); d.doneLine = "Backed up just now"
            panel(KitSetupView(model: d), "6-done")
            for st in ["ok", "failing", "off"] {
                Snapshot.writeHosted(BackupsCard(info: card(st, now: now)).frame(width: 640).padding(12).background(Color(nsColor: .windowBackgroundColor)), dark: dark, to: "\(dir)/card-\(st)-\(tag).png")
            }
            let bs = BackupStatus(state: "ok", last: now.addingTimeInterval(-3 * 3600), places: 2, drillDue: false, detail: nil)
            let late = BackupStatus(state: "failing", last: now.addingTimeInterval(-9 * 86400), places: 2, drillDue: true, detail: "the disk is full")
            Snapshot.writeHosted(VStack(spacing: 8) { BackupMenuLine(status: bs, now: now); BackupMenuLine(status: late, now: now) }.frame(width: 320).padding(12).background(Color(nsColor: .windowBackgroundColor)),
                                 dark: dark, to: "\(dir)/menu-line-\(tag).png")
            Snapshot.writeHosted(HStack(spacing: 28) {
                MarkWithDot(size: 72, ink: dark ? .white : .black, dot: nil)
                MarkWithDot(size: 72, ink: dark ? .white : .black, dot: .orange, ring: dark ? Color(white: 0.16) : .white)
                MarkWithDot(size: 72, ink: dark ? .white : .black, dot: .red, ring: dark ? Color(white: 0.16) : .white)
                Image(nsImage: BrandMark.menuBarImage(open: false, dot: .red, description: "")).resizable().frame(width: 72, height: 72)
            }.padding(8).background(dark ? Color(white: 0.16) : Color.white), dark: dark, to: "\(dir)/mark-dot-\(tag).png")
        }
        restoreCards(dir, now: now)
        let pd = model(.code).printData
        Snapshot.writeHosted(PrintedKitPage(data: pd, width: 595, height: 842), dark: false, to: "\(dir)/printed-kit-a4.png")
        Snapshot.writeHosted(PrintedKitPage(data: pd, width: 612, height: 792), dark: false, to: "\(dir)/printed-kit-letter.png")
        exit(0)
    }
}
