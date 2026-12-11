import Foundation
import Testing
@testable import VaultCore

/// Whose backup it is (vault ID and writer key against `_recovery`), what a foreign one may write, the card a restore
/// and an incident show, and the strings a file can put in front of a person. Every value is a made-up fixture.
struct ForeignBackupTests {
    typealias Fx = RecoveryFixture
    typealias Attack = ForeignBackupAttackTests

    static func kit(_ phrase: String = Fx.phrase, vaultID: VaultID? = nil) throws -> RecoveryState {
        try RecoverySetup.make(passphrase: phrase, score: Fx.strong, rounds: 1_000, now: Fx.when, secret: nil, vaultID: vaultID, bounds: Fx.cheap)
    }

    /// `contents` sealed by `kit` into a real file, then opened again with that kit's passphrase and code.
    static func through(_ contents: Contents2, _ kit: RecoveryState, phrase: String = Fx.phrase) throws -> Contents2 {
        let file = try Backup2.seal(contents, writer: BackupWriter(kit), appVersion: "fixture", now: Fx.when)
        return try Backup2.open(file, passphrase: phrase, kitCode: Fx.code(kit), bounds: Fx.cheap).contents
    }

    /// The agent's backup of the attack, opened with the agent's own passphrase and code.
    static func attackerBackup() throws -> Contents2 {
        let (file, code) = try Attack.attackerFile()
        return try Backup2.open(file, passphrase: Attack.attackerPhrase, kitCode: code, bounds: Fx.cheap).contents
    }

    // MARK: fix 1, whose backup it is

    @Test func thisVaultsOwnBackupRestoresAndNeverReplacesTheKitItHas() throws {
        let (v, kit) = try Attack.victim()
        var src = try BackupCollector.contents(from: v)
        src.keys["NEW_KEY"] = Data("fixture-new-value".utf8)
        let backup = try Self.through(src, kit)
        let snap = try BackupCollector.snapshot(of: v)
        #expect(BackupOrigin.of(backup.sealedBy, vault: snap) == .thisVault)
        let plan = RestorePlanner.plan(backup: backup, vault: snap, mode: .whole)
        #expect(!plan.refused && plan.origin == .thisVault)
        #expect(!plan.accountsToWrite.contains("_recovery"))
        _ = try RestoreRun.apply(plan: plan, backup: backup, sink: v, backupID: "OWN", fingerprint: { _ in nil })
        #expect(v.keys["NEW_KEY"] == Data("fixture-new-value".utf8))
        #expect(v.accounts["_recovery"].flatMap(RecoveryState.decode) == kit)
    }

    @Test func aVaultIDAloneDoesNotMakeABackupThisVaults() throws {
        let (v, kit) = try Attack.victim()
        // The agent copies this vault's ID (it is in every backup's file name) into a kit of its own.
        let forged = try Self.kit("fixture attacker passphrase", vaultID: kit.vaultID)
        let backup = try Self.through(try Self.attackerBackup(), forged, phrase: "fixture attacker passphrase")
        #expect(backup.sealedBy?.vaultID == kit.vaultID)
        let snap = try BackupCollector.snapshot(of: v)
        #expect(BackupOrigin.of(backup.sealedBy, vault: snap) == .foreign)
        for mode in [RestoreMode.whole, .addMissing] { #expect(RestorePlanner.plan(backup: backup, vault: snap, mode: mode).refused) }
    }

    @Test func aBackupFromBeforeAPassphraseChangeStillCountsAsThisVaults() throws {
        let (v, kit) = try Attack.victim()
        let before = try Self.through(try BackupCollector.contents(from: v), kit)
        let changed = try RecoverySetup.changePassphrase(of: kit, to: "fixture new passphrase", score: Fx.strong, rounds: 1_000, now: Fx.when, bounds: Fx.cheap)
        #expect(changed.vaultID == kit.vaultID && changed.writerPublicKey != kit.writerPublicKey)
        #expect(changed.earlierWriterKeys == [kit.writerPublicKey])
        v.accounts["_recovery"] = try changed.encoded()
        #expect(BackupOrigin.of(before.sealedBy, vault: try BackupCollector.snapshot(of: v)) == .thisVault)
        // A backup sealed after the change counts too.
        let after = try Self.through(try BackupCollector.contents(from: v), changed, phrase: "fixture new passphrase")
        #expect(BackupOrigin.of(after.sealedBy, vault: try BackupCollector.snapshot(of: v)) == .thisVault)
    }

    @Test func theWriterHistoryIsBoundedNewestFirst() throws {
        var st = try Self.kit()
        var used = [st.writerPublicKey]
        for i in 0..<(RecoveryState.writerHistory + 3) {
            st = try RecoverySetup.changePassphrase(of: st, to: "fixture passphrase \(i)", score: Fx.strong, rounds: 1_000, now: Fx.when, bounds: Fx.cheap)
            used.insert(st.writerPublicKey, at: 0)
        }
        #expect(st.earlierWriterKeys?.count == RecoveryState.writerHistory)
        #expect(st.writerKeys == Array(used.prefix(RecoveryState.writerHistory + 1)))
    }

    @Test func aRecoveryStateFromBeforeTheHistoryFieldStillReads() throws {
        let st = try Self.kit()
        // `_recovery` as 2d48ebc wrote it: the same JSON with no history field.
        var json = try #require(try JSONSerialization.jsonObject(with: st.encoded()) as? [String: Any])
        json["earlierWriterKeys"] = nil
        let old = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
        #expect(!String(decoding: old, as: UTF8.self).contains("earlierWriterKeys"))
        let read = try #require(RecoveryState.decode(old))
        #expect(read == st && read.earlierWriterKeys == nil && read.writerKeys == [st.writerPublicKey])
        let changed = try RecoverySetup.changePassphrase(of: read, to: "fixture new passphrase", score: Fx.strong, rounds: 1_000, now: Fx.when, bounds: Fx.cheap)
        #expect(changed.earlierWriterKeys == [st.writerPublicKey])
    }

    @Test func aNewMacWithNoKitAndNoKeysRestoresAnyBackupAsBefore() throws {
        let v = MemoryVault()
        let backup = try Self.attackerBackup()
        let snap = try BackupCollector.snapshot(of: v)
        #expect(BackupOrigin.of(backup.sealedBy, vault: snap) == .newVault)
        let plan = RestorePlanner.plan(backup: backup, vault: snap, mode: RestorePlanner.recommendedMode(for: snap))
        #expect(plan.mode == .whole && !plan.refused)
        _ = try RestoreRun.apply(plan: plan, backup: backup, sink: v, backupID: "NEW", fingerprint: { _ in nil })
        #expect(v.accounts["_recovery"].flatMap(RecoveryState.decode) == backup.recovery)
        #expect(v.policyValue.keys == backup.policy.keys)
    }

    @Test func aVaultWithKeysButNoKitCannotVouchForAnyBackup() throws {
        let v = MemoryVault()
        v.keys["MINE"] = Data("fixture-mine".utf8)
        let snap = try BackupCollector.snapshot(of: v)
        #expect(BackupOrigin.of(try Self.attackerBackup().sealedBy, vault: snap) == .foreign)
        #expect(BackupOrigin.refusal(vault: snap).contains("no recovery kit"))
        // A `_recovery` that does not read is a kit nobody can match, not "no kit".
        let w = try Attack.victim().vault
        w.accounts["_recovery"] = Data("not json".utf8)
        let broken = try BackupCollector.snapshot(of: w)
        #expect(broken.hasKit && broken.kit == nil)
        #expect(BackupOrigin.of(try Self.through(try BackupCollector.contents(from: w), try Self.kit()).sealedBy, vault: broken) == .foreign)
        // Contents that never came out of a file carry no seal, so they never count as this vault's.
        #expect(BackupOrigin.of(nil, vault: try BackupCollector.snapshot(of: try Attack.victim().vault)) == .foreign)
    }

    @Test func theRefusalIsOneSentenceAndWritesNothingInAnyMode() throws {
        let (v, _) = try Attack.victim()
        let snap = try BackupCollector.snapshot(of: v)
        let backup = try Self.attackerBackup()
        for mode in [RestoreMode.whole, .addMissing, .replaceChosen(keys: ["EXAMPLE_KEY"], items: [])] {
            let plan = RestorePlanner.plan(backup: backup, vault: snap, mode: mode)
            #expect(plan.refused && plan.keysToWrite.isEmpty && plan.itemsToWrite.isEmpty && plan.accountsToWrite.isEmpty, "\(mode)")
            #expect(throws: RestoreRun.Refused(description: BackupOrigin.refusal(vault: snap))) {
                try RestoreRun.apply(plan: plan, backup: backup, sink: v, backupID: "X", fingerprint: { _ in nil })
            }
        }
        let sentence = BackupOrigin.refusal(vault: snap)
        #expect(sentence.filter { $0 == "." }.count == 1 && sentence.contains("--from-another-vault") && !sentence.contains("\n"))
        #expect(v.written.isEmpty)
    }

    @Test func withTheFlagWholeReplacesEverythingAndTheOtherModesBringKeysAndLoginsOnly() throws {
        var foreign = try Self.attackerBackup()
        foreign.keys["AGENT_KEY"] = Data("fixture-agent-value".utf8)
        // Re-seal with the agent's kit, so the extra key is part of a real file.
        foreign = try Self.through(foreign, try #require(foreign.recovery), phrase: Attack.attackerPhrase)

        let (whole, _) = try Attack.victim()
        let wp = RestorePlanner.plan(backup: foreign, vault: try BackupCollector.snapshot(of: whole), mode: .whole, allowForeign: true)
        #expect(!wp.refused && wp.origin == .foreign)
        #expect(Set(wp.accountsToWrite).isSuperset(of: ["_policy", "_team", "_team_local", "_receipts", "_recovery"]))
        _ = try RestoreRun.apply(plan: wp, backup: foreign, sink: whole, backupID: "F", fingerprint: { _ in nil })
        #expect(whole.accounts["_recovery"].flatMap(RecoveryState.decode) == foreign.recovery)

        for mode in [RestoreMode.addMissing, .replaceChosen(keys: ["AGENT_KEY", "EXAMPLE_KEY"], items: [])] {
            let (v, kit) = try Attack.victim()
            let before = (policy: v.policyValue, accounts: v.accounts, honey: v.honeyValue)
            let p = RestorePlanner.plan(backup: foreign, vault: try BackupCollector.snapshot(of: v), mode: mode, allowForeign: true)
            #expect(p.keysToWrite == ["AGENT_KEY"] && p.accountsToWrite.isEmpty && !p.startsNewReceiptLog, "\(mode)")
            _ = try RestoreRun.apply(plan: p, backup: foreign, sink: v, backupID: "F", fingerprint: { _ in nil })
            #expect(v.keys["AGENT_KEY"] == Data("fixture-agent-value".utf8))
            #expect(v.policyValue == before.policy && v.accounts == before.accounts && v.honeyValue == before.honey, "\(mode)")
            #expect(v.accounts["_recovery"].flatMap(RecoveryState.decode) == kit)
        }
    }

    @Test func applyRefusesAPlanMadeForAnotherStateOfTheVault() throws {
        let v = MemoryVault()
        let backup = try Self.attackerBackup()
        let plan = RestorePlanner.plan(backup: backup, vault: try BackupCollector.snapshot(of: v), mode: .whole)
        #expect(plan.origin == .newVault)
        v.keys["ARRIVED_MEANWHILE"] = Data("fixture".utf8)   // between the card and the touch, the vault stopped being new
        #expect(throws: RestoreRun.Refused.self) { try RestoreRun.apply(plan: plan, backup: backup, sink: v, backupID: "X", fingerprint: { _ in nil }) }
        #expect(v.written.isEmpty)
    }

    @Test func incidentConfirmRefusesAForeignBackupAndWritesNothing() throws {
        let (v, _) = try Attack.victim()
        let backup = try Self.attackerBackup()
        let plan = IncidentPlanner.plan(backup: backup, now: [:])
        #expect(plan.rows.contains { $0.kind == .relayToken })
        #expect(throws: RestoreRun.Refused.self) {
            try IncidentRunner.run(plan: plan, backup: backup, vault: v, revoker: LinkOnlyRevoker(), confirm: true, randomToken: { Data(repeating: 1, count: 32) })
        }
        #expect(v.written.isEmpty)
        // The report alone changes nothing and is still allowed.
        _ = try IncidentRunner.run(plan: plan, backup: backup, vault: v, revoker: LinkOnlyRevoker(), confirm: false, randomToken: { Data() })
        #expect(v.written.isEmpty)
    }

    // MARK: fix 2, the card

    static func row(_ c: TouchCard, _ label: String) -> String? { c.rows.first { $0.label == label }?.value }

    @Test func theAttackCardSaysEverythingTheRestoreWouldWrite() throws {
        let (v, _) = try Attack.victim()
        var backup = try Self.attackerBackup()
        backup.policy.settings.gateNotify = "/tmp/fixture-agent-notify"
        let snap = try BackupCollector.snapshot(of: v)
        let card = RestorePlanner.plan(backup: backup, vault: snap, mode: .whole, allowForeign: true).card(backup: backup, vault: snap)
        #expect(card.title == "Restore another vault's backup?" && card.destructive)
        #expect(card.subtitle == "This vault's rules and recovery kit will be replaced by another vault's.")
        #expect(Self.row(card, "Vault") == "another vault")
        #expect(Self.row(card, "Made") == "\(RestoreDrill.displayDate(Fx.when)) on Test Mac (Mac0,0)")
        #expect(Self.row(card, "Keys") == "none" && Self.row(card, L("Items")) == "none")
        #expect(Self.row(card, "Rules that change") == "2: EXAMPLE_KEY, OTHER_KEY")
        let looser = try #require(Self.row(card, "Less strict"))
        #expect(looser.contains("EXAMPLE_KEY: automatic instead of ask, new hosts, new programs"))
        #expect(Self.row(card, "Relay consumers") == "agent (new)")
        #expect(Self.row(card, "Settings")?.contains("gate notify command") == true)
        #expect(Self.row(card, "Recovery kit") == "replaced by another vault's")
        #expect(Self.row(card, "Team signing key") == "replaced by another vault's")
        #expect(Self.row(card, "Trusted team") == "replaced by another vault's")
        #expect(Self.row(card, "Receipts key") == "replaced by another vault's; a new receipt log starts")
    }

    @Test func theCardComesFromThePlanNotFromWhatTheFileSaysAboutItself() throws {
        let (v, kit) = try Attack.victim()
        var src = try BackupCollector.contents(from: v)
        src.keys["NEW_KEY"] = Data("fixture-new".utf8)
        var backup = try Self.through(src, kit)
        let snap = try BackupCollector.snapshot(of: v)
        let card = RestorePlanner.plan(backup: backup, vault: snap, mode: .addMissing).card(backup: backup, vault: snap)
        backup.counts = .init(keys: 0, rules: 0, relayConsumers: 0, logins: 0, attachments: 0, decoys: 0)   // what the file claims
        #expect(RestorePlanner.plan(backup: backup, vault: snap, mode: .addMissing).card(backup: backup, vault: snap) == card)
        #expect(Self.row(card, "Keys") == "1: NEW_KEY" && Self.row(card, "Vault") == "this vault" && !card.destructive)
        #expect(Self.row(card, "Recovery kit") == nil)
    }

    @Test func aForeignAddMissingCardSaysOnlyKeysAndLoginsComeIn() throws {
        let (v, _) = try Attack.victim()
        let backup = try Self.attackerBackup()
        let snap = try BackupCollector.snapshot(of: v)
        let card = RestorePlanner.plan(backup: backup, vault: snap, mode: .addMissing, allowForeign: true).card(backup: backup, vault: snap)
        #expect(card.subtitle.hasPrefix("From another vault: only keys and items are added."))
        #expect(Self.row(card, "Rules that change") == nil && Self.row(card, "Relay consumers") == nil && Self.row(card, "Recovery kit") == nil)
    }

    @Test func namesOnTheCardAreMadeSafe() throws {
        var c = Contents2(keys: ["SAFE_\u{202E}EXE.TXT": Data("fixture".utf8)], policy: Policy(),
                          madeOn: .init(name: "Mac\u{200B}\u{1B}[31m", model: "Mac0,0", macOS: "26.0"))
        c = try Self.through(c, try Self.kit())
        let snap = VaultSnapshot()
        let card = RestorePlanner.plan(backup: c, vault: snap, mode: .whole).card(backup: c, vault: snap)
        let all = card.rows.map(\.value).joined()
        #expect(!all.unicodeScalars.contains { $0.value == 0x202E || $0.value == 0x200B || $0.value == 0x1B })
        #expect(all.contains("\u{241B}"))   // the escape is shown as its visible symbol
    }

    @Test func namesFromABackupAreSafeAndCutOnEveryRow() throws {
        let long = String(repeating: "L", count: 500)
        let hostile = ["ESC_\u{1B}[2J_KEY", "BIDI_\u{202E}TXT.EXE", "NUL_\u{0}_KEY", long] + (1...8).map { "EXTRA_\($0)_" + long }
        var keys: [String: Data] = [:]
        for n in hostile { keys[n] = Data("fixture".utf8) }
        var p = Policy()
        for n in hostile { p.keys[n] = KeyRule(mode: .automatic, hosts: ["h.example.test"]) }
        p.settings.relayConsumers = [long.lowercased(): RelayRule(), "esc\u{1B}name": RelayRule()]
        let item = Fx.item("Login \u{202E}" + long, id: "item-long", attachment: nil)
        var c = Contents2(keys: keys, policy: p, storeItems: [item], madeOn: .init(name: "Mac \u{0}\u{1B}" + long, model: "\u{202E}" + long, macOS: "26.0"))
        c = try Self.through(c, try Self.kit())
        let snap = VaultSnapshot()
        let card = RestorePlanner.plan(backup: c, vault: snap, mode: .whole).card(backup: c, vault: snap)
        for r in card.rows {
            #expect(!r.value.unicodeScalars.contains { [0x00, 0x1B, 0x202E].contains($0.value) }, "\(r.label)")
            #expect(r.value.count <= CardRow.maxValue, "\(r.label)")
            #expect(!r.value.contains(String(repeating: "L", count: CardText.maxName)), "\(r.label): a name longer than the cap")
        }
        let keysRow = try #require(Self.row(card, "Keys"))
        #expect(keysRow.hasPrefix("12: ") && keysRow.hasSuffix("and 8 more"))
        #expect(keysRow.contains("\u{2026}") && keysRow.contains("\u{241B}"))
        #expect(Self.row(card, "Made")?.contains("\u{2026}") == true && Self.row(card, "Made")?.contains("\u{2400}") == true && Self.row(card, L("Items"))?.contains("\u{2026}") == true)
        #expect(Self.row(card, "Rules and settings")?.hasPrefix("all from the backup: 12 rules") == true)
        // Into a vault that has a kit, the comparison rows name them too: relay consumers and loosened rules.
        let (v, _) = try Attack.victim()
        let vs = try BackupCollector.snapshot(of: v)
        let foreign = RestorePlanner.plan(backup: c, vault: vs, mode: .whole, allowForeign: true).card(backup: c, vault: vs)
        for r in foreign.rows {
            #expect(!r.value.unicodeScalars.contains { [0x00, 0x1B, 0x202E].contains($0.value) }, "\(r.label)")
            #expect(r.value.count <= CardRow.maxValue, "\(r.label)")
            #expect(!r.value.contains(String(repeating: "L", count: CardText.maxName)), "\(r.label): a name longer than the cap")
        }
        #expect(Self.row(foreign, "Relay consumers")?.contains("\u{241B}") == true)
        #expect(Self.row(foreign, "Less strict") != nil)
    }

    @Test func aForeignWholeRestoreIntoAVaultWithAKitIsRedAndSaysWhatThisVaultLoses() throws {
        let (v, _) = try Attack.victim()
        var b = try Self.attackerBackup()
        b.keys["EXAMPLE_KEY"] = Data("fixture-agent-value".utf8)
        b = try Self.through(b, try #require(b.recovery), phrase: Attack.attackerPhrase)
        let snap = try BackupCollector.snapshot(of: v)
        let card = RestorePlanner.plan(backup: b, vault: snap, mode: .whole, allowForeign: true).card(backup: b, vault: snap)
        #expect(card.destructive)
        #expect(Self.row(card, "You lose") == "1 key and 2 rules replaced or lost")
        // Only there: not for keys-and-logins modes, this vault's own backup, or a new Mac.
        #expect(Self.row(RestorePlanner.plan(backup: b, vault: snap, mode: .addMissing, allowForeign: true).card(backup: b, vault: snap), "You lose") == nil)
        #expect(Self.row(RestorePlanner.plan(backup: b, vault: VaultSnapshot(), mode: .whole).card(backup: b, vault: VaultSnapshot()), "You lose") == nil)
    }

    @Test func gateNotifyApproveAndPeersAreLessStrictWheneverTheyDiffer() throws {
        let (v, kit) = try Attack.victim()
        for edit in [{ (s: inout Policy.Settings) in s.gateNotify = "/tmp/fixture-notify" }, { $0.gateApproveBase = "https://approve.example.test" },
                     { $0.gatePeers = ["fixture-peer"] }, { $0.gatePeers = nil }] {
            var src = try BackupCollector.contents(from: v)
            edit(&src.policy.settings)
            let b = try Self.through(src, kit)
            let snap = try BackupCollector.snapshot(of: v)
            let card = RestorePlanner.plan(backup: b, vault: snap, mode: .whole).card(backup: b, vault: snap)
            let looser = try #require(Self.row(card, "Less strict"))
            #expect(looser.hasPrefix("gate "), "\(looser)")
            #expect(Self.row(card, "Settings")?.contains(looser.components(separatedBy: " changed").first!) == true)
        }
    }

    @Test func aFirstRestoreSaysRulesAndSettingsComeFromTheBackupInOneRow() throws {
        let (v, kit) = try Attack.victim()
        var src = try BackupCollector.contents(from: v)
        src.policy.settings.gatePeers = ["fixture-peer"]
        let b = try Self.through(src, kit)
        let card = RestorePlanner.plan(backup: b, vault: VaultSnapshot(), mode: .whole).card(backup: b, vault: VaultSnapshot())
        #expect(Self.row(card, "Vault") == L("first restore on this device"))
        let rules = b.policy.keys.count, relay = b.policy.settings.relayConsumers?.count ?? 0
        let one = try #require(Self.row(card, "Rules and settings"))
        #expect(one.hasPrefix("all from the backup: \(rules) rule"), "\(one)")
        #expect(relay == 0 || one.contains("\(relay) relay consumer"), "\(one)")
        for label in ["Rules that change", "Less strict", "Relay consumers", "Settings"] { #expect(Self.row(card, label) == nil, "\(label)") }
        // This vault's own backup still gets the full comparison.
        let snap = try BackupCollector.snapshot(of: v)
        let own = RestorePlanner.plan(backup: b, vault: snap, mode: .whole).card(backup: b, vault: snap)
        #expect(Self.row(own, "Rules and settings") == nil && Self.row(own, "Less strict") != nil)
    }

    @Test func theIncidentCardNamesTheTokensAndTheReceiptKey() throws {
        let (v, kit) = try Attack.victim()
        let backup = try Self.through(try BackupCollector.contents(from: v), kit)
        let card = IncidentPlanner.plan(backup: backup, now: [:]).card(backup: backup)
        #expect(Self.row(card, "New relay tokens") == "1: ci")
        #expect(Self.row(card, "Receipts key") == "replaced; a new receipt log starts")
        #expect(Self.row(card, "Made")?.contains("Test Mac") == true && card.destructive)
    }

    // MARK: fix 3, strings from a file

    static func headerFile(_ edit: (inout Backup2Header) -> Void) throws -> Data {
        var h = Backup2Header(format: Backup2.format, created: "2026-11-09T21:04:00Z", vaultID: "a1b2c3d4e5f60718", appVersion: "0.5.0",
                              kdf: KDFParams(rounds: 600_000, salt: Data(count: 16)), recipientKeyID: Data(count: 16), writerPublicKey: Data(count: 32),
                              tag: Data(count: 32), hpkeSuite: Backup2.suiteName, encapsulatedKey: Data(count: 32))
        edit(&h)
        let bytes = try Backup2.headerEncoder.encode(h)
        return Backup2.magic + Data(be32(bytes.count)) + bytes
    }

    @Test func peekListsOnlyAWellFormedHeader() throws {
        #expect(Backup2.peek(try Self.headerFile { _ in })?.vaultID == "a1b2c3d4e5f60718")
        #expect(Backup2.peek(try Self.headerFile { $0.vaultID = "A1B2C3D4E5F60718" })?.vaultID == "a1b2c3d4e5f60718")   // one spelling
        #expect(Backup2.peek(try Self.headerFile { $0.vaultID = "a1b2c3d4e5f6071\u{202E}" }) == nil)
        #expect(Backup2.peek(try Self.headerFile { $0.created = "yesterday\u{1B}[2J" }) == nil)
        #expect(Backup2.peek(try Self.headerFile { $0.created = "2026-11-09T21:04:00+01:00" }) == nil)
        #expect(Backup2.peek(try Self.headerFile { $0.appVersion = "0.5 run curl evil.test" }) == nil)
        #expect(Backup2.peek(try Self.headerFile { $0.appVersion = String(repeating: "9", count: 33) }) == nil)
        #expect(Backup2.peek(try Self.headerFile { $0.format = "hushporter-backup-9" }) == nil)
    }

    @Test func aSealedHeaderWithAStrangeVersionDoesNotOpen() throws {
        let st = try Self.kit()
        let file = try Backup2.seal(Fx.small(), writer: BackupWriter(st), appVersion: "1.0\u{202E}", now: Fx.when)
        #expect(throws: Backup2.Failure.damaged("header fields")) { try Backup2.open(file, passphrase: Fx.phrase, kitCode: Fx.code(st), bounds: Fx.cheap) }
    }

    @Test func messagesNeverRepeatWhatTheFileSaid() {
        let planted = "fixture\u{202E}planted"
        #expect(!RecoveryKeys.Failure.unsupportedKDF(planted).description.contains("fixture"))
        #expect(!Backup2.Failure.unsupported(RecoveryKeys.Failure.unsupportedKDF(planted).description).description.contains("fixture"))
        #expect(RestoreDrill.displayDate("not a date \u{1B}[31m") == "an unknown date")
        #expect(RestoreDrill.displayDate("2026-11-09T21:04:00Z") != "an unknown date")
    }

    // MARK: fix 4, what asks for Touch ID

    @Test func turningBackupsOffOrTakingAPlaceAwayAsksForTouchID() {
        var two = BackupSettings()
        two.places = [.init(path: "/Volumes/Disk/hp"), .init(path: "/Users/someone/Cloud/hp")]
        var change = two
        change.off = true
        #expect(BackupSettings.lowersProtection(from: two, to: change))                 // backup off
        var one = two; one.places.removeLast()
        #expect(BackupSettings.lowersProtection(from: two, to: one))                    // a place removed
        var none = one; none.places = []
        #expect(BackupSettings.lowersProtection(from: one, to: none))                   // the last place removed
        // Raising protection, or the cadence and the drill, does not ask.
        #expect(!BackupSettings.lowersProtection(from: change, to: two))                // backup on
        #expect(!BackupSettings.lowersProtection(from: one, to: two))                   // a place added
        #expect(!BackupSettings.lowersProtection(from: nil, to: two))                   // first places
        var daily = two; daily.cadence = .daily
        #expect(!BackupSettings.lowersProtection(from: two, to: daily))
        var noDrill = two; noDrill.drillDays = nil
        #expect(!BackupSettings.lowersProtection(from: two, to: noDrill))
        // Swapping a place for another still takes one away.
        var swapped = two; swapped.places[1] = .init(path: "/Users/someone/Other/hp")
        #expect(BackupSettings.lowersProtection(from: two, to: swapped))
    }
}
