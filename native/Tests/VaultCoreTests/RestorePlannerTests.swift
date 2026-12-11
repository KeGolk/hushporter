import Foundation
import Testing
@testable import VaultCore

/// Recovery spec section 6.1: "Restore planner" and "Re-pin report". Plain data in, a plan out; nothing is read or written.
struct RestorePlannerTests {
    typealias Fx = RecoveryFixture
    static func d(_ s: String) -> Data { Data(s.utf8) }
    static func at(_ n: Double) -> Date { Fx.when.addingTimeInterval(n) }
    /// This vault's kit. `backup()` is sealed by it and `fullVault()` holds it, so the planner sees this vault's own backup.
    static let kit = try! Fx.state()
    static let seal = BackupSeal(vaultID: kit.vaultID, writerPublicKey: kit.writerPublicKey, created: Fx.when)

    static func rule(rotated: Double, hosts: [String] = ["api.example.com"]) -> KeyRule {
        var r = KeyRule(mode: .ask, programs: [], hosts: hosts)
        r.added = at(-1000); r.rotated = at(rotated)
        return r
    }

    /// The backup: one key only there, one same, one that is newer there, one that is older there.
    static func backup() throws -> Contents2 {
        var p = Policy()
        p.keys = ["ONLY_BACKUP": rule(rotated: 0), "SAME": rule(rotated: 0), "DIFF_NEWER": rule(rotated: 100), "DIFF_OLDER": rule(rotated: 0, hosts: ["backup.example.com"])]
        p.settings.relayConsumers = ["ci": RelayRule(only: ["SAME"], dpop: "thumb-ci")]
        p.settings.mcpPins = ["/opt/mcp/a": McpToolPin(hash: "h", tools: ["t"], at: Fx.when)]
        p.settings.unlockHours = 2
        var shared = Fx.item("Shared", id: "item-same"), changedInBackup = Fx.item("Changed", id: "item-diff", secret: "fixture-backup-value")
        shared.changed = at(0); changedInBackup.changed = at(500)
        let onlyThere = Fx.item("Only in backup", id: "item-new")
        var c = Contents2(
            keys: ["ONLY_BACKUP": d("b1"), "SAME": d("s"), "DIFF_NEWER": d("bn"), "DIFF_OLDER": d("bo")], policy: p,
            storeItems: [onlyThere, shared, changedInBackup],
            attachments: [.init(item: "item-new", id: "att-item-new", data: d("a1")), .init(item: "item-same", id: "att-item-same", data: d("a2")),
                          .init(item: "item-diff", id: "att-item-diff", data: d("a3"))],
            honey: [Honey.Entry(name: "decoy-1", file: "f", hashes: ["h1"], planted: Fx.when), Honey.Entry(name: "decoy-2", file: "f", hashes: ["h2"], planted: Fx.when)],
            team: .init(owner: d("owner"), local: d("local")), receipts: .init(key: d("rk"), head: d("head-7")), recovery: kit,
            auditArchive: d("log"), madeOn: Fx.madeOn())
        c.sealedBy = seal
        return c
    }

    /// A vault that already holds some of it, with its own newer edits and a key the backup lacks.
    static func fullVault() -> VaultSnapshot {
        var p = Policy()
        p.keys = ["SAME": rule(rotated: 0), "DIFF_NEWER": rule(rotated: 0), "DIFF_OLDER": rule(rotated: 100), "ONLY_HERE": rule(rotated: 0)]
        p.settings.relayConsumers = ["mine": RelayRule(only: ["ONLY_HERE"])]
        p.settings.unlockHours = 8
        p.fingerprints = ["/usr/bin/curl": PinCache(stamp: FileStamp(dev: 1, ino: 2, size: 3, mtime: 4, ctime: 5), fingerprint: "cdhash:HERE", slices: [])]
        var shared = Fx.item("Shared", id: "item-same"), olderHere = Fx.item("Changed", id: "item-diff", secret: "fixture-here-value")
        shared.changed = at(0); olderHere.changed = at(100)
        return VaultSnapshot(keys: ["SAME": d("s"), "DIFF_NEWER": d("vn"), "DIFF_OLDER": d("vo"), "ONLY_HERE": d("h")], policy: p,
                             storeItems: [shared, olderHere, Fx.item("Only here", id: "item-here")],
                             honey: [Honey.Entry(name: "decoy-2", file: "f", hashes: ["h2"], planted: Fx.when), Honey.Entry(name: "decoy-3", file: "f", hashes: ["h3"], planted: Fx.when)],
                             accounts: ["_recovery"], kit: KitIdentity(kit))
    }

    static func line(_ plan: RestorePlan, _ name: String) -> RestorePlan.KeyLine { plan.keys.first { $0.name == name }! }

    // MARK: modes

    @Test func theRecommendedModeFollowsWhatTheVaultHolds() {
        #expect(RestorePlanner.recommendedMode(for: VaultSnapshot()) == .whole)
        #expect(RestorePlanner.recommendedMode(for: Self.fullVault()) == .addMissing)
        #expect(RestorePlanner.recommendedMode(for: VaultSnapshot(storeItems: [Fx.item()])) == .addMissing)
    }

    @Test func aKeyNamedLikeAVaultAccountIsNeverRestored() throws {
        var b = try Self.backup()
        for reserved in ["_session", "_audit", "_store_root", "_policy"] { b.keys[reserved] = Self.d("planted") }
        for mode in [RestoreMode.whole, .addMissing] {
            let plan = RestorePlanner.plan(backup: b, vault: VaultSnapshot(), mode: mode)
            #expect(!plan.keysToWrite.contains { $0.hasPrefix("_") }, "\(mode)")
            #expect(plan.keysToWrite.contains("ONLY_BACKUP"), "control: an ordinary key is still written")
        }
    }

    @Test func wholeIntoAnEmptyVaultWritesEverythingTheTableBacksUp() throws {
        let b = try Self.backup()
        let plan = RestorePlanner.plan(backup: b, vault: VaultSnapshot(), mode: .whole)
        #expect(plan.keysToWrite == ["DIFF_NEWER", "DIFF_OLDER", "ONLY_BACKUP", "SAME"])
        #expect(plan.keys.allSatisfy { $0.state == .onlyInBackup })
        #expect(plan.policyAfter == b.policy)
        #expect(plan.itemsToWrite == ["item-diff", "item-new", "item-same"])
        #expect(plan.attachmentsToWrite.count == 3)
        #expect(plan.honeyAfter == b.honey)
        #expect(Set(plan.accountsToWrite) == ["_policy", "_honey", "_team", "_team_local", "_receipts", "_recovery"])
        #expect(plan.startsNewReceiptLog && plan.oldReceiptsHead == Self.d("head-7"))
        #expect(plan.counts == .init(keys: 4, rules: 4, relayConsumers: 1, logins: 3, attachments: 3, decoys: 2))
        #expect(plan.auditLines(backupID: "A1B2") == [
            "restored 4 keys from backup A1B2", "restored 4 rules from backup A1B2", "restored 1 relay consumer from backup A1B2",
            "restored 3 items from backup A1B2", "restored 3 attachments from backup A1B2", "restored 2 decoys from backup A1B2"])
    }

    @Test func wholeIntoAFullVaultTakesTheBackupAndNeverDeletes() throws {
        let b = try Self.backup()
        let v = Self.fullVault()
        let plan = RestorePlanner.plan(backup: b, vault: v, mode: .whole)
        #expect(Set(plan.keysToWrite) == ["ONLY_BACKUP", "DIFF_NEWER", "DIFF_OLDER"])   // SAME is already equal
        #expect(!plan.keysToWrite.contains("ONLY_HERE"))
        #expect(plan.policyAfter.keys["ONLY_HERE"] == v.policy.keys["ONLY_HERE"])        // a rule only here stays
        #expect(plan.policyAfter.keys["DIFF_OLDER"] == b.policy.keys["DIFF_OLDER"])      // the backup's rule wins
        #expect(plan.policyAfter.settings.unlockHours == 2)                              // settings come from the backup
        #expect(Set((plan.policyAfter.settings.relayConsumers ?? [:]).keys) == ["ci", "mine"])
        #expect(plan.policyAfter.settings.mcpPins?["/opt/mcp/a"] != nil)
        #expect(Set(plan.itemsToWrite) == ["item-new", "item-diff"])                     // item-same is equal, item-here is kept
        #expect(plan.honeyAfter.map(\.name).sorted() == ["decoy-1", "decoy-2", "decoy-3"])
    }

    @Test func fingerprintsAreNeverRestored() throws {
        var b = try Self.backup()
        // A backup is built without them; a file from elsewhere might carry some. They still do not come across.
        b.policy.fingerprints = ["/usr/bin/curl": PinCache(stamp: FileStamp(dev: 9, ino: 9, size: 9, mtime: 9, ctime: 9), fingerprint: "cdhash:BACKUP", slices: [])]
        for mode in [RestoreMode.whole, .addMissing, .replaceChosen(keys: ["DIFF_OLDER"], items: [])] {
            let v = Self.fullVault()
            let onVault = RestorePlanner.plan(backup: b, vault: v, mode: mode)
            #expect(onVault.policyAfter.fingerprints == v.policy.fingerprints && v.policy.fingerprints != nil, "\(mode)")
            #expect(RestorePlanner.plan(backup: b, vault: VaultSnapshot(), mode: mode).policyAfter.fingerprints == nil, "\(mode)")
        }
        #expect(try Self.backup().policy.fingerprints == nil)   // Contents2.init drops them in the first place
    }

    @Test func addMissingAddsOnlyWhatIsOnlyInTheBackup() throws {
        let b = try Self.backup()
        let v = Self.fullVault()
        let plan = RestorePlanner.plan(backup: b, vault: v, mode: .addMissing)
        #expect(plan.keysToWrite == ["ONLY_BACKUP"])
        #expect(plan.itemsToWrite == ["item-new"] && plan.attachmentsToWrite == [AttachmentKey(item: "item-new", id: "att-item-new")])
        #expect(plan.policyAfter.keys["DIFF_OLDER"] == v.policy.keys["DIFF_OLDER"] && plan.policyAfter.keys["SAME"] == v.policy.keys["SAME"])
        #expect(plan.policyAfter.keys["ONLY_BACKUP"] == b.policy.keys["ONLY_BACKUP"])
        #expect(plan.policyAfter.settings.unlockHours == 8)                               // settings untouched
        #expect(Set((plan.policyAfter.settings.relayConsumers ?? [:]).keys) == ["ci", "mine"])
        #expect(plan.policyAfter.settings.relayConsumers?["mine"] == v.policy.settings.relayConsumers?["mine"])
        #expect(plan.honeyAfter.map(\.name).sorted() == ["decoy-1", "decoy-2", "decoy-3"])
        #expect(plan.honeyAfter.first { $0.name == "decoy-2" } == v.honey.first { $0.name == "decoy-2" })
        #expect(plan.counts == .init(keys: 1, rules: 1, relayConsumers: 1, logins: 1, attachments: 1, decoys: 1))
    }

    @Test func addMissingSkipsTheAccountsThisVaultAlreadyHolds() throws {
        let b = try Self.backup()
        var v = Self.fullVault()
        v.accounts = ["_team", "_receipts", "_recovery"]
        let plan = RestorePlanner.plan(backup: b, vault: v, mode: .addMissing)
        #expect(Set(plan.accountsToWrite) == ["_policy", "_honey", "_team_local"])
        #expect(!plan.startsNewReceiptLog && plan.oldReceiptsHead == nil)
        // A vault with nothing else of the kind takes them. Its own backup never replaces the kit it has.
        v.accounts = ["_recovery"]
        #expect(Set(RestorePlanner.plan(backup: b, vault: v, mode: .addMissing).accountsToWrite) == ["_policy", "_honey", "_team", "_team_local", "_receipts"])
    }

    @Test func addMissingOnAVaultThatHasEverythingChangesNothing() throws {
        let b = try Self.backup()
        let whole = RestorePlanner.plan(backup: b, vault: VaultSnapshot(), mode: .whole)
        var v = VaultSnapshot(keys: b.keys, policy: b.policy, storeItems: b.storeItems, honey: b.honey,
                              accounts: ["_policy", "_honey", "_team", "_team_local", "_receipts", "_recovery"], kit: KitIdentity(Self.kit))
        v.policy.fingerprints = nil
        let plan = RestorePlanner.plan(backup: b, vault: v, mode: .addMissing)
        #expect(plan.keysToWrite.isEmpty && plan.itemsToWrite.isEmpty && plan.attachmentsToWrite.isEmpty && plan.accountsToWrite.isEmpty)
        #expect(plan.counts == .init() && plan.auditLines(backupID: "X").isEmpty)
        #expect(!whole.keysToWrite.isEmpty)
    }

    @Test func replaceChosenTouchesOnlyTheTickedKeysAndLogins() throws {
        let b = try Self.backup()
        let v = Self.fullVault()
        let plan = RestorePlanner.plan(backup: b, vault: v, mode: .replaceChosen(keys: ["DIFF_OLDER", "SAME", "NOT_IN_BACKUP"], items: ["item-diff"]))
        #expect(plan.keysToWrite == ["DIFF_OLDER"])   // SAME is equal; the third is not in the backup
        #expect(plan.itemsToWrite == ["item-diff"] && plan.attachmentsToWrite == [AttachmentKey(item: "item-diff", id: "att-item-diff")])
        #expect(plan.policyAfter.keys["DIFF_OLDER"] == b.policy.keys["DIFF_OLDER"])
        #expect(plan.policyAfter.keys["DIFF_NEWER"] == v.policy.keys["DIFF_NEWER"] && plan.policyAfter.keys["ONLY_BACKUP"] == nil)
        #expect(plan.policyAfter.settings == v.policy.settings)
        #expect(plan.honeyAfter == v.honey && plan.accountsToWrite == ["_policy"])
        #expect(!plan.startsNewReceiptLog)
    }

    @Test func replaceChosenWithNothingTickedChangesNothing() throws {
        let v = Self.fullVault()
        let plan = RestorePlanner.plan(backup: try Self.backup(), vault: v, mode: .replaceChosen(keys: [], items: []))
        #expect(plan.keysToWrite.isEmpty && plan.itemsToWrite.isEmpty && plan.accountsToWrite.isEmpty)
        var same = v.policy
        same.unreadable = false
        #expect(plan.policyAfter == same)
    }

    @Test func aChosenKeyThatIsOnlyInTheBackupIsAdded() throws {
        let plan = RestorePlanner.plan(backup: try Self.backup(), vault: Self.fullVault(), mode: .replaceChosen(keys: ["ONLY_BACKUP"], items: ["item-new"]))
        #expect(plan.keysToWrite == ["ONLY_BACKUP"] && plan.itemsToWrite == ["item-new"])
    }

    // MARK: what is never written

    @Test func noModeEverWritesAnAccountTheTableDoesNotBackUp() throws {
        let b = try Self.backup()
        let modes: [RestoreMode] = [.whole, .addMissing, .replaceChosen(keys: Set(b.keys.keys), items: Set(b.storeItems.map(\.id)))]
        let never = ["_audit", "_session", "_store_root", "_store_counter", "_backup_state", "_incident", "_receipts_head"]
        for vault in [VaultSnapshot(), Self.fullVault()] {
            for mode in modes {
                let plan = RestorePlanner.plan(backup: b, vault: vault, mode: mode)
                for a in plan.accountsToWrite {
                    #expect(VaultItems.isBackedUp(a) == true, "\(a)")
                    #expect(!never.contains(a), "\(a) in \(mode)")
                }
                #expect(plan.accountsToWrite.allSatisfy { $0.hasPrefix("_") })
            }
        }
        // The audit archive travels as a file; the plan has nowhere to put the chain key.
        #expect(!Mirror(reflecting: RestorePlanner.plan(backup: b, vault: VaultSnapshot(), mode: .whole)).children.contains { $0.label == "auditArchive" })
        #expect(RestorePlan.auditStartLine(backupID: "A1B2") == "restored from backup A1B2")
    }

    @Test func aRestoredPolicyIsNeverTheUnreadableStandIn() throws {
        var v = Self.fullVault()
        v.policy.unreadable = true
        for mode in [RestoreMode.whole, .addMissing] {
            #expect(RestorePlanner.plan(backup: try Self.backup(), vault: v, mode: mode).policyAfter.unreadable == false)
        }
    }

    // MARK: the summary lines

    @Test func eachKeyHasOneOfTheFourStates() throws {
        let plan = RestorePlanner.plan(backup: try Self.backup(), vault: Self.fullVault(), mode: .addMissing)
        #expect(Self.line(plan, "ONLY_BACKUP").state == .onlyInBackup)
        #expect(Self.line(plan, "SAME").state == .same)
        #expect(Self.line(plan, "ONLY_HERE").state == .onlyHere)
        #expect(Self.line(plan, "DIFF_NEWER").state == .different(backupIsNewer: true))
        #expect(Self.line(plan, "DIFF_OLDER").state == .different(backupIsNewer: false))
        #expect(plan.keys.map(\.name) == plan.keys.map(\.name).sorted())
        // Equal dates, or a missing rule, do not say which is newer.
        var b = try Self.backup()
        b.policy.keys["DIFF_NEWER"] = nil
        #expect(Self.line(RestorePlanner.plan(backup: b, vault: Self.fullVault(), mode: .whole), "DIFF_NEWER").state == .different(backupIsNewer: nil))
    }

    @Test func aRuleThatDiffersIsFlaggedButLastUsedAloneIsNot() throws {
        var b = try Self.backup()
        var v = Self.fullVault()
        #expect(Self.line(RestorePlanner.plan(backup: b, vault: v, mode: .addMissing), "SAME").ruleDiffers == false)
        v.policy.keys["SAME"]?.lastUsed = Self.at(5_000)
        #expect(Self.line(RestorePlanner.plan(backup: b, vault: v, mode: .addMissing), "SAME").ruleDiffers == false)
        b.policy.keys["SAME"]?.hosts = ["elsewhere.example.com"]
        #expect(Self.line(RestorePlanner.plan(backup: b, vault: v, mode: .addMissing), "SAME").ruleDiffers == true)
        #expect(Self.line(RestorePlanner.plan(backup: b, vault: v, mode: .addMissing), "SAME").writes == false)
    }

    @Test func eachLoginHasAStateAndTheNewerSideIsNamed() throws {
        let plan = RestorePlanner.plan(backup: try Self.backup(), vault: Self.fullVault(), mode: .whole)
        let states = Dictionary(uniqueKeysWithValues: plan.items.map { ($0.id, $0.state) })
        #expect(states == ["item-new": .onlyInBackup, "item-same": .same, "item-diff": .different(backupIsNewer: true), "item-here": .onlyHere])
        #expect(plan.items.first { $0.id == "item-new" }?.title == "Only in backup")
        var older = try Self.backup()
        older.storeItems[2].changed = Self.at(-50)
        #expect(RestorePlanner.plan(backup: older, vault: Self.fullVault(), mode: .whole).items.first { $0.id == "item-diff" }?.state == .different(backupIsNewer: false))
    }

    @Test func theReportCarriesNoValueAtAll() throws {
        let plan = RestorePlanner.plan(backup: try Self.backup(), vault: Self.fullVault(), mode: .whole)
        let text = String(reflecting: plan.keys) + String(reflecting: plan.items) + plan.auditLines(backupID: "X").joined()
        #expect(!text.contains("fixture-backup-value") && !text.contains("fixture-here-value"))
    }
}

/// Recovery spec section 5.1, step 5, and 6.1 "Re-pin report".
struct RepinTests {
    static func policy() -> Policy {
        var p = Policy()
        var a = KeyRule(mode: .ask, programs: ["/bin/same", "/bin/changed"])
        a.pins = ["/bin/same": "cdhash:1", "/bin/changed": "cdhash:old"]
        var b = KeyRule(mode: .ask, programs: ["/opt/gone/tool", "/bin/unpinned", "/bin/same"])
        b.pins = ["/opt/gone/tool": "cdhash:9", "/bin/same": "cdhash:1"]
        p.keys = ["B_KEY": b, "A_KEY": a, "NO_PROGRAMS": KeyRule()]
        return p
    }

    @Test func sameChangedMissingAndUnpinned() {
        let installed = ["/bin/same": "cdhash:1", "/bin/changed": "cdhash:new", "/bin/unpinned": "cdhash:7"]
        let lines = Repin.report(Self.policy()) { installed[$0] }
        #expect(lines == [
            .init(key: "A_KEY", program: "/bin/changed", status: .changed), .init(key: "A_KEY", program: "/bin/same", status: .same),
            .init(key: "B_KEY", program: "/bin/same", status: .same), .init(key: "B_KEY", program: "/bin/unpinned", status: .unpinned),
            .init(key: "B_KEY", program: "/opt/gone/tool", status: .missing)])
    }

    @Test func aMissingProgramIsMissingEvenWhenPinned() {
        let lines = Repin.report(Self.policy()) { _ in nil }
        #expect(lines.count == 5 && lines.allSatisfy { $0.status == .missing })
    }

    @Test func theCopyListHasProgramNamesOnlyOnceEach() {
        var p = Self.policy()
        p.keys["C_KEY"] = KeyRule(mode: .ask, programs: ["/other/place/tool", "/opt/gone/tool"])
        let lines = Repin.report(p) { _ in nil }
        #expect(Repin.missingNames(lines) == ["changed", "same", "tool", "unpinned"])
        #expect(Repin.missingNames(Repin.report(p) { _ in "x" }).isEmpty)
        #expect(!Repin.missingNames(lines).contains { $0.contains("/") })
    }

    @Test func aPolicyWithoutBindingsReportsNothing() {
        #expect(Repin.report(Policy()) { _ in "x" }.isEmpty)
    }
}
