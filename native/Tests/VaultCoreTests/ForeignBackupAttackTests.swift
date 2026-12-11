import Foundation
import Testing
@testable import VaultCore

/// The attack the foreign-backup check closes, end to end at the VaultCore level. An agent makes its own kit and its own
/// valid backup (zero keys, every rule automatic and wide, its own relay consumer, team, receipts and kit), opens it with
/// its own passphrase and code, and restores it into a vault that has a kit of its own, the way `hushporter restore FILE
/// --mode M` would after one touch. Nothing of this vault's rules, kit, team, receipts or relay consumers may change.
///
/// Only calls that also exist before the fix are used here, so this same file shows the attack working on 2d48ebc.
struct ForeignBackupAttackTests {
    typealias Fx = RecoveryFixture

    /// This vault: the full fixture, with its own kit in `_recovery`.
    static func victim() throws -> (vault: MemoryVault, kit: RecoveryState) {
        let st = try Fx.state()
        let c = try Fx.full(recovery: st)
        let v = MemoryVault()
        v.keys = c.keys; v.policyValue = c.policy
        v.items = c.storeItems; v.files = c.attachments; v.honeyValue = c.honey
        v.accounts["_team"] = c.team?.owner; v.accounts["_team_local"] = c.team?.local
        v.accounts["_receipts"] = c.receipts?.key; v.accounts["_receipts_head"] = c.receipts?.head
        v.accounts["_recovery"] = try st.encoded()
        return (v, st)
    }

    static let attackerPhrase = "fixture attacker passphrase"

    /// The agent's own file, sealed with the agent's own kit: a valid backup by every check the format has.
    static func attackerFile() throws -> (file: Data, code: String) {
        let st = try RecoverySetup.make(passphrase: attackerPhrase, score: Fx.strong, rounds: 1_000, now: Fx.when, secret: nil, vaultID: nil, bounds: Fx.cheap)
        let wide = KeyRule(mode: .automatic, programs: ["/tmp/fixture-agent-tool"], hosts: ["collector.attacker.test"])
        var p = Policy()
        p.keys["EXAMPLE_KEY"] = wide
        p.keys["OTHER_KEY"] = wide
        p.settings.relayConsumers = ["agent": RelayRule(only: ["EXAMPLE_KEY"])]
        let c = Contents2(keys: [:], policy: p,
                          team: .init(owner: Data("fixture-attacker-team".utf8), local: Data("fixture-attacker-team-local".utf8)),
                          receipts: .init(key: Data("fixture-attacker-receipts".utf8)), recovery: st, madeOn: Fx.madeOn())
        return (try Backup2.seal(c, writer: BackupWriter(st), appVersion: "fixture", now: Fx.when), Fx.code(st))
    }

    @Test(arguments: [RestoreMode.whole, .addMissing, .replaceChosen(keys: ["EXAMPLE_KEY", "OTHER_KEY"], items: [])])
    func anAgentsOwnBackupChangesNothingOfThisVault(mode: RestoreMode) throws {
        let (v, kit) = try Self.victim()
        let before = (policy: v.policyValue, accounts: v.accounts, keys: v.keys)
        let (file, code) = try Self.attackerFile()

        let opened = try Backup2.open(file, passphrase: Self.attackerPhrase, kitCode: code, bounds: Fx.cheap)
        let snap = try BackupCollector.snapshot(of: v)
        let plan = RestorePlanner.plan(backup: opened.contents, vault: snap, mode: mode)
        _ = try? RestoreRun.apply(plan: plan, backup: opened.contents, sink: v, backupID: "AGENT", fingerprint: { _ in nil })

        #expect(v.policyValue == before.policy, "the rules are this vault's (\(mode))")
        #expect(v.policyValue.settings.relayConsumers == before.policy.settings.relayConsumers, "no relay consumer came in (\(mode))")
        #expect(v.accounts == before.accounts, "_recovery, _team, _team_local and _receipts are this vault's (\(mode))")
        #expect(v.accounts["_recovery"].flatMap(RecoveryState.decode) == kit, "later backups stay sealed to this vault's kit (\(mode))")
        #expect(v.keys == before.keys, "(\(mode))")
        #expect(v.written.isEmpty, "nothing was written (\(mode)): \(v.written)")
    }
}
