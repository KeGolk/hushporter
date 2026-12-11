import CryptoKit
import Foundation
import Testing
@testable import VaultCore

func teamPolicy() -> Policy {
    var p = Policy()
    var gh = KeyRule(mode: .automatic, programs: ["/opt/homebrew/bin/gh"], hosts: ["api.github.com"], note: "read only")
    gh.pins = ["/opt/homebrew/bin/gh": "cdhash"]
    p.keys["GITHUB_TOKEN"] = gh
    p.keys["_policy_internal"] = KeyRule()
    return p
}

@Test func exportSharesRulesNeverProgramsOrInternalKeys() throws {
    let t = Team.export(teamPolicy(), team: "kegolk")
    #expect(Array(t.rules.keys) == ["GITHUB_TOKEN"])
    let json = String(decoding: try Team.encode(t), as: UTF8.self)
    #expect(!json.contains("/opt/homebrew/bin/gh") && !json.contains("cdhash") && json.contains("api.github.com"))
}

@Test func aSignedExportVerifiesAndAnyChangedByteDoesNot() throws {
    let k = Curve25519.Signing.PrivateKey()
    let data = try Team.encode(Team.export(teamPolicy(), team: "kegolk"))
    let sig = try Team.sign(data, key: k)
    #expect(Team.verify(data, signature: sig, publicKey: k.publicKey.rawRepresentation))
    var tampered = data; tampered[tampered.count / 2] ^= 1
    #expect(!Team.verify(tampered, signature: sig, publicKey: k.publicKey.rawRepresentation))
    #expect(!Team.verify(data, signature: sig, publicKey: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation))
}

@Test func narrowingAppliesAndWideningIsMarked() {
    let local = teamPolicy()
    var team = Team.export(local, team: "kegolk")
    team.rules["GITHUB_TOKEN"]!.mode = .ask                                  // narrows
    var (merged, changes) = Team.merge(local, team)
    #expect(changes.count == 1 && !changes[0].widens && merged.keys["GITHUB_TOKEN"]!.mode == .ask)
    #expect(merged.keys["GITHUB_TOKEN"]!.programs == ["/opt/homebrew/bin/gh"])   // this Mac's binding stays
    team.rules["GITHUB_TOKEN"]!.hosts = ["api.github.com", "evil.test"]         // widens
    (merged, changes) = Team.merge(local, team)
    #expect(changes[0].widens && changes[0].what.contains("adds hosts evil.test"))
    team.rules["NEW_KEY"] = Team.SharedRule(mode: .ask, hosts: ["x.test"], note: "", gate: nil, login: nil, envAllow: nil)
    (_, changes) = Team.merge(local, team)
    #expect(changes.first { $0.key == "NEW_KEY" }?.widens == true)
    var g = GateRule(); g.approve = true
    var narrow = Team.export(local, team: "k"); narrow.rules["GITHUB_TOKEN"]!.gate = g
    var withGate = local; withGate.keys["GITHUB_TOKEN"]!.gate = GateRule()
    (_, changes) = Team.merge(withGate, narrow)
    #expect(changes.count == 1 && !changes[0].widens)                          // turning approval on only narrows
    #expect(Team.merge(local, Team.export(local, team: "k")).1.isEmpty)         // same rules: nothing to do
}
