import CryptoKit
import Foundation
import VaultCore

/// N4: `team init DIR NAME`, `team export`, `team join DIR`, `team pull`, `team status`. DIR is a folder every Mac
/// can read (a git checkout, iCloud Drive). It holds team.json (name and public key), policy.json and policy.sig.
/// The trusted key is kept on each Mac, so whoever can write DIR cannot make a Mac accept their rules.
@MainActor
enum TeamCommand {
    struct Local: Codable { var dir: String; var team: String; var publicKey: String; var owner: Bool }
    static var localFile: URL { Audit.dir.appendingPathComponent("team.json") }
    static let keyName = "_team"
    static let usage = "usage: hushporter team init DIR NAME | export | join DIR | pull | status"

    static func run(_ a: [String]) -> Never {
        switch a.first {
        case "init" where a.count == 3: initTeam(dir: (a[1] as NSString).expandingTildeInPath, name: a[2])
        case "export" where a.count == 1: export()
        case "join" where a.count == 2: join((a[1] as NSString).expandingTildeInPath)
        case "pull" where a.count == 1: pull()
        case "status" where a.count == 1:
            guard let l = local() else { print("not in a team"); exit(0) }
            print("team \(l.team) (\(l.owner ? "this Mac signs" : "member")), key \(Team.fingerprint(Data(base64Encoded: l.publicKey) ?? Data())), folder \(l.dir)")
            exit(0)
        default: fail(usage, code: 64)
        }
    }

    /// Every team change goes through our panel. The debug build alone can skip it for the VM test (N4), which runs
    /// with no one at the screen; the installed build always asks.
    static func approve(symbol: String, title: String, subtitle: String, rows: [(String, String)], action: String, reason: String) -> Bool {
        #if DEBUG
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEAM_TEST_APPROVE"] == "yes" { return true }
        #endif
        return ConfirmFlow.present(symbol: symbol, title: title, subtitle: subtitle, rows: rows, action: action, reason: reason)
    }

    /// The team this Mac joined and the key it trusts, in a keychain item only this build writes. In the state folder
    /// (0.4.51) anything running as the user could point it at its own folder and key, and the approval panel would
    /// then name the team. A team.json left from 0.4.51 is not read: join again.
    static let localAccount = "_team_local"

    static func local() -> Local? {
        #if DEBUG
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"] != nil {
            return (try? Data(contentsOf: localFile)).flatMap { try? JSONDecoder().decode(Local.self, from: $0) }
        }
        #endif
        return Keychain.read(localAccount).flatMap { try? JSONDecoder().decode(Local.self, from: $0) }
    }

    static func saveLocal(_ l: Local) {
        let e = JSONEncoder(); e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let d = try? e.encode(l) else { fail("cannot encode the team record") }
        #if DEBUG
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"] != nil {
            guard FileManager.default.createFile(atPath: localFile.path, contents: d, attributes: [.posixPermissions: 0o600]) else { fail("cannot write \(localFile.path)") }
            return
        }
        #endif
        do { try Keychain.write(localAccount, d, label: "hushporter: team") } catch { fail("cannot save the team record: \(error)") }
    }

    static func initTeam(dir: String, name: String) -> Never {
        guard name.range(of: "^[A-Za-z0-9._-]{1,40}$", options: .regularExpression) != nil else { fail("bad team name", code: 64) }
        guard local() == nil else { fail("this Mac is already in a team (hushporter team status)", code: 65) }
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        guard approve(symbol: "person.2.fill", title: "Start the team \(name)?",
                                  subtitle: "This Mac signs the team's rules. Its signing key goes into your vault; keys themselves are never shared.",
                                  rows: [("Team", name), ("Folder", dir)], action: "Start with Touch ID", reason: "start the team \(name)") else { fail("cancelled", code: 77) }
        let k = Curve25519.Signing.PrivateKey()
        do { try Store.put(keyName, k.rawRepresentation.base64EncodedString()) } catch { fail("\(error)") }
        let pub = k.publicKey.rawRepresentation.base64EncodedString()
        let team = ["team": name, "publicKey": pub]
        guard let d = try? JSONSerialization.data(withJSONObject: team, options: [.prettyPrinted, .sortedKeys]),
              FileManager.default.createFile(atPath: (dir as NSString).appendingPathComponent("team.json"), contents: d) else { fail("cannot write team.json in \(dir)") }
        saveLocal(Local(dir: dir, team: name, publicKey: pub, owner: true))
        Audit.log(.init(kind: "rule", key: "team", outcome: "allowed", reason: "team init \(name)"))
        print("team \(name) started, key \(Team.fingerprint(k.publicKey.rawRepresentation)). Share the folder, then on each Mac: hushporter team join \(dir)")
        export()
    }

    static func export() -> Never {
        guard let l = local(), l.owner, let raw = Store.value(keyName).flatMap({ Data(base64Encoded: $0) }),
              let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else { fail("only the Mac that started the team can export its rules", code: 65) }
        let data: Data, sig: Data
        do { data = try Team.encode(Team.export(Store.policy(), team: l.team)); sig = try Team.sign(data, key: k) } catch { fail("\(error)") }
        let p = (l.dir as NSString).appendingPathComponent("policy.json"), s = (l.dir as NSString).appendingPathComponent("policy.sig")
        guard FileManager.default.createFile(atPath: p, contents: data), FileManager.default.createFile(atPath: s, contents: Data(sig.base64EncodedString().utf8)) else {
            fail("cannot write into \(l.dir)")
        }
        let n = (try? Team.decode(data).rules.count) ?? 0
        Audit.log(.init(kind: "rule", key: "team", outcome: "allowed", reason: "team export \(n) rules"))
        print("exported \(n) rules to \(p), signed. Other Macs: hushporter team pull")
        exit(0)
    }

    static func join(_ dir: String) -> Never {
        guard local() == nil else { fail("this Mac is already in a team (hushporter team status)", code: 65) }
        guard let d = FileManager.default.contents(atPath: (dir as NSString).appendingPathComponent("team.json")),
              let j = try? JSONSerialization.jsonObject(with: d) as? [String: String], let name = j["team"], let pub = j["publicKey"],
              let raw = Data(base64Encoded: pub), raw.count == 32 else { fail("no team.json in \(dir)", code: 65) }
        let fp = Team.fingerprint(raw)
        guard approve(symbol: "person.2.fill", title: "Join the team \(name)?",
                                  subtitle: "Check that the key below matches `hushporter team status` on the Mac that started the team. Rules that widen a key will still ask you first.",
                                  rows: [("Team", name), ("Key", fp), ("Folder", dir)], action: "Join with Touch ID", reason: "join the team \(name)") else { fail("cancelled", code: 77) }
        saveLocal(Local(dir: dir, team: name, publicKey: pub, owner: false))
        Audit.log(.init(kind: "rule", key: "team", outcome: "allowed", reason: "team join \(name) \(fp)"))
        print("joined \(name) (key \(fp)). Run: hushporter team pull")
        exit(0)
    }

    static func pull() -> Never {
        guard let l = local(), let pub = Data(base64Encoded: l.publicKey) else { fail("not in a team; run hushporter team join DIR", code: 65) }
        let p = (l.dir as NSString).appendingPathComponent("policy.json"), s = (l.dir as NSString).appendingPathComponent("policy.sig")
        guard let data = FileManager.default.contents(atPath: p), let sigText = FileManager.default.contents(atPath: s),
              let sig = Data(base64Encoded: String(decoding: sigText, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)) else {
            fail("no signed rules in \(l.dir) yet", code: 65)
        }
        // The key this Mac trusted at join, never the one in the folder: whoever can write the folder cannot sign.
        guard Team.verify(data, signature: sig, publicKey: pub), let team = try? Team.decode(data), team.team == l.team else {
            Audit.log(.init(kind: "rule", key: "team", outcome: "denied", reason: "team pull: signature does not match the trusted key"))
            fail("refused: \(p) is not signed by the team key this Mac trusts", code: 77)
        }
        let (merged, changes) = Team.merge(Store.policy(), team)
        guard !changes.isEmpty else { print("up to date with \(l.team) (rules exported \(team.exportedAt))"); exit(0) }
        let wide = changes.filter(\.widens)
        if !wide.isEmpty {
            let rows = wide.prefix(8).map { ($0.key, $0.what) }
            guard approve(symbol: "person.2.fill", title: "Apply \(wide.count) team rule\(wide.count == 1 ? "" : "s") that give keys more reach?",
                                      subtitle: "Signed by \(l.team). Narrowing rules apply either way only if you approve these too; cancel keeps this Mac as it is.",
                                      rows: Array(rows), action: "Apply with Touch ID", reason: "apply \(l.team)'s rules") else { fail("cancelled; nothing changed", code: 77) }
        }
        do { try Store.save(merged) } catch { fail("\(error)") }
        for c in changes { print("\(c.key): \(c.what)\(c.widens ? " (approved)" : "")") }
        let missing = team.rules.keys.filter { Store.value($0) == nil }.sorted()
        if !missing.isEmpty { print("no value on this Mac yet for: \(missing.joined(separator: ", ")). Add each with: hushporter add NAME") }
        Audit.log(.init(kind: "rule", key: "team", outcome: "allowed", reason: "team pull \(changes.count) changes, \(wide.count) widening"))
        exit(0)
    }
}
