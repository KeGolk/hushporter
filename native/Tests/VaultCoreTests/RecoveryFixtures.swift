import CryptoKit
import Foundation
@testable import VaultCore

/// Made-up data for the recovery tests. No value here is real; every secret is random or obviously fake.
enum RecoveryFixture {
    static let cheap = 1_000...10_000_000
    static let strong: @Sendable (String) -> Int = { _ in 4 }
    static let phrase = "correct horse battery"
    static let when = Date(timeIntervalSince1970: 1_700_000_000)

    /// A recovery state made with few rounds, so a test does not spend a second on each derivation.
    static func state(phrase: String = phrase, rounds: Int = 1_000) throws -> RecoveryState {
        try RecoverySetup.make(passphrase: phrase, score: strong, rounds: rounds, now: when, secret: nil, vaultID: nil, bounds: cheap)
    }

    static func code(_ s: RecoveryState) -> String { RecoveryCode.format(RecoveryCode.Secret(bytes: s.secret)!) }

    static func madeOn() -> Contents2.MadeOn { .init(name: "Test Mac", model: "Mac0,0", macOS: "26.0") }

    static func policy() -> Policy {
        var p = Policy()
        var r = KeyRule(mode: .ask, programs: ["/usr/bin/curl", "/opt/homebrew/bin/gh"], hosts: ["api.example.com"], note: "fixture rule")
        r.pins = ["/usr/bin/curl": "cdhash:AABBCC"]
        r.item = ItemLink(item: "item-1", field: "f-1")
        r.envAllow = ["EXAMPLE_BASE_URL"]
        var g = GateRule(); g.header = "Authorization"; g.format = "Bearer {value}"; g.methods = ["GET"]
        r.gate = g
        r.login = LoginRule(site: "https://example.com", username: "someone")
        r.subcommands = ["gh": [["api"]]]
        r.added = when; r.lastUsed = when; r.rotated = when
        p.keys["EXAMPLE_KEY"] = r
        p.keys["OTHER_KEY"] = KeyRule(mode: .automatic, programs: [], hosts: ["other.example.org"])
        p.keys[RelayRule.tokenKey("ci")] = KeyRule(mode: .ask)
        p.settings.relayConsumers = ["ci": RelayRule(only: ["EXAMPLE_KEY"], except: ["OTHER_KEY"], hosts: ["api.example.com"], dpop: "thumbprint-fixture")]
        p.settings.gatePeers = ["claude"]
        p.settings.bitwardenPins = ["/opt/homebrew/bin/bw": "cdhash:112233"]
        p.settings.mcpPins = ["/opt/mcp/server": McpToolPin(hash: "h", tools: ["a", "b"], at: when)]
        p.settings.gateIntercept = true
        p.fingerprints = ["/usr/bin/curl": PinCache(stamp: FileStamp(dev: 1, ino: 2, size: 3, mtime: 4, ctime: 5), fingerprint: "cdhash:AABBCC", slices: ["s"])]
        return p
    }

    /// A login item with an older and a current value in the field, and one attachment.
    static func item(_ title: String = "Example login", id: String = "item-a", secret: String = "fixture-value-1", attachment: String? = "notes.txt") -> VaultItem {
        var i = VaultItem(id: id, type: .login, title: title, urls: ["https://example.com/login"], now: when)
        // Field ids are random in a new item; fix them, so two items made alike are equal.
        i.fields = i.fields.enumerated().map { var f = $1; f.id = "f\($0)-\(id)"; return f }
        if let f = i.field(.password) { i.set(f.id, Data("older-fixture-value".utf8), now: when); i.set(f.id, Data(secret.utf8), now: when) }
        if let a = attachment { i.attachments = [AttachmentRef(id: "att-\(id)", name: a, size: 5, mediaType: "text/plain")] }
        i.tags = ["tag"]; i.source = ItemSource(app: "fixture", kind: "test", importedAt: when)
        return i
    }

    /// Every field of `Contents2` set.
    static func full(recovery: RecoveryState? = nil) throws -> Contents2 {
        let it = item()
        return Contents2(
            keys: ["EXAMPLE_KEY": Data("fixture-key-value-1".utf8), "OTHER_KEY": Data("fixture-key-value-2".utf8),
                   RelayRule.tokenKey("ci"): Data("fixture-relay-token".utf8)],
            policy: policy(), storeItems: [it],
            attachments: [.init(item: it.id, id: it.attachments[0].id, data: Data("hello".utf8))],
            honey: [Honey.Entry(name: "aws:prod-admin", file: "~/.aws/credentials", hashes: ["aa", "bb"], planted: when)],
            team: .init(owner: Data("team-owner-key".utf8), local: Data("team-local".utf8)),
            receipts: .init(key: Data("receipt-key".utf8), head: Data("{\"count\":3}".utf8)),
            recovery: try recovery ?? state(),
            auditArchive: Data("{\"kind\":\"rule\"}\n".utf8),
            madeOn: madeOn())
    }

    /// A small one, so a test can change every byte of the file it makes.
    static func small() -> Contents2 {
        Contents2(keys: ["SMALL_KEY": Data("fixture-small-value".utf8)], policy: Policy(), madeOn: madeOn())
    }
}
