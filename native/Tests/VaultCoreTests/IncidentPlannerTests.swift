import Foundation
import Testing
@testable import VaultCore

/// Recovery spec section 5.2 and 6.1, "Incident planner": rows in the order of the table, decoys kept, relay tokens new.
struct IncidentPlannerTests {
    typealias Fx = RecoveryFixture
    static func d(_ s: String) -> Data { Data(s.utf8) }

    static func rule(_ hosts: [String] = [], methods: [String]? = nil, note: String = "", edit: (inout KeyRule) -> Void = { _ in }) -> KeyRule {
        var r = KeyRule(mode: .ask, programs: [], hosts: hosts, note: note)
        if let methods { r.gate = GateRule(); r.gate?.methods = methods }
        edit(&r)
        return r
    }

    /// A backup that has one of everything section 5.2 lists.
    static func backup() throws -> Contents2 {
        var p = Policy()
        p.keys = [
            "HUSHPORTER_RELAY_CI": rule(), "HUSHPORTER_RELAY_EDGE": rule(),
            "CF_PARENT": rule(["api.cloudflare.com"]) { $0.gate = GateRule(); $0.gate?.processor = "cloudflare_child" },
            "GH_APP": rule(["api.github.com"]) { $0.gate = GateRule(); $0.gate?.processor = "github_app" },
            "SSH_CA": rule(note: "SSH certificate authority; public key in /somewhere/SSH_CA.ca.pub"),
            "PG_PASS": rule(["db.example.com"]) { $0.gate = GateRule(); $0.gate?.pgTempRole = "app_role" },
            "WRITE_KEY": rule(["api.write.example"]),
            "READ_KEY": rule(["api.read.example"], methods: ["GET", "HEAD"]),
            "NOHOST_KEY": rule(),
            "STRIPE_KEY": rule(["api.stripe.com"]),
            "OPENAI_API_KEY": rule(["api.openai.com"]),
            "GITHUB_TOKEN": rule(["api.github.com"]),
            "AWS_KEY": rule(["sts.us-east-1.amazonaws.com"]),
            "SITE_LOGIN": rule { $0.login = LoginRule(site: "https://shop.example.co.uk", username: "someone") },
        ]
        p.settings.relayConsumers = ["ci": RelayRule(dpop: "thumb-ci"), "edge": RelayRule()]
        var keys: [String: Data] = [:]
        for k in p.keys.keys { keys[k] = d("fixture-value-of-\(k)") }
        keys["UNRULED_KEY"] = d("fixture-value-of-UNRULED_KEY")
        let withPassword = Fx.item("Example", id: "item-1", secret: "fixture-login-password", attachment: nil)
        var noPassword = Fx.item("Notes only", id: "item-2", attachment: nil)
        if let f = noPassword.field(.password) { noPassword.fields.removeAll { $0.id == f.id } }
        return Contents2(keys: keys, policy: p, storeItems: [withPassword, noPassword],
                         honey: [Honey.Entry(name: "decoy-1", file: "f", hashes: ["h"], planted: Fx.when)],
                         team: .init(owner: d("owner-key"), local: nil), receipts: .init(key: d("receipt-key"), head: nil),
                         madeOn: Fx.madeOn())
    }

    static func nowSame(_ b: Contents2) -> [String: Data] {
        IncidentPlanner.digests(keys: b.keys, accounts: ["_receipts": b.receipts!.key, "_team": b.team!.owner!], items: b.storeItems)
    }

    static let expectedOrder = [
        "relay:ci", "relay:edge", "receipts", "team", "minted:CF_PARENT", "minted:GH_APP", "sshca:SSH_CA", "pgrole:PG_PASS",
        "key:AWS_KEY", "key:GITHUB_TOKEN", "key:STRIPE_KEY", "key:OPENAI_API_KEY", "key:WRITE_KEY", "key:READ_KEY", "key:NOHOST_KEY", "key:UNRULED_KEY",
        "login:SITE_LOGIN", "login:item:item-1", "decoys",
    ]

    @Test func rowsComeInTheOrderOfTheSpecTable() throws {
        let plan = IncidentPlanner.plan(backup: try Self.backup(), now: Self.nowSame(try Self.backup()))
        #expect(plan.rows.map(\.id) == Self.expectedOrder)
    }

    @Test func theRowTextSnapshot() throws {
        let plan = IncidentPlanner.plan(backup: try Self.backup(), now: Self.nowSame(try Self.backup())) { "https://\($0)/change-password" }
        let text = plan.rows.map { r in
            "\(r.id) | \(r.automation.rawValue) | \(r.title) | \(r.detail)" + (r.link.map { " | \($0)" } ?? "")
        }.joined(separator: "\n")
        #expect(text == """
        relay:ci | yes | Relay token for ci | Make a new token, then give it to ci. Its DPoP key stays; it lives on the consumer.
        relay:edge | yes | Relay token for edge | Make a new token, then give it to edge.
        receipts | yes | Receipt key | Make a new receipt key and start a new log that names the old head. Receipts the old key signed after the loss date are not trusted.
        team | yes | Team signing key | Make a new team key and sign the policy again. Members see a new fingerprint and must run team join again.
        minted:CF_PARENT | partly | Cloudflare parent token: CF_PARENT | Roll the token in the Cloudflare dashboard, then store the new value here with Touch ID. | https://dash.cloudflare.com/profile/api-tokens
        minted:GH_APP | partly | GitHub App key: GH_APP | Open the app's settings, generate a new key, store it here with Touch ID, then delete the old one. | https://github.com/settings/apps
        sshca:SSH_CA | partly | SSH CA: SSH_CA | Make a new CA with ssh-ca new, then remove the old CA from TrustedUserCAKeys on your servers.
        pgrole:PG_PASS | no | Postgres parent role password: PG_PASS | Rotate the parent role's password on the server, then store the new value here.
        key:AWS_KEY | no | AWS_KEY (sts.us-east-1.amazonaws.com) | Open the provider's key page, rotate the key, then store the new value here. | https://console.aws.amazon.com/iam/home#/security_credentials
        key:GITHUB_TOKEN | no | GITHUB_TOKEN (api.github.com) | Open the provider's key page, rotate the key, then store the new value here. | https://github.com/settings/tokens
        key:STRIPE_KEY | no | STRIPE_KEY (api.stripe.com) | Open the provider's key page, rotate the key, then store the new value here. | https://dashboard.stripe.com/apikeys
        key:OPENAI_API_KEY | no | OPENAI_API_KEY (api.openai.com) | Open the provider's key page, rotate the key, then store the new value here. | https://platform.openai.com/api-keys
        key:WRITE_KEY | no | WRITE_KEY (api.write.example) | Rotate this key at its provider, then store the new value here.
        key:READ_KEY | no | READ_KEY (api.read.example) | Rotate this key at its provider, then store the new value here.
        key:NOHOST_KEY | no | NOHOST_KEY (any host) | Rotate this key at its provider, then store the new value here.
        key:UNRULED_KEY | no | UNRULED_KEY (any host) | Rotate this key at its provider, then store the new value here.
        login:SITE_LOGIN | no | Login: SITE_LOGIN (example.co.uk) | Change the password on the site, then store the new value here. | https://example.co.uk/change-password
        login:item:item-1 | no | Login: Example (example.com) | Change the password on the site, then update the login here. | https://example.com/change-password
        decoys | notApplicable | Decoys (1) | Kept as they are. A decoy used after the loss date means someone has the vault.
        """)
    }

    @Test func relayTokensAreNewAndConsumersAreListed() throws {
        let plan = IncidentPlanner.plan(backup: try Self.backup(), now: Self.nowSame(try Self.backup()))
        let relay = plan.rows.filter { $0.kind == .relayToken }
        #expect(relay.map(\.key) == ["HUSHPORTER_RELAY_CI", "HUSHPORTER_RELAY_EDGE"])
        #expect(relay.allSatisfy { $0.automation == .yes && !$0.done })
        // A token key that no consumer names is still a row.
        var b = try Self.backup()
        b.keys["HUSHPORTER_RELAY_ORPHAN"] = Self.d("fixture-orphan")
        #expect(IncidentPlanner.plan(backup: b, now: [:]).rows.contains { $0.id == "relay:ORPHAN" })
    }

    @Test func decoysAreKeptAndNotCounted() throws {
        let plan = IncidentPlanner.plan(backup: try Self.backup(), now: [:])
        let decoys = try #require(plan.rows.last)
        #expect(decoys.kind == .decoys && decoys.automation == .notApplicable && decoys.key == nil && !decoys.done)
        #expect(decoys.detail.contains("Kept as they are"))
        #expect(plan.total == plan.rows.count - 1)
        var b = try Self.backup()
        b.honey = []
        #expect(!IncidentPlanner.plan(backup: b, now: [:]).rows.contains { $0.kind == .decoys })
    }

    @Test func aRowTicksWhenTheVaultValueDiffersFromTheBackups() throws {
        let b = try Self.backup()
        var keys = b.keys
        keys["HUSHPORTER_RELAY_CI"] = Self.d("a new token value")
        keys["AWS_KEY"] = Self.d("a new aws value")
        var items = b.storeItems
        let f = items[0].field(.password)!
        items[0].set(f.id, Self.d("a new login password"))
        let now = IncidentPlanner.digests(keys: keys, accounts: ["_receipts": Self.d("new receipt key"), "_team": b.team!.owner!], items: items)
        let plan = IncidentPlanner.plan(backup: b, now: now)
        let done = Set(plan.rows.filter(\.done).map(\.id))
        #expect(done == ["relay:ci", "key:AWS_KEY", "receipts", "login:item:item-1"])
        #expect(plan.done == 4 && plan.total == Self.expectedOrder.count - 1)
        #expect(plan.progress == "Incident: 4 of 18 done")
    }

    @Test func nothingIsDoneWhenTheVaultIsUnchangedOrTheValueIsGone() throws {
        let b = try Self.backup()
        #expect(IncidentPlanner.plan(backup: b, now: Self.nowSame(b)).done == 0)
        // A key that is not in the vault now is not "rotated": only a different value counts.
        #expect(IncidentPlanner.plan(backup: b, now: [:]).done == 0)
    }

    @Test func aPersonCanTickARowByHand() throws {
        let b = try Self.backup()
        let plan = IncidentPlanner.plan(backup: b, now: Self.nowSame(b), ticked: ["sshca:SSH_CA", "pgrole:PG_PASS", "no-such-row"])
        #expect(Set(plan.rows.filter(\.done).map(\.id)) == ["sshca:SSH_CA", "pgrole:PG_PASS"])
        #expect(plan.progress == "Incident: 2 of 18 done")
    }

    @Test func rotateBadgesNameTheKeysStillOpen() throws {
        let b = try Self.backup()
        let all = IncidentPlanner.plan(backup: b, now: [:]).rotateBadges
        #expect(all.contains("HUSHPORTER_RELAY_CI") && all.contains("AWS_KEY") && all.contains("PG_PASS") && all.contains("SITE_LOGIN"))
        #expect(!all.contains("item-1") && !all.contains("_receipts"))
        let after = IncidentPlanner.plan(backup: b, now: [:], ticked: ["key:AWS_KEY"]).rotateBadges
        #expect(!after.contains("AWS_KEY") && after.count == all.count - 1)
    }

    @Test func theChecklistHoldsTitlesOnly() throws {
        let b = try Self.backup()
        let plan = IncidentPlanner.plan(backup: b, now: [:], ticked: ["receipts"])
        let lines = plan.checklist().split(separator: "\n").map(String.init)
        #expect(lines.count == plan.total)
        #expect(lines.contains("[x] Receipt key") && lines.contains("[ ] Relay token for ci"))
        #expect(!lines.contains { $0.contains("Decoys") })
        // Nothing a vault holds: no value, in a title, a detail, a link or the checklist.
        let everything = plan.checklist() + plan.rows.map { "\($0.title)\($0.detail)\($0.link ?? "")" }.joined()
        for v in b.keys.values.map({ String(decoding: $0, as: UTF8.self) }) + ["fixture-login-password", "owner-key", "receipt-key"] {
            #expect(!everything.contains(v), "\(v)")
        }
    }

    @Test func aBackupWithoutAFeatureHasNoRowForIt() throws {
        var b = try Self.backup()
        b.team = nil; b.receipts = nil; b.honey = []; b.storeItems = []
        b.policy.settings.relayConsumers = nil
        b.keys = b.keys.filter { !$0.key.hasPrefix("HUSHPORTER_RELAY_") }
        let kinds = Set(IncidentPlanner.plan(backup: b, now: [:]).rows.map(\.kind))
        #expect(!kinds.contains(.team) && !kinds.contains(.receiptKey) && !kinds.contains(.decoys) && !kinds.contains(.relayToken))
        #expect(IncidentPlanner.plan(backup: Contents2(keys: [:], policy: Policy(), madeOn: Fx.madeOn()), now: [:]).rows.isEmpty)
        #expect(IncidentPlanner.plan(backup: Contents2(keys: [:], policy: Policy(), madeOn: Fx.madeOn()), now: [:]).progress == "Incident: 0 of 0 done")
    }

    @Test func apiKeysAreOrderedByReach() {
        func t(_ hosts: [String], _ methods: [String]? = nil) -> Int { RotatePages.tier(hosts: hosts, methods: methods).tier }
        #expect(t(["sts.amazonaws.com"]) == 0 && t(["management.azure.com"]) == 0 && t(["api.github.com"]) == 0)
        #expect(t(["api.example.com"]) == 1 && t(["api.example.com"], ["POST"]) == 1 && t(["api.example.com"], ["GET", "DELETE"]) == 1)
        #expect(t(["api.example.com"], ["get", "head"]) == 2 && t([]) == 3)
        #expect(t(["api.example.com"], ["GET", "OPTIONS"]) == 1 && t(["api.example.com"], ["options"]) == 1)
        // Written order inside the cloud tier: AWS, GitHub, Cloudflare, Stripe.
        let order = ["a.amazonaws.com", "api.github.com", "api.cloudflare.com", "api.stripe.com"].map { RotatePages.tier(hosts: [$0], methods: nil).order }
        #expect(order == order.sorted() && Set(order).count == 4)
        // A host that merely ends in the name is not the provider.
        #expect(RotatePages.link(forHosts: ["notgithub.com"]) == nil && RotatePages.link(forHosts: ["github.com.evil.example"]) == nil)
        #expect(RotatePages.link(forHosts: ["gist.github.com"]) == "https://github.com/settings/tokens")
    }

    @Test func aKeyIsPlacedInOneSectionOnly() throws {
        let plan = IncidentPlanner.plan(backup: try Self.backup(), now: [:])
        let ids = plan.rows.map(\.id)
        #expect(Set(ids).count == ids.count)
        let keys = plan.rows.compactMap(\.key)
        #expect(Set(keys).count == keys.count)
        // The minted parent is not also listed as an API key, the CA not as a key, the Postgres parent not as a key.
        for k in ["CF_PARENT", "GH_APP", "SSH_CA", "PG_PASS", "SITE_LOGIN"] { #expect(!ids.contains("key:\(k)")) }
    }
}
