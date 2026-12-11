import CryptoKit
import Foundation

/// Where a provider lets you rotate a key. Seeds the later S41 map. The addresses are written down, not fetched, and
/// were not checked over the network when this was written.
public enum RotatePages {
    struct Page { let suffixes: [String]; let url: String; let cloud: Bool }

    /// Cloud providers and the services whose keys reach furthest come first; the list order is the rotation order.
    static let pages: [Page] = [
        Page(suffixes: ["amazonaws.com", "aws.amazon.com"], url: "https://console.aws.amazon.com/iam/home#/security_credentials", cloud: true),
        Page(suffixes: ["github.com"], url: "https://github.com/settings/tokens", cloud: true),
        Page(suffixes: ["cloudflare.com"], url: "https://dash.cloudflare.com/profile/api-tokens", cloud: true),
        Page(suffixes: ["stripe.com"], url: "https://dashboard.stripe.com/apikeys", cloud: true),
        Page(suffixes: ["googleapis.com"], url: "https://console.cloud.google.com/apis/credentials", cloud: true),
        Page(suffixes: ["digitalocean.com"], url: "https://cloud.digitalocean.com/account/api/tokens", cloud: true),
        Page(suffixes: ["vercel.com"], url: "https://vercel.com/account/tokens", cloud: true),
        Page(suffixes: ["fly.io"], url: "https://fly.io/user/personal_access_tokens", cloud: true),
        Page(suffixes: ["supabase.com", "supabase.co"], url: "https://supabase.com/dashboard/account/tokens", cloud: true),
        Page(suffixes: ["openai.com"], url: "https://platform.openai.com/api-keys", cloud: false),
        Page(suffixes: ["anthropic.com"], url: "https://console.anthropic.com/settings/keys", cloud: false),
        Page(suffixes: ["huggingface.co"], url: "https://huggingface.co/settings/tokens", cloud: false),
    ]
    /// Cloud providers with no rotate page here yet; they still sort first.
    static let cloudOnly = ["azure.com", "windows.net", "azurewebsites.net", "oraclecloud.com", "ibm.com"]

    static func matches(_ host: String, _ suffix: String) -> Bool {
        let h = host.lowercased()
        return h == suffix || h.hasSuffix("." + suffix)
    }

    /// The first rotate page that fits one of the hosts.
    public static func link(forHosts hosts: [String]) -> String? { index(hosts).map { pages[$0].url } }

    static func index(_ hosts: [String]) -> Int? {
        pages.indices.first { i in hosts.contains { h in pages[i].suffixes.contains { matches(h, $0) } } }
    }

    /// 0 for a cloud provider (earlier means further reach), 1 for a key that can write, 2 for read-only, 3 for no host.
    static func tier(hosts: [String], methods: [String]?) -> (tier: Int, order: Int) {
        if let i = index(hosts), pages[i].cloud { return (0, i) }
        if hosts.contains(where: { h in cloudOnly.contains { matches(h, $0) } }) { return (0, pages.count) }
        if hosts.isEmpty { return (3, 0) }
        let canWrite = methods.map { $0.contains { !ApprovalCard.readMethods.contains($0.uppercased()) } } ?? true
        return (canWrite ? 1 : 2, 0)
    }
}

public struct IncidentRow: Equatable, Sendable, Identifiable {
    public enum Kind: String, Sendable { case relayToken, receiptKey, team, mintedParent, sshCA, postgresRole, apiKey, login, decoys }
    public enum Automation: String, Sendable { case yes, partly, no, notApplicable }

    public var id: String
    public var kind: Kind
    /// Names and hosts only. Never a value.
    public var title: String
    public var detail: String
    public var automation: Automation
    public var link: String?
    /// The vault key this row replaces, if any: the window shows a small "rotate" badge on it while the row is open.
    public var key: String?
    public var done: Bool
}

public struct IncidentPlan: Equatable, Sendable {
    public var rows: [IncidentRow]
    /// Rows that need doing: the decoys row, which asks for nothing, is not counted.
    public var total: Int { rows.filter { $0.automation != .notApplicable }.count }
    public var done: Int { rows.filter { $0.automation != .notApplicable && $0.done }.count }
    public var progress: String { "Incident: \(done) of \(total) done" }
    public var rotateBadges: Set<String> { Set(rows.filter { !$0.done }.compactMap(\.key)) }

    /// "Copy checklist": titles only, one line each.
    public func checklist() -> String {
        rows.filter { $0.automation != .notApplicable }.map { "[\($0.done ? "x" : " ")] \($0.title)" }.joined(separator: "\n")
    }
}

/// Recovery spec section 5.2: the ordered list of what to rotate after a Mac is lost, from a backup and a read of what
/// the vault holds now. Pure. A row ticks itself when the vault's value differs from the backup's (compared as SHA-256
/// digests, so this takes no value), or when the person ticks it.
public enum IncidentPlanner {
    public static func digest(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    /// The digests the planner compares, by reference: a key's name, a `_` account, or `item:ID` for a login's password.
    /// The caller builds the "now" side with this from the live vault; the planner builds the backup side the same way.
    public static func digests(keys: [String: Data], accounts: [String: Data] = [:], items: [VaultItem] = []) -> [String: Data] {
        var out = keys.mapValues(digest)
        for (a, d) in accounts { out[a] = digest(d) }
        for i in items { if let p = i.field(.password)?.value, !p.isEmpty { out["item:\(i.id)"] = digest(p) } }
        return out
    }

    static let minted: Set<String> = ["cloudflare_child", "github_app"]

    /// - Parameters:
    ///   - backup: the opened backup.
    ///   - now: digests of what this vault holds now, from `digests(keys:accounts:items:)`.
    ///   - ticked: row ids the person ticked by hand.
    ///   - changeURL: a login site's change-password page, from its registrable domain (the Health data in the app).
    public static func plan(backup: Contents2, now: [String: Data], ticked: Set<String> = [],
                            changeURL: (String) -> String = { "https://\($0)/.well-known/change-password" }) -> IncidentPlan {
        let policy = backup.policy
        let before = digests(keys: backup.keys,
                             accounts: (["_receipts": backup.receipts?.key, "_team": backup.team?.owner] as [String: Data?]).compactMapValues { $0 },
                             items: backup.storeItems)
        func done(_ id: String, _ ref: String?) -> Bool {
            if ticked.contains(id) { return true }
            guard let ref, let was = before[ref], let current = now[ref] else { return false }
            return current != was
        }
        var rows: [IncidentRow] = []
        var claimed = Set<String>()   // keys already placed in an earlier section

        // 1. Relay tokens: a consumer in the settings, or any key that is named like a token.
        let consumers = policy.settings.relayConsumers ?? [:]
        let tokenKeys = Set(consumers.keys.map(RelayRule.tokenKey)).union(backup.keys.keys.filter { $0.hasPrefix("HUSHPORTER_RELAY_") })
        for token in tokenKeys.sorted() {
            let name = consumers.first { RelayRule.tokenKey($0.key) == token }?.key ?? String(token.dropFirst("HUSHPORTER_RELAY_".count))
            let dpop = consumers[name]?.dpop != nil
            rows.append(IncidentRow(id: "relay:\(name)", kind: .relayToken, title: "Relay token for \(name)",
                                    detail: "Make a new token, then give it to \(name)." + (dpop ? " Its DPoP key stays; it lives on the consumer." : ""),
                                    automation: .yes, link: nil, key: token, done: done("relay:\(name)", token)))
            claimed.insert(token)
        }

        // 2. Receipt key.
        if backup.receipts != nil {
            rows.append(IncidentRow(id: "receipts", kind: .receiptKey, title: "Receipt key",
                                    detail: "Make a new receipt key and start a new log that names the old head. Receipts the old key signed after the loss date are not trusted.",
                                    automation: .yes, link: nil, key: nil, done: done("receipts", "_receipts")))
        }

        // 3. Team (owner).
        if backup.team?.owner != nil {
            rows.append(IncidentRow(id: "team", kind: .team, title: "Team signing key",
                                    detail: "Make a new team key and sign the policy again. Members see a new fingerprint and must run team join again.",
                                    automation: .yes, link: nil, key: nil, done: done("team", "_team")))
        }

        // 4. Minted parents, 5. SSH CAs, 6. Postgres temp roles, in key order.
        let ruleKeys = policy.keys.keys.sorted()
        for k in ruleKeys where !claimed.contains(k) {
            guard let p = policy.keys[k]?.gate?.processor, minted.contains(p) else { continue }
            let github = p == "github_app"
            rows.append(IncidentRow(id: "minted:\(k)", kind: .mintedParent, title: (github ? "GitHub App key: " : "Cloudflare parent token: ") + k,
                                    detail: github ? "Open the app's settings, generate a new key, store it here with Touch ID, then delete the old one."
                                                   : "Roll the token in the Cloudflare dashboard, then store the new value here with Touch ID.",
                                    automation: .partly, link: github ? "https://github.com/settings/apps" : "https://dash.cloudflare.com/profile/api-tokens",
                                    key: k, done: done("minted:\(k)", k)))
            claimed.insert(k)
        }
        for k in ruleKeys where !claimed.contains(k) && (policy.keys[k]?.note.hasPrefix("SSH certificate authority") ?? false) {
            rows.append(IncidentRow(id: "sshca:\(k)", kind: .sshCA, title: "SSH CA: \(k)",
                                    detail: "Make a new CA with ssh-ca new, then remove the old CA from TrustedUserCAKeys on your servers.",
                                    automation: .partly, link: nil, key: k, done: done("sshca:\(k)", k)))
            claimed.insert(k)
        }
        for k in ruleKeys where !claimed.contains(k) && policy.keys[k]?.gate?.pgTempRole != nil {
            rows.append(IncidentRow(id: "pgrole:\(k)", kind: .postgresRole, title: "Postgres parent role password: \(k)",
                                    detail: "Rotate the parent role's password on the server, then store the new value here.",
                                    automation: .no, link: nil, key: k, done: done("pgrole:\(k)", k)))
            claimed.insert(k)
        }

        // 7. API keys, cloud and write-capable first. A key with a website login rule goes to the logins instead.
        let loginKeys = ruleKeys.filter { !claimed.contains($0) && policy.keys[$0]?.login != nil }
        claimed.formUnion(loginKeys)
        let apiKeys = Set(backup.keys.keys).union(ruleKeys).subtracting(claimed).filter { !$0.hasPrefix("_") }.sorted { a, b in
            let (ra, rb) = (policy.keys[a], policy.keys[b])
            let (ta, tb) = (RotatePages.tier(hosts: ra?.hosts ?? [], methods: ra?.gate?.methods), RotatePages.tier(hosts: rb?.hosts ?? [], methods: rb?.gate?.methods))
            return (ta.tier, ta.order, a) < (tb.tier, tb.order, b)
        }
        for k in apiKeys {
            let hosts = policy.keys[k]?.hosts ?? []
            let link = RotatePages.link(forHosts: hosts)
            rows.append(IncidentRow(id: "key:\(k)", kind: .apiKey, title: "\(k) (\(hosts.isEmpty ? "any host" : hosts.joined(separator: ", ")))",
                                    detail: link != nil ? "Open the provider's key page, rotate the key, then store the new value here."
                                                        : "Rotate this key at its provider, then store the new value here.",
                                    automation: .no, link: link, key: k, done: done("key:\(k)", k)))
        }

        // 8. Logins: keys with a login rule, then store items with a password.
        for k in loginKeys {
            let site = policy.keys[k]!.login!.site
            let domain = Domain.registrable(site)
            rows.append(IncidentRow(id: "login:\(k)", kind: .login, title: "Login: \(k) (\(domain ?? site))",
                                    detail: "Change the password on the site, then store the new value here.",
                                    automation: .no, link: domain.map(changeURL), key: k, done: done("login:\(k)", k)))
        }
        for item in backup.storeItems.sorted(by: { ($0.title, $0.id) < ($1.title, $1.id) }) {
            guard let pw = item.field(.password)?.value, !pw.isEmpty else { continue }
            let domain = item.urls.lazy.compactMap(Domain.registrable).first
            rows.append(IncidentRow(id: "login:item:\(item.id)", kind: .login, title: "Login: \(item.title)" + (domain.map { " (\($0))" } ?? ""),
                                    detail: "Change the password on the site, then update the login here.",
                                    automation: .no, link: domain.map(changeURL), key: nil, done: done("login:item:\(item.id)", "item:\(item.id)")))
        }

        // 9. Decoys stay as they are.
        if !backup.honey.isEmpty {
            rows.append(IncidentRow(id: "decoys", kind: .decoys, title: "Decoys (\(backup.honey.count))",
                                    detail: "Kept as they are. A decoy used after the loss date means someone has the vault.",
                                    automation: .notApplicable, link: nil, key: nil, done: false))
        }
        return IncidentPlan(rows: rows)
    }
}
