import Foundation

/// The one thing in the incident that could reach outside this Mac: rolling a minted parent at its provider. This build
/// does not do it. Spec 6.4 asks Ivan to test on a throwaway token whether a Cloudflare parent may roll itself, and no GitHub
/// API deletes an App key, so the real implementation only hands back the page to open. Tests use a fake to prove that
/// nothing is called without `confirm`.
public protocol ParentRevoker {
    /// Tries to revoke or roll the parent for rule `key`. Returns the page to open when it cannot do it itself.
    func revoke(key: String, processor: String) -> ParentRevocation
}

public enum ParentRevocation: Equatable, Sendable {
    case rolled
    case openPage(String)
}

/// This build's revoker: it sends nothing anywhere and names the provider's page.
public struct LinkOnlyRevoker: ParentRevoker {
    public init() {}
    public func revoke(key: String, processor: String) -> ParentRevocation {
        .openPage(processor == "github_app" ? "https://github.com/settings/apps" : "https://dash.cloudflare.com/profile/api-tokens")
    }
}

/// Recovery spec sections 5.2 and 5.3: what `hushporter incident` does with a plan. Without `confirm` it changes nothing
/// and sends nothing: it reports. With `confirm` it does the rows marked automatic that stay on this Mac (new relay
/// tokens, the receipt key). Rows that need a provider, a team or a person stay rows.
public enum IncidentRunner {
    public struct Step: Equatable, Sendable {
        public enum Outcome: Equatable, Sendable {
            case planned
            case done
            /// Left for the person, with the page to open when there is one.
            case manual(link: String?)
            case skipped(String)
        }
        public var id: String
        public var title: String
        public var outcome: Outcome
    }

    public static func run(plan: IncidentPlan, backup: Contents2, vault: RecoverySink, revoker: ParentRevoker, confirm: Bool,
                           randomToken: () -> Data) throws -> [Step] {
        // The same check as restore: rows built from another vault's backup would name its relay tokens and receipt key,
        // and confirming would replace this vault's.
        if confirm {
            let live = try BackupCollector.snapshot(of: vault)
            guard BackupOrigin.of(backup.sealedBy, vault: live) != .foreign else {
                throw RestoreRun.Refused(description: "This backup was not made by this vault, so nothing was rotated.")
            }
        }
        var steps: [Step] = []
        for row in plan.rows where row.automation != .notApplicable {
            if row.done { steps.append(.init(id: row.id, title: row.title, outcome: .skipped("already different from the backup"))); continue }
            switch row.kind {
            case .relayToken:
                guard let key = row.key else { continue }
                if confirm {
                    // A new value for the token key; the consumer's DPoP thumbprint stays, because that key lives on the consumer.
                    try vault.putKey(key, Data(randomToken().map { String(format: "%02x", $0) }.joined().utf8))
                    steps.append(.init(id: row.id, title: row.title, outcome: .done))
                } else { steps.append(.init(id: row.id, title: row.title, outcome: .planned)) }
            case .receiptKey:
                if confirm {
                    try vault.putAccount("_receipts", randomToken())
                    try vault.startNewReceiptLog(oldHead: backup.receipts?.head)
                    steps.append(.init(id: row.id, title: row.title, outcome: .done))
                } else { steps.append(.init(id: row.id, title: row.title, outcome: .planned)) }
            case .mintedParent:
                let processor = backup.policy.keys[row.key ?? ""]?.gate?.processor ?? ""
                if confirm, let key = row.key {
                    switch revoker.revoke(key: key, processor: processor) {
                    case .rolled: steps.append(.init(id: row.id, title: row.title, outcome: .done))
                    case .openPage(let url): steps.append(.init(id: row.id, title: row.title, outcome: .manual(link: url)))
                    }
                } else { steps.append(.init(id: row.id, title: row.title, outcome: .manual(link: row.link))) }
            default:
                steps.append(.init(id: row.id, title: row.title, outcome: .manual(link: row.link)))
            }
        }
        if confirm {
            vault.audit(steps.contains { $0.outcome == .done } ? "incident: \(steps.filter { $0.outcome == .done }.count) steps done from a backup" : "incident: report only")
        }
        return steps
    }

    /// Spec 5.3: a lost device that uses the relay. Removes the consumer's rule, its token key and, with the rule, its DPoP
    /// thumbprint. The upstream keys need no rotation: the consumer never had them.
    public static func removeConsumer(_ name: String, vault: RecoverySink, confirm: Bool) throws -> [String] {
        let name = name.lowercased()
        var policy = try vault.policy()
        guard policy.settings.relayConsumers?[name] != nil else { return ["no relay consumer named \(name)"] }
        let key = RelayRule.tokenKey(name)
        var out = ["relay consumer \(name): remove its rule, its token (\(key)) and its DPoP key thumbprint"]
        guard confirm else { out.append("nothing changed: add --confirm to do it"); return out }
        policy.settings.relayConsumers?[name] = nil
        if policy.settings.relayConsumers?.isEmpty == true { policy.settings.relayConsumers = nil }
        policy.keys[key] = nil
        try vault.savePolicy(policy)
        try vault.deleteKey(key)
        vault.audit("incident: relay consumer \(name) removed")
        out.append("removed. If the gate is running with --relay, stop it and start it again.")
        out.append("your upstream keys need no rotation: the consumer never held them")
        return out
    }

    /// The report `incident FILE` prints: the progress line, then every row in order with its state. Names, hosts and links.
    public static func report(plan: IncidentPlan, steps: [Step] = []) -> [String] {
        var out = ["Use Find My to lock or erase the lost Mac (https://www.icloud.com/find). Then work down this list.", plan.progress]
        let by = Dictionary(steps.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        for (i, r) in plan.rows.enumerated() {
            var state = r.done ? "done" : r.automation == .notApplicable ? "kept" : "to do"
            switch by[r.id]?.outcome {
            case .done?: state = "done now"
            case .planned?: state = "to do (automatic with --confirm)"
            case .manual(let link)?: state = "to do" + (link.map { ", open \($0)" } ?? "")
            default: if r.automation == .yes { state += ", automatic with --confirm" } else if let l = r.link { state += ", open \(l)" }
            }
            out.append("\(i + 1). [\(state)] \(r.title)")
        }
        return out
    }
}
