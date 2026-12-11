import Foundation

/// One line of a Touch ID card. The value passes `Display.safe` and is cut to `maxValue` characters: key names, titles
/// and the Mac's name come from a file. Each name inside it is cut first, to `CardText.maxName`.
public struct CardRow: Equatable, Sendable {
    public static let maxValue = 240
    public var label: String
    public var value: String
    public init(_ label: String, _ value: String) { self.label = label; self.value = CardText.cut(Display.safe(value), Self.maxValue) }
}

/// What our Touch ID panel shows before a restore or an incident writes anything. Only the card counts: plan lines
/// printed in a terminal can be the agent's terminal. Every row comes from the plan, never from the file's unsealed
/// parts; the date and the Mac come from the sealed header and contents.
public struct TouchCard: Equatable, Sendable {
    public var title: String
    public var subtitle: String
    public var rows: [CardRow]
    public var action: String
    public var reason: String
    public var destructive: Bool
}

enum CardText {
    static let maxName = 60

    /// At most `max` characters, the last one an ellipsis when it was cut.
    static func cut(_ s: String, _ max: Int) -> String { s.count > max ? String(s.prefix(max - 1)) + "\u{2026}" : s }

    /// A name from a file as a card shows it: made safe, then cut to `maxName`.
    static func name(_ s: String) -> String { cut(Display.safe(s), maxName) }

    /// "A, B, C and 4 more"; "none" for an empty list. Each entry is cut to `maxName`; `names` is false for entries
    /// built here from names that were cut already.
    static func list(_ names: [String], limit: Int = 4, separator: String = ", ", cutEach: Bool = true) -> String {
        guard !names.isEmpty else { return "none" }
        let shown = names.prefix(limit).map { cutEach ? name($0) : $0 }.joined(separator: separator)
        return names.count > limit ? "\(shown) and \(names.count - limit) more" : shown
    }

    static func count(_ names: [String]) -> String { names.isEmpty ? "none" : "\(names.count): \(list(names))" }

    /// When and where the backup was made: the date from the sealed header, the Mac from the sealed contents.
    static func made(_ backup: Contents2) -> String {
        let mac = "\(name(backup.madeOn.name)) (\(name(backup.madeOn.model)))"
        return backup.sealedBy.map { "\(RestoreDrill.displayDate($0.created)) on \(mac)" } ?? "on \(mac)"
    }
}

/// Ways a rule lets a key go further than the rule it replaces. A rule new to this vault is compared with no rule.
public enum RuleLoosening {
    static func comparable(_ r: KeyRule?) -> KeyRule? { r.map { var c = $0; c.lastUsed = nil; return c } }

    public static func changes(from old: KeyRule?, to new: KeyRule) -> [String] {
        var out: [String] = []
        if new.mode == .automatic, old?.mode != .automatic { out.append(old == nil ? "automatic" : "automatic instead of ask") }
        let (oh, nh) = (Set(old?.hosts ?? []), Set(new.hosts))
        if !nh.subtracting(oh).isEmpty || (!oh.isEmpty && nh.isEmpty) { out.append("new hosts") }
        if !Set(new.programs).subtracting(old?.programs ?? []).isEmpty { out.append("new programs") }
        if !Set(new.envAllow ?? []).subtracting(old?.envAllow ?? []).isEmpty { out.append("more variables") }
        let (os, ns) = (old?.subcommands ?? [:], new.subcommands ?? [:])
        if os.contains(where: { p, list in ns[p].map { !Set($0).subtracting(list).isEmpty } ?? true }) { out.append("fewer subcommand limits") }
        if old?.gate != new.gate, old?.gate != nil { out.append("a different gate rule") }
        return out
    }

    /// "KEY: automatic instead of ask, new hosts", one entry per rule that loosens, by key name.
    public static func lines(from current: Policy, to after: Policy) -> [String] {
        after.keys.keys.sorted().compactMap { n in
            guard let r = after.keys[n], comparable(r) != comparable(current.keys[n]) else { return nil }
            let c = changes(from: current.keys[n], to: r)
            return c.isEmpty ? nil : "\(CardText.name(n)): \(c.joined(separator: ", "))"
        }
    }
}

extension RestorePlan {
    static let accountNames: [(String, String)] = [("_recovery", "Recovery kit"), ("_team", "Team signing key"),
                                                   ("_team_local", "Trusted team"), ("_receipts", "Receipts key")]
    static let settingNames: [String: String] = [
        "unlockHours": "unlock time", "touchIDForSudo": "Touch ID for sudo", "source": "password source", "checkOnOpen": "health check",
        "gateNotify": "gate notify command", "gateApproveBase": "gate approve address", "gateIntercept": "gate intercept",
        "bitwardenPins": "Bitwarden pins", "gatePeers": "gate peers", "mcpPins": "MCP server pins",
    ]

    /// The gate settings that are less strict whenever they change, by name.
    static func changedGateSettings(_ a: Policy.Settings, _ b: Policy.Settings) -> [String] {
        [("gate notify command", a.gateNotify != b.gateNotify), ("gate approve address", a.gateApproveBase != b.gateApproveBase),
         ("gate peers", a.gatePeers != b.gatePeers)].filter(\.1).map(\.0)
    }

    /// Settings other than the relay consumers and the backup places (a restore keeps this Mac's) that the plan changes.
    static func changedSettings(_ a: Policy.Settings, _ b: Policy.Settings) -> [String] {
        func dict(_ s: Policy.Settings) -> [String: Any] {
            var s = s
            s.relayConsumers = nil; s.backup = nil
            let e = JSONEncoder(); e.outputFormatting = [.sortedKeys]; e.dateEncodingStrategy = .iso8601
            return (try? e.encode(s)).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        }
        let (x, y) = (dict(a), dict(b))
        return Set(x.keys).union(y.keys).filter { k in
            switch (x[k], y[k]) {
            case (nil, nil): return false
            case (let p?, let q?): return !(p as AnyObject).isEqual(q)
            default: return true
            }
        }.map { settingNames[$0] ?? $0 }.sorted()
    }

    /// The card for this plan, from the plan alone and the backup's sealed date and Mac.
    public func card(backup: Contents2, vault: VaultSnapshot) -> TouchCard {
        var current = vault.policy
        current.unreadable = false
        var rows = [CardRow("Made", CardText.made(backup)),
                    CardRow("Vault", origin == .foreign ? "another vault" : origin == .thisVault ? "this vault" : L("first restore on this device")),
                    CardRow("Keys", CardText.count(keysToWrite)),
                    CardRow(L("Items"), CardText.count(itemsToWrite.map { id in items.first { $0.id == id }?.title ?? id }))]
        if origin == .newVault {
            // A first restore: every rule and setting differs from an empty vault, so a comparison row would name them
            // all and teach people to skip the card. One row says where they come from, with the counts.
            let rules = policyAfter.keys.count, relay = policyAfter.settings.relayConsumers?.count ?? 0
            let settings = Self.changedSettings(current.settings, policyAfter.settings).count
            var parts = ["\(rules) \(rules == 1 ? "rule" : "rules")", "\(settings) \(settings == 1 ? "setting" : "settings")"]
            if relay > 0 { parts.append("\(relay) relay \(relay == 1 ? "consumer" : "consumers")") }
            rows.append(CardRow("Rules and settings", "all from the backup: " + parts.joined(separator: ", ")))
        } else {
            let changed = Set(policyAfter.keys.keys).union(current.keys.keys)
                .filter { RuleLoosening.comparable(policyAfter.keys[$0]) != RuleLoosening.comparable(current.keys[$0]) }.sorted()
            if !changed.isEmpty { rows.append(CardRow("Rules that change", CardText.count(changed))) }
            // The gate's notify command, approve address and peers decide what runs and where approvals go: any change to
            // them is less strict, and comes first.
            let gate = Self.changedGateSettings(current.settings, policyAfter.settings).map { "\($0) changed" }
            let looser = gate + RuleLoosening.lines(from: current, to: policyAfter)
            if !looser.isEmpty { rows.append(CardRow("Less strict", CardText.list(looser, limit: 3, separator: "; ", cutEach: false))) }
            let (was, now) = (current.settings.relayConsumers ?? [:], policyAfter.settings.relayConsumers ?? [:])
            let relay = now.keys.sorted().compactMap { n -> String? in
                guard was[n] != now[n] else { return nil }
                return was[n] == nil ? "\(CardText.name(n)) (new)" : "\(CardText.name(n)) (changed)"
            }
            if !relay.isEmpty { rows.append(CardRow("Relay consumers", CardText.list(relay, cutEach: false))) }
            let settings = Self.changedSettings(current.settings, policyAfter.settings)
            if !settings.isEmpty { rows.append(CardRow("Settings", CardText.list(settings))) }
        }
        if counts.decoys > 0 { rows.append(CardRow("Decoys", "\(counts.decoys)")) }
        for (account, name) in Self.accountNames where accountsToWrite.contains(account) {
            let replaced = vault.accounts.contains(account)
            var value = replaced ? (origin == .foreign ? "replaced by another vault's" : "replaced") : "added"
            if account == "_receipts", startsNewReceiptLog { value += "; a new receipt log starts" }
            rows.append(CardRow(name, value))
        }

        let foreign = origin == .foreign
        let whole = mode == .whole
        // A foreign whole restore into a vault with a kit: how much of this vault goes, counted from the plan.
        if foreign, whole, vault.hasKit {
            let keys = self.keys.filter { $0.writes && vault.keys[$0.name] != nil }.count
            let rules = current.keys.keys.filter { RuleLoosening.comparable(policyAfter.keys[$0]) != RuleLoosening.comparable(current.keys[$0]) }.count
            rows.insert(CardRow("You lose", "\(keys) \(keys == 1 ? "key" : "keys") and \(rules) \(rules == 1 ? "rule" : "rules") replaced or lost"), at: 2)
        }
        let title = foreign ? "Restore another vault's backup?" : "Restore from this backup?"
        let subtitle = foreign
            ? (whole ? "This vault's rules and recovery kit will be replaced by another vault's."
                     : "From another vault: only keys and items are added. This vault's rules, kit, team and receipts stay.")
            : "Nothing is re-pinned for you; a program that changed asks once with Touch ID."
        let reason = foreign && whole ? "replace this vault's rules and recovery kit with another vault's"
            : "restore \(keysToWrite.count) keys and \(itemsToWrite.count) items from a backup"
        return TouchCard(title: title, subtitle: subtitle, rows: rows, action: "Restore with Touch ID", reason: reason, destructive: foreign)
    }
}

extension IncidentPlan {
    /// The card `incident --confirm` shows: what confirming writes on this Mac, from the plan's open automatic rows.
    public func card(backup: Contents2) -> TouchCard {
        let open = rows.filter { !$0.done && $0.automation == .yes }
        let relay = open.filter { $0.kind == .relayToken }.map { $0.id.hasPrefix("relay:") ? String($0.id.dropFirst("relay:".count)) : $0.title }
        var rows = [CardRow("Made", CardText.made(backup)), CardRow("New relay tokens", CardText.count(relay))]
        if open.contains(where: { $0.kind == .receiptKey }) { rows.append(CardRow("Receipts key", "replaced; a new receipt log starts")) }
        rows.append(CardRow("Left for you", "\(self.rows.filter { !$0.done && $0.automation != .notApplicable && !($0.kind == .relayToken || $0.kind == .receiptKey) }.count) rows"))
        return TouchCard(title: "Rotate what this device holds?", subtitle: "New relay tokens and a new receipt key. Nothing is sent to any provider.",
                            rows: rows, action: "Rotate with Touch ID", reason: "rotate relay tokens and the receipt key after a loss", destructive: true)
    }
}
