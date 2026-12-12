import CryptoKit
import Foundation

/// N4 team mode: several Macs share rules, each keeps its own keys. One Mac holds the team signing key (in its
/// vault) and exports the shareable part of its policy, signed, into a shared folder (a git repo, iCloud Drive).
/// Other Macs trust that key once (Touch ID) and pull: a rule that only narrows applies at once, anything that widens
/// waits for Touch ID. Values, bound programs and per-Mac dates never leave a Mac.
public enum Team {
    /// What one key's rule shares. Bound programs are paths and code hashes of one Mac, so they stay local.
    public struct SharedRule: Codable, Equatable, Sendable {
        public var mode: KeyRule.Mode
        public var hosts: [String]
        public var note: String
        public var gate: GateRule?
        public var login: LoginRule?
        public var envAllow: [String]?
    }

    public struct Policy: Codable, Equatable, Sendable {
        public var version = 1
        public var team: String
        public var exportedAt: Date
        public var rules: [String: SharedRule]
    }

    public struct Change: Equatable, Sendable {
        public var key: String
        public var what: String
        /// true when the change gives a key more reach: new hosts, automatic instead of ask, a new key, a looser gate.
        public var widens: Bool
    }

    public static func export(_ p: VaultCore.Policy, team: String, now: Date = Date()) -> Policy {
        var rules: [String: SharedRule] = [:]
        for (name, r) in p.keys where !name.hasPrefix("_") {
            rules[name] = SharedRule(mode: r.mode, hosts: r.hosts.sorted(), note: r.note, gate: r.gate, login: r.login, envAllow: r.envAllow)
        }
        return Policy(team: team, exportedAt: now, rules: rules)
    }

    public static func encode(_ t: Policy) throws -> Data {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
        e.dateEncodingStrategy = .iso8601
        return try e.encode(t)
    }

    public static func decode(_ d: Data) throws -> Policy {
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        return try dec.decode(Policy.self, from: d)
    }

    // MARK: signing (Ed25519 over the exact file bytes)

    public static func sign(_ data: Data, key: Curve25519.Signing.PrivateKey) throws -> Data { try key.signature(for: data) }

    public static func verify(_ data: Data, signature: Data, publicKey: Data) -> Bool {
        guard let k = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else { return false }
        return k.isValidSignature(signature, for: data)
    }

    /// Short, comparable name for a team key, shown on the join card so it can be checked against the other Mac.
    public static func fingerprint(_ publicKey: Data) -> String {
        "SHA256:" + Data(SHA256.hash(data: publicKey)).base64EncodedString().replacingOccurrences(of: "=", with: "").prefix(16)
    }

    // MARK: merging into this Mac's policy

    /// The local policy with the team's rules applied, and what changed. Keys the team has that this Mac has no
    /// value for still get their rule (the value is added here later); keys only this Mac has are left alone.
    public static func merge(_ local: VaultCore.Policy, _ team: Policy) -> (VaultCore.Policy, [Change]) {
        var out = local
        var changes: [Change] = []
        for (name, s) in team.rules.sorted(by: { $0.key < $1.key }) {
            let old = local.keys[name]
            var r = old ?? KeyRule()
            let before = old.map { SharedRule(mode: $0.mode, hosts: $0.hosts.sorted(), note: $0.note, gate: $0.gate, login: $0.login, envAllow: $0.envAllow) }
            guard before != s else { continue }
            var widens = false, parts: [String] = []
            if old == nil { widens = true; parts.append("new key") }
            if let o = old {
                if o.mode != s.mode { parts.append("\(o.mode.rawValue) to \(s.mode.rawValue)"); if s.mode == .automatic { widens = true } }
                let added = Set(s.hosts).subtracting(o.hosts), removed = Set(o.hosts).subtracting(s.hosts)
                if !added.isEmpty { widens = true; parts.append("adds hosts \(added.sorted().joined(separator: ", "))") }
                if !removed.isEmpty {
                    if s.hosts.isEmpty { widens = true }   // HIGH-06: clearing hosts opens curl to any host
                    parts.append("removes hosts \(removed.sorted().joined(separator: ", "))")
                }
                if o.gate != s.gate { widens = widens || !gateOnlyNarrows(o.gate, s.gate); parts.append("gate rule") }
                if o.login != s.login { widens = true; parts.append("login") }
                if o.envAllow != s.envAllow { widens = true; parts.append("environment allow-list") }
                if o.note != s.note { parts.append("note") }
            }
            r.mode = s.mode; r.hosts = s.hosts; r.note = s.note; r.gate = s.gate; r.login = s.login; r.envAllow = s.envAllow
            out.keys[name] = r
            changes.append(Change(key: name, what: parts.joined(separator: "; "), widens: widens))
        }
        return (out, changes)
    }

    /// A gate change narrows only when it keeps every limit and adds some: approval turned on, a method or path scope
    /// added where there was none, a lower rate or quota. Anything else counts as widening and waits for Touch ID.
    static func gateOnlyNarrows(_ a: GateRule?, _ b: GateRule?) -> Bool {
        guard var x = a, let y = b else { return false }
        if y.approve == true { x.approve = true }
        if (x.methods ?? []).isEmpty, !(y.methods ?? []).isEmpty { x.methods = y.methods }
        if (x.pathPrefixes ?? []).isEmpty, !(y.pathPrefixes ?? []).isEmpty { x.pathPrefixes = y.pathPrefixes }
        if let r = y.perMinute, r > 0, r < (x.perMinute ?? .max) { x.perMinute = r }
        if let q = y.quota, q > 0, q < (x.quota ?? .max) { x.quota = q }
        return x == y
    }
}
