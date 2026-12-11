import CryptoKit
import Foundation

// The six reports Bitwarden's web vault shows (exposed, reused, weak, unsecure websites, two-step login off, data
// breaches), computed on this Mac from `bw list items`. Passwords exist only in memory while a check runs; what is
// kept is the item's id, name, username, domain and which reports it is on.

public enum Report: String, Codable, CaseIterable, Sendable {
    case exposed, reused, weak, unsecure, twoFactor, breach
}

/// One login as the check sees it. `password` never leaves this process.
public struct Login: Sendable {
    public var id: String, name: String, username: String
    public var uris: [String]
    public var password: String
    public var hasTOTP: Bool
    public var passwordChanged: Date?

    public init(id: String, name: String, username: String, uris: [String], password: String, hasTOTP: Bool, passwordChanged: Date?) {
        self.id = id; self.name = name; self.username = username; self.uris = uris; self.password = password
        self.hasTOTP = hasTOTP; self.passwordChanged = passwordChanged
    }

    /// `bw list items` JSON: logins only, items without a password are skipped.
    public static func parse(_ data: Data) -> [Login] {
        guard let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return [] }
        return rows.compactMap { r in
            guard let id = r["id"] as? String, let login = r["login"] as? [String: Any],
                  let pw = login["password"] as? String, !pw.isEmpty else { return nil }
            let uris = (login["uris"] as? [[String: Any]] ?? []).compactMap { $0["uri"] as? String }
            let changed = (login["passwordRevisionDate"] as? String ?? r["creationDate"] as? String).flatMap(Login.date)
            return Login(id: id, name: r["name"] as? String ?? "", username: login["username"] as? String ?? "", uris: uris,
                         password: pw, hasTOTP: !((login["totp"] as? String) ?? "").isEmpty, passwordChanged: changed)
        }
    }

    public static func date(_ s: String) -> Date? {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.date(from: s) ?? ISO8601DateFormatter().date(from: s)
    }

    public var domain: String? { uris.lazy.compactMap(Domain.registrable).first }
}

public enum Domain {
    // ponytail: a short list of two-label public suffixes, not the full Public Suffix List; add when a real site splits wrong.
    static let twoLabel: Set<String> = ["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp",
                                        "com.br", "com.mx", "com.tr", "co.in", "co.za", "com.cn", "com.hk", "com.sg", "co.kr", "co.rs",
                                        "in.rs", "org.rs", "com.ar", "com.co", "co.il", "com.pl", "co.id", "com.my", "com.tw", "com.ua"]

    /// "https://www.accounts.example.co.uk/login" gives "example.co.uk". Raw hosts and bare domains work too.
    public static func registrable(_ uri: String) -> String? {
        let s = uri.contains("://") ? uri : "https://" + uri
        guard let c = URLComponents(string: s), ["http", "https"].contains(c.scheme?.lowercased() ?? ""),
              let host = c.host?.lowercased(), host.contains("."),
              host.range(of: #"^[0-9.]+$"#, options: .regularExpression) == nil else { return nil }
        let labels = host.split(separator: ".").map(String.init)
        let n = labels.count >= 3 && twoLabel.contains(labels.suffix(2).joined(separator: ".")) ? 3 : 2
        return labels.suffix(n).joined(separator: ".")
    }

    public static func isUnsecure(_ uri: String) -> Bool { uri.lowercased().hasPrefix("http://") }
}

/// The public lists a check needs, cached on disk. All three are MIT: 2fa.directory, justdeleteme, and Apple's
/// password-manager-resources.
public struct Datasets: Sendable {
    public struct TwoFactor: Codable, Sendable {
        public var methods: [String]; public var guide: String?
        public init(methods: [String], guide: String?) { self.methods = methods; self.guide = guide }
    }
    public struct Deletion: Codable, Sendable {
        public var url: String; public var difficulty: String; public var notes: String?
        public init(url: String, difficulty: String, notes: String?) { self.url = url; self.difficulty = difficulty; self.notes = notes }
    }

    public var twoFactor: [String: TwoFactor] = [:]
    public var deletion: [String: Deletion] = [:]
    public var changePassword: [String: String] = [:]
    /// Domain to a group id: sites that share one login (google.com and youtube.com) are not "reused".
    public var sharedLogin: [String: Int] = [:]
    /// HIBP breach name to the domain it came from.
    public var breachDomain: [String: String] = [:]

    public init() {}

    public static func parseTwoFactor(_ data: Data) -> [String: TwoFactor] {
        guard let rows = try? JSONSerialization.jsonObject(with: data) as? [[Any]] else { return [:] }
        var out: [String: TwoFactor] = [:]
        for row in rows {
            guard row.count == 2, let v = row[1] as? [String: Any], let d = (v["domain"] as? String).flatMap(Domain.registrable),
                  let m = v["tfa"] as? [String], !m.isEmpty else { continue }
            out[d] = TwoFactor(methods: m, guide: v["documentation"] as? String)
        }
        return out
    }

    public static func parseDeletion(_ data: Data) -> [String: Deletion] {
        guard let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return [:] }
        var out: [String: Deletion] = [:]
        for r in rows {
            guard let url = r["url"] as? String, let difficulty = r["difficulty"] as? String else { continue }
            let domains = (r["domains"] as? [String]) ?? [url]
            for d in domains.compactMap(Domain.registrable) where out[d] == nil {
                out[d] = Deletion(url: url, difficulty: difficulty, notes: r["notes"] as? String)
            }
        }
        return out
    }

    public static func parseChangePassword(_ data: Data) -> [String: String] {
        guard let m = try? JSONSerialization.jsonObject(with: data) as? [String: String] else { return [:] }
        return Dictionary(m.compactMap { k, v in Domain.registrable(k).map { ($0, v) } }, uniquingKeysWith: { a, _ in a })
    }

    /// Apple's quirks/shared-credentials.json: groups ({"shared": [...]}) and one-way moves ({"from", "to"}), both
    /// read as "one login".
    public static func parseShared(_ data: Data) -> [String: Int] {
        guard let groups = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return [:] }
        var out: [String: Int] = [:]
        for (i, g) in groups.enumerated() {
            let all = ["shared", "from", "to"].flatMap { (g[$0] as? [String]) ?? [] }
            for d in all.compactMap(Domain.registrable) where out[d] == nil { out[d] = i }
        }
        return out
    }

    /// HIBP's free, keyless breach list (`/api/v3/breaches`): breach name to domain.
    public static func parseBreaches(_ data: Data) -> [String: String] {
        guard let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return [:] }
        var out: [String: String] = [:]
        for r in rows {
            guard let d = (r["Domain"] as? String).flatMap(Domain.registrable) else { continue }
            for k in ["Name", "Title"] { if let n = r[k] as? String { out[n] = d } }
        }
        return out
    }

    public func changeURL(_ domain: String) -> String {
        changePassword[domain] ?? "https://\(domain)/.well-known/change-password"
    }
}

/// A breach of one address, as pasted from haveibeenpwned or fetched with an API key.
public struct Breach: Codable, Sendable {
    public var email: String, name: String, date: Date?, passwords: Bool
    public init(email: String, name: String, date: Date?, passwords: Bool) { self.email = email; self.name = name; self.date = date; self.passwords = passwords }
}

public struct Finding: Codable, Identifiable, Sendable {
    public var id: String, name: String, username: String, domain: String?
    public var reports: [Report]
    public var exposedCount: Int = 0
    public var reusedWith: Int = 0
    public var strength: Int?
    public var breach: String?
    public var changeURL: String?
    public var twoFactor: Datasets.TwoFactor?
    public var deletion: Datasets.Deletion?
    public var unsecureURI: String?

    /// Worst first: exposed outweighs everything, then a breach that predates the password, reuse, weak, 2FA, http.
    public var weight: Int {
        reports.reduce(0) { w, r in
            w + [.exposed: 100, .breach: 60, .reused: 30 + min(reusedWith, 10), .weak: 20, .twoFactor: 10, .unsecure: 5][r, default: 0]
        }
    }
}

public struct HealthReport: Codable, Sendable {
    public var checked: Date
    public var logins: Int
    public var source: String
    public var counts: [String: Int]
    public var findings: [Finding]
    /// What could not run this time (no network, no key), said plainly instead of reading as zero.
    public var skipped: [String]
    /// Findings whose item was not on the previous check's list.
    public var newFindings: Int?
    /// Keys bound to a host that no host has ever accepted (S10): no 2xx through the gate, no passing `check NAME`.
    public var unprovenKeys: [String]?
}

public enum Health {
    public static func sha1(_ s: String) -> String {
        Insecure.SHA1.hash(data: Data(s.utf8)).map { String(format: "%02X", $0) }.joined()
    }

    /// A Pwned Passwords range response ("SUFFIX:COUNT" lines) and the full hash: how often it was seen.
    public static func pwnedCount(range body: String, hash: String) -> Int {
        let suffix = hash.dropFirst(5)
        for line in body.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":")
            if parts.count == 2, parts[0].uppercased() == suffix { return Int(parts[1].trimmingCharacters(in: .whitespaces)) ?? 0 }
        }
        return 0
    }

    /// Item id to how many OTHER logins share its password, sites that share one login counting as one.
    public static func reused(_ logins: [Login], shared: [String: Int]) -> [String: Int] {
        var groups: [String: [Login]] = [:]
        for l in logins { groups[sha1(l.password), default: []].append(l) }
        var out: [String: Int] = [:]
        for g in groups.values where g.count > 1 {
            let sites = Set(g.map { l -> String in l.domain.map { d in shared[d].map { "shared-\($0)" } ?? d } ?? "item-\(l.id)" })
            guard sites.count > 1 else { continue }
            for l in g { out[l.id] = sites.count - 1 }
        }
        return out
    }

    /// Everything but the network and the strength meter, which the caller supplies as `exposed` and `strength`.
    public static func evaluate(_ logins: [Login], data: Datasets, breaches: [Breach], exposed: [String: Int], strength: [String: Int],
                                checked: Date = Date(), source: String, skipped: [String],
                                dismissed: Set<String> = []) -> HealthReport {
        let reuse = reused(logins, shared: data.sharedLogin)
        var findings: [Finding] = []
        for l in logins {
            let d = l.domain
            var f = Finding(id: l.id, name: l.name, username: l.username, domain: d, reports: [])
            if let n = exposed[l.id], n > 0 { f.reports.append(.exposed); f.exposedCount = n }
            if let n = reuse[l.id] { f.reports.append(.reused); f.reusedWith = n }
            if let s = strength[l.id] { f.strength = s; if s < 3 { f.reports.append(.weak) } }
            if let u = l.uris.first(where: Domain.isUnsecure) { f.reports.append(.unsecure); f.unsecureURI = u }
            if let d, let t = data.twoFactor[d] {
                f.twoFactor = t
                if !l.hasTOTP && t.methods.contains("totp") { f.reports.append(.twoFactor) }
            }
            // A breach counts when it hit this login's address on this site and the password is older than the breach.
            let user = l.username.lowercased()
            if let d, let b = breaches.first(where: { $0.passwords && $0.email.lowercased() == user && data.breachDomain[$0.name] == d
                && ($0.date == nil || l.passwordChanged == nil || l.passwordChanged! < $0.date!) }) {
                f.reports.append(.breach); f.breach = b.name
            }
            // "I turned it on" for 2FA kept outside Bitwarden (SMS, a security key): the check cannot see those.
            f.reports.removeAll { dismissed.contains("\(l.id)|\($0.rawValue)") }
            guard !f.reports.isEmpty else { continue }
            if let d { f.changeURL = data.changeURL(d); f.deletion = data.deletion[d] }
            findings.append(f)
        }
        findings.sort { $0.weight != $1.weight ? $0.weight > $1.weight : $0.name.lowercased() < $1.name.lowercased() }
        var counts = Dictionary(uniqueKeysWithValues: Report.allCases.map { r in (r.rawValue, findings.filter { $0.reports.contains(r) }.count) })
        // The breach tile counts breaches per address, as Bitwarden's data breach report does.
        counts["breachedAddresses"] = Set(breaches.map { $0.email.lowercased() }).count
        counts["breaches"] = breaches.count
        return HealthReport(checked: checked, logins: logins.count, source: source, counts: counts, findings: findings, skipped: skipped)
    }
}
