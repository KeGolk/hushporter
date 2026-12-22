import VaultCore
import Foundation
import Security
import CryptoKit

/// One key the gate may attach, and exactly where. Read from the broker over stdin, never from env or argv.
public struct Grant: Codable, Sendable {
    public var name: String
    public var value: String
    /// Hosts the value may go to. Normalised on load; an empty list means the grant is refused.
    public var hosts: [String]
    /// The one header the placeholder may appear in, and the shape of the real header value.
    public var header: String = "Authorization"
    public var format: String = "Bearer {value}"
    /// Request scopes (ROADMAP S3). Empty means any.
    public var methods: [String] = []
    public var pathPrefixes: [String] = []
    public var perMinute: Int = 0
    /// S25: local hours "09-18" (or "22-06"), and the most requests this gate run may send with the key.
    public var hours: String?
    /// Stand-in 5.3: the IANA zone the hours are read in (only with hours); nil is this Mac's zone.
    public var hoursTZ: String?
    public var quota: Int = 0
    public var expiresAt: Date?
    /// Env names the gate writes for the agent: the placeholder, and the base URL that routes through the gate.
    public var env: String?
    public var baseEnv: String?
    public var basePath: String = ""
    /// "sigv4": the value is an AWS secret access key; the gate re-signs requests whose credential is accessKeyId.
    public var signer: String?
    public var accessKeyId: String?
    /// "oauth_refresh" or "github_app": the value is long-lived; the gate mints short-lived tokens at tokenURL.
    public var processor: String?
    public var tokenURL: String?
    public var clientId: String?       // OAuth client id, or the GitHub App id
    public var mintBody: String?       // GitHub: {"repositories":["x"],"permissions":{"contents":"read"}}
    /// Stand-in 5.2, oauth_jwt_bearer only: the assertion's `aud` (the server's issuer identifier) and `sub`, when the
    /// server wants them other than the token URL and the client (RFC 7523; a Workload Authorization Grant).
    public var mintAudience: String?
    public var mintSubject: String?
    /// S2: hold each request for a human decision; `approveRemember` seconds skips asking again (max 3600).
    public var approve: Bool = false
    public var approveRemember: Int = 0
    /// Stand-in 8 `writes`: hold only requests that are not reads (`approve` holds every one).
    public var approveWrites: Bool = false
    /// SPEC 8.2: the user marked this key "always ask": no pass answer approves it, only the person's own, and no
    /// answer for it is remembered. Valid only on a grant that shows cards (`asksForApproval`).
    public var alwaysAsk: Bool = false
    /// Whether any request with this grant can be held for a card: every one, the writes, or an "ask" operation.
    public var asksForApproval: Bool { approve || approveWrites || operations.contains { $0.policy == "ask" } }
    /// S16: more headers the gate adds whenever this grant is used (templates, like `format`), and the other keys'
    /// values the templates read with `{key:NAME}`.
    public var headers: [String: String] = [:]
    public var extra: [String: String] = [:]
    /// N1: text before the placeholder so an SDK that checks a key's shape accepts it (`sk-proj-`, `ghp_`). The
    /// part the gate looks for stays `hp_NAME_<24>`, which secret scanners can allowlist by that pattern.
    public var placeholderPrefix: String = ""
    /// N11: the user's note on the key ("staging only", "read-only token"), shown to agents by list_keys.
    public var note: String?
    /// S12: imported API operations with their own policy (allow, ask, block), matched by method and path template.
    public var operations: [ApiOperation] = []
    /// Stand-in C41: "pass" when the request bodies this key's site carries may quote handles (an agent's transcript),
    /// forwarded as they are and never swapped; "refuse" or nil refuses a handle in a body.
    public var bodyHandles: String?
    /// Stand-in 5.2, a query site: the handle stands as the whole value of this one query parameter, and the gate puts
    /// the percent-encoded value there. nil: a header site.
    public var query: String?
    /// Stand-in 5.3: path scopes this key is never used on, whatever `pathPrefixes` allows, matched the way an upstream
    /// might read the path (GrantChain.denied). Up to 64.
    public var denyPaths: [String] = []
    /// Stand-in 7.5: JSON members whose string values this key's responses never show (a credential an upstream hands
    /// out with no prefix). nil: none; never empty.
    public var withholdFields: [String]?
    /// Stand-in 5.2, a SigV4 site: the swap point signs with this access key id and the value (the secret access
    /// key); the agent signs with its handle as the access key id and any secret, and that signature is dropped.
    public struct SigV4Site: Codable, Equatable, Sendable {
        public var accessKeyId: String, region: String, service: String
        public init(accessKeyId: String, region: String, service: String) { self.accessKeyId = accessKeyId; self.region = region; self.service = service }
    }
    public var sigv4Site: SigV4Site?
    /// Stand-in 5.2, a Basic site (git over HTTPS): the consumer logs in as this username with the handle as its
    /// password; the swap point sends the value as the password instead.
    public var basicUsername: String?

    enum CodingKeys: String, CodingKey {
        case name, value, hosts, header, format, methods, pathPrefixes, perMinute, hours, hoursTZ, quota, expiresAt, env, baseEnv, basePath, signer, accessKeyId, processor, tokenURL, clientId, mintBody, mintAudience, mintSubject, approve, approveRemember, approveWrites, alwaysAsk, headers, extra, placeholderPrefix, note, operations, bodyHandles, query, denyPaths, withholdFields, sigv4Site, basicUsername
    }

    public init(name: String, value: String, hosts: [String]) { self.name = name; self.value = value; self.hosts = hosts }

    struct AnyKey: CodingKey { var stringValue: String; var intValue: Int?; init(stringValue: String) { self.stringValue = stringValue }; init?(intValue: Int) { nil } }

    public init(from d: Decoder) throws {
        // Closed world: an unknown member (a misspelt "approve") is refused, never ignored, so a typo cannot turn a
        // limit or an approval off.
        let unknown = try d.container(keyedBy: AnyKey.self).allKeys.map(\.stringValue).filter { CodingKeys(stringValue: $0) == nil }
        guard unknown.isEmpty else {
            throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "unknown grant member \(unknown.sorted().joined(separator: ", "))"))
        }
        let c = try d.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        value = try c.decode(String.self, forKey: .value)
        hosts = try c.decode([String].self, forKey: .hosts)
        header = try c.decodeIfPresent(String.self, forKey: .header) ?? "Authorization"
        format = try c.decodeIfPresent(String.self, forKey: .format) ?? "Bearer {value}"
        methods = try c.decodeIfPresent([String].self, forKey: .methods) ?? []
        pathPrefixes = try c.decodeIfPresent([String].self, forKey: .pathPrefixes) ?? []
        perMinute = try c.decodeIfPresent(Int.self, forKey: .perMinute) ?? 0
        hours = try c.decodeIfPresent(String.self, forKey: .hours)
        hoursTZ = try c.decodeIfPresent(String.self, forKey: .hoursTZ)
        quota = try c.decodeIfPresent(Int.self, forKey: .quota) ?? 0
        // There is no zero limit: absent means none; 0 or below is refused (one reader would take 0 as "none allowed").
        for (k, v) in [("quota", try c.decodeIfPresent(Int.self, forKey: .quota)), ("perMinute", try c.decodeIfPresent(Int.self, forKey: .perMinute))] {
            if let v, v <= 0 { throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "\(k) must be a positive number; leave it out for no limit")) }
        }
        expiresAt = try c.decodeIfPresent(Date.self, forKey: .expiresAt)
        env = try c.decodeIfPresent(String.self, forKey: .env)
        baseEnv = try c.decodeIfPresent(String.self, forKey: .baseEnv)
        basePath = try c.decodeIfPresent(String.self, forKey: .basePath) ?? ""
        signer = try c.decodeIfPresent(String.self, forKey: .signer)
        accessKeyId = try c.decodeIfPresent(String.self, forKey: .accessKeyId)
        processor = try c.decodeIfPresent(String.self, forKey: .processor)
        tokenURL = try c.decodeIfPresent(String.self, forKey: .tokenURL)
        clientId = try c.decodeIfPresent(String.self, forKey: .clientId)
        mintBody = try c.decodeIfPresent(String.self, forKey: .mintBody)
        mintAudience = try c.decodeIfPresent(String.self, forKey: .mintAudience)
        mintSubject = try c.decodeIfPresent(String.self, forKey: .mintSubject)
        headers = try c.decodeIfPresent([String: String].self, forKey: .headers) ?? [:]
        extra = try c.decodeIfPresent([String: String].self, forKey: .extra) ?? [:]
        placeholderPrefix = try c.decodeIfPresent(String.self, forKey: .placeholderPrefix) ?? ""
        note = try c.decodeIfPresent(String.self, forKey: .note)
        operations = try c.decodeIfPresent([ApiOperation].self, forKey: .operations) ?? []
        bodyHandles = try c.decodeIfPresent(String.self, forKey: .bodyHandles)
        query = try c.decodeIfPresent(String.self, forKey: .query)
        denyPaths = try c.decodeIfPresent([String].self, forKey: .denyPaths) ?? []
        withholdFields = try c.decodeIfPresent([String].self, forKey: .withholdFields)
        sigv4Site = try c.decodeIfPresent(SigV4Site.self, forKey: .sigv4Site)
        basicUsername = try c.decodeIfPresent(String.self, forKey: .basicUsername)
        approve = try c.decodeIfPresent(Bool.self, forKey: .approve) ?? false
        approveRemember = try c.decodeIfPresent(Int.self, forKey: .approveRemember) ?? 0
        approveWrites = try c.decodeIfPresent(Bool.self, forKey: .approveWrites) ?? false
        alwaysAsk = try c.decodeIfPresent(Bool.self, forKey: .alwaysAsk) ?? false
    }
}

public enum HostName {
    /// Lowercase, no trailing dots, ASCII only, no port, no userinfo. nil = refuse (fail closed).
    /// Docker Sandboxes leaked real tokens through capitalisation and a trailing dot (release 0.47.0).
    public static func normalize(_ raw: String) -> String? {
        var h = raw.lowercased()
        if h.contains("@") || h.contains("/") || h.contains("\\") || h.contains("%") { return nil }
        if let colon = h.lastIndex(of: ":") {
            guard h[h.index(after: colon)...].allSatisfy(\.isNumber) else { return nil }
            h = String(h[..<colon])
        }
        while h.hasSuffix(".") { h.removeLast() }
        // ponytail: ASCII only; IDN hosts are refused rather than punycoded. Add IDNA when someone needs one.
        guard !h.isEmpty, h.unicodeScalars.allSatisfy({ $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "." || $0 == "-") }),
              !h.hasPrefix("."), !h.contains("..") else { return nil }
        return h
    }
}

public struct Request: Sendable {
    public var method: String
    public var host: String
    public var path: String          // path plus query, starting with "/"
    public var headers: [(String, String)]
    public var body: Data
    /// Stand-in 8: a person approved this exact request, so it is decided again without holding it.
    public var approved = false
    public init(method: String, host: String, path: String, headers: [(String, String)], body: Data) {
        self.method = method; self.host = host; self.path = path; self.headers = headers; self.body = body
    }
}

public enum Decision: Equatable, Sendable {
    case forward(headers: [String: String], grant: String?)
    /// A query site: the target changes too (the value in its parameter); `path` is what goes upstream.
    case forwardTo(path: String, headers: [String: String], grant: String)
    /// Stand-in 7.6: `code` is the STI-Refusal code; `retryAfter` (seconds) goes out as Retry-After on a 429.
    case refuse(status: Int, reason: String, code: String = "out-of-scope", retryAfter: Int? = nil)
}

/// The swap point. Holds values in memory only. Every decision is fail closed.
public final class Gate: @unchecked Sendable {
    public private(set) var grants: [String: Grant] = [:]          // by name
    /// Stand-in 5.1: the live handle of each key (handle -> name, minted when), and handles that ran past the TTL,
    /// which answer `expired` rather than `unknown-handle`. A rotated handle is dropped from both.
    private var handles: [String: (name: String, at: Date)] = [:]
    private var stale: [String: String] = [:]
    /// Seconds a handle lives (the harness's `handle_ttl`); 0 for no limit, as in the gate today.
    public let handleTTL: TimeInterval
    private var recent: [String: [Date]] = [:]
    private var sent: [String: Int] = [:]
    /// Whether `sent` started from a receipt log (`restoreQuotas`): a quota then spans restarts.
    private var quotaFromLog = false
    private let lock = NSLock()
    /// Set for a swap point that takes remote consumers (grants and DPoP proofs, Stand-in 7.4 step 4).
    public var remote: GateRemote?
    /// A Stand-in handle (5.1, with its lookarounds), or the legacy `hp_NAME_<24>` for names a handle cannot hold.
    public static let pattern = try! NSRegularExpression(
        pattern: "(?<![A-Za-z0-9])(sti1_)[A-Z][A-Z0-9_]{0,63}_[A-Za-z0-9]{30}(?![A-Za-z0-9])|(?<![A-Za-z0-9])(hp_)[A-Za-z0-9_]+?_[A-Za-z0-9]{24}")

    public init(grants list: [Grant], handleTTL: TimeInterval = 0, now: Date = Date()) throws {
        self.handleTTL = handleTTL
        for var g in list {
            // HostName.normalize drops a port, which for a grant would mean 443 on another origin (lesson 4).
            if let why = KeyRule.portRefusal(g.hosts) { throw GateError.badIntake("\(g.name): \(why)") }
            guard [nil, "refuse", "pass"].contains(g.bodyHandles) else { throw GateError.badIntake("\(g.name): body_handles is refuse or pass") }
            if let q = g.query {
                guard q.range(of: "^[A-Za-z0-9_.-]{1,64}$", options: .regularExpression) != nil else { throw GateError.badIntake("\(g.name): a query parameter name is 1 to 64 of A-Z a-z 0-9 _ . -") }
                // A signer or a minter computes a header; a query site carries the value itself.
                guard g.signer == nil, g.processor == nil, g.headers.isEmpty else { throw GateError.badIntake("\(g.name): a query site takes no signer, minter or extra headers") }
            }
            if let s = g.sigv4Site {
                guard s.accessKeyId.range(of: "^[A-Z0-9]{16,128}$", options: .regularExpression) != nil,
                      [s.region, s.service].allSatisfy({ $0.range(of: "^[a-z0-9-]{1,32}$", options: .regularExpression) != nil }) else {
                    throw GateError.badIntake("\(g.name): a SigV4 site is an access key id of 16 to 128 of A-Z 0-9, and a region and service of 1 to 32 of a-z 0-9 -")
                }
                guard g.query == nil, g.signer == nil, g.processor == nil, g.headers.isEmpty else { throw GateError.badIntake("\(g.name): a SigV4 site is the whole site") }
            }
            if let u = g.basicUsername {
                guard (1...256).contains(u.utf8.count), u.utf8.allSatisfy({ $0 >= 0x20 && $0 <= 0x7E && $0 != 0x3A }) else {
                    throw GateError.badIntake("\(g.name): a Basic username is 1 to 256 printable characters other than :")
                }
                guard g.value.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else { throw GateError.badIntake("\(g.name): a Basic value holds no control character") }
                guard g.query == nil, g.signer == nil, g.processor == nil, g.sigv4Site == nil, g.headers.isEmpty, g.header.lowercased() == "authorization" else {
                    throw GateError.badIntake("\(g.name): a Basic site is the whole site")
                }
            }
            guard g.denyPaths.count <= 64, g.denyPaths.allSatisfy(GrantChain.denyPattern) else {
                throw GateError.badIntake("\(g.name): deny_paths is up to 64 plain paths, * only as a whole segment")
            }
            if let w = g.withholdFields {
                guard (1...64).contains(w.count), w.allSatisfy({ $0.range(of: "^[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil }) else {
                    throw GateError.badIntake("\(g.name): withhold_fields is 1 to 64 names, each 1 to 64 of A-Z a-z 0-9 _ -")
                }
            }
            g.hosts = try g.hosts.map {
                guard let h = HostName.normalize($0) else { throw GateError.badHost($0) }
                return h
            }
            guard !g.hosts.isEmpty else { throw GateError.noHosts(g.name) }
            guard g.value.count >= 8 else { throw GateError.shortValue(g.name) }
            guard g.format.contains("{value}") else { throw GateError.badFormat(g.name) }
            // 1.0.3: it ends in - or _, so the handle after it is still found (its pattern wants no letter or digit before).
            guard g.placeholderPrefix.range(of: "^([A-Za-z0-9_-]{0,15}[_-])?$", options: .regularExpression) != nil else { throw GateError.badIntake("\(g.name): its handle prefix must end in - or _. Set it again: hushporter rule \(g.name) placeholder-prefix PREFIX (or none)") }
            // The same for the format around it, unless the gate builds the header itself (the agent then sends the handle alone).
            if !Template.isBuilt(g.format), g.format.range(of: g.placeholderPrefix.isEmpty ? "[A-Za-z0-9]\\{value\\}|\\{value\\}[A-Za-z0-9]" : "\\{value\\}[A-Za-z0-9]", options: .regularExpression) != nil {
                throw GateError.badIntake("\(g.name): its format has a letter or a digit right next to {value}, so the gate cannot find the handle. Set it again: hushporter rule \(g.name) format 'Bearer {value}' (or as the API wants it)")
            }
            // S16: every template must render with what was handed over, and no extra header may carry a placeholder.
            for t in [g.format] + Array(g.headers.values) {
                do { _ = try Template.render(t, value: g.value, extra: g.extra) } catch { throw GateError.badFormat(g.name) }
            }
            guard g.extra.values.allSatisfy({ $0.count >= 8 }) else { throw GateError.shortValue(g.name) }
            if g.processor != nil, let why = Gate.mintRefusal(g) { throw GateError.badIntake("\(g.name): \(why)") }
            if let sgn = g.signer {
                switch sgn {
                case "sigv4": guard !(g.accessKeyId ?? "").isEmpty else { throw GateError.badFormat(g.name) }
                case "hmac_sha256", "jwt_hs256": break
                default: throw GateError.badFormat(g.name)
                }
            }
            // Stand-in 5.3: hours are two digits each ("09-17"), and a zone is a real IANA name, given only with hours.
            if let h = g.hours {
                let p = h.split(separator: "-").map(String.init)
                guard h.range(of: #"^\d\d-\d\d$"#, options: .regularExpression) != nil, let a = Int(p[0]), let b = Int(p[1]),
                      (0...24).contains(a), (0...24).contains(b), a != b else { throw GateError.badFormat(g.name) }
            }
            if let z = g.hoursTZ { guard g.hours != nil, TimeZone(identifier: z) != nil else { throw GateError.badFormat(g.name) } }
            g.methods = g.methods.map { $0.uppercased() }
            guard g.operations.allSatisfy({ ["allow", "ask", "block"].contains($0.policy) && $0.path.hasPrefix("/") }) else { throw GateError.badFormat(g.name) }
            // SPEC 8.2: "always ask" with no card to ask on would promise what it cannot keep.
            if g.alwaysAsk, !g.asksForApproval { throw GateError.badIntake("\(g.name): always_ask needs approval writes or each") }
            grants[g.name] = g
            handles[Gate.makePlaceholder(g.name)] = (g.name, now)
        }
        needles = ScrubNeedles(secrets: secrets)
    }

    /// P4: every grant's value and extra values in every scrub form, built once; each response gets a fresh Scrubber
    /// over them (two per request before, each rebuilding every form of every key).
    private var needles: ScrubNeedles?
    private var secrets: [(name: String, value: String)] {
        grants.values.flatMap { g in [(name: g.name, value: g.value)] + g.extra.map { (name: $0.key, value: $0.value) } }
    }

    /// For `Approvals.headerKey`: the header a grant's handle goes in, and whether the grant signs SigV4.
    public func approvalHeaders(_ name: String) -> (site: String?, sigv4: Bool) {
        guard let g = grants[name] else { return (nil, false) }
        return (g.header, g.signer == "sigv4" || g.sigv4Site != nil)
    }

    /// What the agent is given: the prefix (N1) and the handle the gate looks for. Past the TTL a key gets a new
    /// handle here (Stand-in 6: reading the manifest after `handle_exp` gives a new one); the old one reads `expired`.
    public func placeholder(for name: String, now: Date = Date()) -> String? {
        guard let g = grants[name] else { return nil }
        return lock.withLock { () -> String? in
            guard var h = handles.first(where: { $0.value.name == name })?.key else { return nil }
            if handleTTL > 0, let at = handles[h]?.at, now >= at.addingTimeInterval(handleTTL) {
                handles[h] = nil
                // Bounded: past it, older expired handles read `unknown-handle`, which is still a refusal.
                if stale.count >= 4096 { stale.removeAll() }
                stale[h] = name
                h = Gate.makePlaceholder(name)
                handles[h] = (name, now)
            }
            return g.placeholderPrefix + h
        }
    }

    /// When the key's current handle stops working (`handle_exp`); nil without a TTL.
    public func handleExpiry(for name: String, now: Date = Date()) -> Date? {
        guard handleTTL > 0, let h = placeholder(for: name, now: now) else { return nil }
        let bare = String(h.dropFirst(grants[name]?.placeholderPrefix.count ?? 0))
        return lock.withLock { handles[bare]?.at.addingTimeInterval(handleTTL) }
    }

    /// Stand-in 6: a rotated handle stops at once (`unknown-handle`); the key gets a new one. false for no such key.
    @discardableResult
    public func rotate(_ name: String, now: Date = Date()) -> Bool {
        guard grants[name] != nil else { return false }
        lock.withLock {
            handles = handles.filter { $0.value.name != name }
            stale = stale.filter { $0.value != name }
            handles[Gate.makePlaceholder(name)] = (name, now)
        }
        return true
    }

    enum HandleState { case live(String), expired(String), unknown }

    func lookup(_ handle: String, now: Date) -> HandleState {
        lock.withLock {
            if let e = handles[handle] {
                return handleTTL > 0 && now >= e.at.addingTimeInterval(handleTTL) ? .expired(e.name) : .live(e.name)
            }
            return stale[handle].map(HandleState.expired) ?? .unknown
        }
    }

    static let base62 = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")

    /// Stand-in 5.1: `sti1_NAME_<24 random><6 check>`, from the CSPRNG and never from the value. A name a handle
    /// cannot hold (lowercase, a leading `_`; the vault allows both) gets the legacy `hp_NAME_<24>`.
    static func makePlaceholder(_ name: String) -> String {
        // L8: rejection sampling, so every character is equally likely (byte % 62 favoured the first 8 by 1/256).
        var out = ""
        while out.count < 24 {
            var bytes = [UInt8](repeating: 0, count: 32)
            precondition(SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess)
            for b in bytes where b < 248 && out.count < 24 { out.append(base62[Int(b) % base62.count]) }
        }
        guard name.range(of: "^[A-Z][A-Z0-9_]{0,63}$", options: .regularExpression) != nil else { return "hp_\(name)_" + out }
        return "sti1_\(name)_" + out + handleCheck(name: name, random: out)
    }

    /// The first 8 bytes of SHA-256 over `sti1_NAME_RANDOM`, big endian, modulo 62^6, as six base62 digits.
    static func handleCheck(name: String, random: String) -> String {
        let d = Array(SHA256.hash(data: Data("sti1_\(name)_\(random)".utf8)))
        var x = d.prefix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) } % 56_800_235_584   // 62^6
        var s = ""
        for _ in 0..<6 { s = String(base62[Int(x % 62)]) + s; x /= 62 }
        return s
    }

    /// Stand-in 7.4 (C33): a request that asks to change protocol: an `Upgrade` header, `HTTP2-Settings` (h2c), or
    /// `upgrade` listed in `Connection`. It is never forwarded: what the connection turns into is not checked.
    public static func wantsUpgrade(_ headers: [(String, String)]) -> Bool {
        headers.contains { h in
            let n = fieldText(h.0)
            return n == "upgrade" || n == "http2-settings"
                || (n == "connection" && h.1.split(separator: ",", omittingEmptySubsequences: false).contains { fieldText(String($0)) == "upgrade" })
        }
    }

    /// C44 (16.15): a header value read as bytes: only spaces and tabs are trimmed and only A to Z fold. A no-break
    /// space or a Latin-1 capital is not what the upstream's reader would treat them as.
    public static func fieldText(_ v: String) -> String {
        var u = Substring(v).utf8.drop { $0 == 0x20 || $0 == 0x09 }
        while let l = u.last, l == 0x20 || l == 0x09 { u = u.dropLast() }
        return String(decoding: u.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 32 : $0 }, as: UTF8.self)
    }

    /// C45 (16.15, RFC 9110 7.6.1): the headers for this hop only (and Expect, which the swap point answered) and every
    /// header a Connection header names are dropped before the decision, so the request is judged as it goes on.
    /// Proxy-Authorization stays: Gate.decide searches it for handles and never sends it on.
    public static func forThisHop(_ headers: [(String, String)]) -> [(String, String)] {
        let hop: Set<String> = ["connection", "keep-alive", "transfer-encoding", "upgrade", "proxy-connection", "te", "trailer", "host",
                                "content-length", "expect", "accept-encoding"]
        var named: Set<String> = []
        for h in headers where fieldText(h.0) == "connection" {
            for t in h.1.split(separator: ",", omittingEmptySubsequences: false) { named.insert(fieldText(String(t))) }
        }
        return headers.filter { h in
            let n = fieldText(h.0)
            return n == "proxy-authorization" || !hop.contains(n) && !named.contains(n)
        }
    }

    static func found(in s: String) -> [String] {
        pattern.matches(in: s, range: NSRange(s.startIndex..., in: s)).compactMap { Range($0.range, in: s).map { String(s[$0]) } }
    }

    public func decide(_ r: Request, now: Date = Date()) -> Decision {
        var consumer = ""
        return decide(r, now: now, consumer: &consumer)
    }

    /// `consumer` (Stand-in 9): `local`, or `remote` for a request with `STI-Grant` or on a relay, known from the start;
    /// `grant:AGENT:JTI` once the grant and its proof verified.
    public func decide(_ r: Request, now: Date = Date(), consumer: inout String) -> Decision {
        consumer = r.headers.contains { $0.0.lowercased() == "sti-grant" } || remote?.relay == true ? "remote" : "local"
        // Stand-in 7.4: methods that are never forwarded, and a body where none belongs.
        if ["TRACE", "CONNECT"].contains(r.method.uppercased()) || r.method != r.method.uppercased() {
            return .refuse(status: 400, reason: "\(Gate.named(r.method)) is never forwarded", code: "bad-request")
        }
        if ["GET", "HEAD"].contains(r.method), !r.body.isEmpty { return .refuse(status: 400, reason: "a body on \(r.method)", code: "bad-request") }
        if r.headers.filter({ $0.0.lowercased() == "content-type" }).count > 1 {
            return .refuse(status: 400, reason: "Content-Type is sent more than once", code: "bad-request")
        }
        // A port is another origin, even the default one: the host is the bound name and nothing else.
        if r.host.contains(":") { return .refuse(status: 403, reason: "a host with a port is another origin than the bound host", code: "host-not-bound") }
        guard let host = HostName.normalize(r.host) else { return .refuse(status: 400, reason: "bad host", code: "bad-host") }
        // Stand-in 7.4: only exact targets go out, scoped or not: no dot segment, fragment or empty query.
        // Plain ASCII only, as RFC 9112 has it: every rule below reads the target as text, and Swift takes `?` with a
        // combining mark after it for one character that is no `?`, so a rule on the path or the method could miss it.
        if !Gate.isASCIITarget(r.path) {
            return .refuse(status: 403, reason: "the target holds a control character or one outside ASCII; percent-encode it", code: "path-not-plain")
        }
        if r.path.contains("#") || r.path.hasSuffix("?")
            || r.path.split(separator: "?", maxSplits: 1).first.map({ $0.split(separator: "/", omittingEmptySubsequences: false).contains {
                   // A dot segment, written plainly or percent-encoded (%2e, %2E, %2e%2e, .%2e).
                   let seg = $0.lowercased().replacingOccurrences(of: "%2e", with: ".")
                   return seg == "." || seg == ".."
               } }) == true {
            return .refuse(status: 403, reason: "the target is not exact (a dot segment, a fragment or an empty query)", code: "path-not-plain")
        }
        guard grants.values.contains(where: { $0.hosts.contains(host) }) else {
            // C51: the host is not repeated; the agent typed it, and may have typed a value there.
            return .refuse(status: 403, reason: "no key is bound to this host", code: "host-not-bound")
        }
        // The placeholder may appear in exactly one place: the bound header of its grant.
        // Never swapped there, so seeing one means something is steering the request: refuse.
        // A handle in the body is refused, unless the key whose site this request uses says its bodies may quote
        // them (C41 "pass"): then every one goes out as it is, never swapped. No site handle, no pass.
        if !r.body.isEmpty, !Gate.found(in: String(decoding: Gate.searchable(r), as: UTF8.self)).isEmpty, siteGrant(r, now: now)?.bodyHandles != "pass" {
            return .refuse(status: 403, reason: "placeholder in request body", code: "handle-outside-site")
        }
        // Step 4, remote: a request with STI-Grant carries a grant chain and a DPoP proof; both are checked before any
        // key is looked at. A relay takes nothing without one.
        var links: [GrantChain.Link]? = nil
        let header = { (n: String) in r.headers.first { $0.0.lowercased() == n }?.1 }
        if let chain = header("sti-grant") {
            guard let remote else { return .refuse(status: 401, reason: "this swap point takes no grants", code: "consumer-proof") }
            let (ok, why) = remote.verify(chain: chain, proof: header("dpop"), method: r.method, host: host, target: r.path,
                                          body: r.body, contentType: header("content-type"), now: now, fresh: !r.approved)
            guard let ok else { return .refuse(status: 401, reason: why ?? "grant refused", code: "consumer-proof") }
            let handles = r.headers.reduce(0) { $0 + Encoded.handles($1.1).count } + Gate.found(in: r.path).count
            guard handles > 0 else { return .refuse(status: 403, reason: "a remote request names a key by its handle", code: "out-of-grant") }
            links = ok
            if let leaf = ok.last { consumer = "grant:\(leaf.sub):\(leaf.jti)" }
        } else if remote?.relay == true {
            return .refuse(status: 401, reason: "a relay takes requests only with a grant and a proof", code: "consumer-proof")
        }
        let targetHits = Gate.found(in: r.path)
        if !targetHits.isEmpty { return querySite(r, host: host, hits: targetHits, links: links, now: now) }
        // Stand-in 5.2: a SigV4 site's request names the key by its handle in Credential=.
        if let auth = r.headers.first(where: { $0.0.lowercased() == "authorization" })?.1, let a = SigV4.agent(auth), !Gate.found(in: a.handle).isEmpty {
            switch lookup(a.handle, now: now) {
            case .unknown: return .refuse(status: 403, reason: "unknown placeholder", code: "unknown-handle")
            case .expired(let n): return .refuse(status: 403, reason: "\(n)'s handle expired; read the manifest for a new one", code: "expired")
            case .live(let n):
                guard let g = grants[n], g.sigv4Site != nil else { return .refuse(status: 403, reason: "\(n) is not a SigV4 key", code: "handle-outside-site") }
                return sigv4Site(r, g, region: a.region, service: a.service, host: host, links: links, now: now)
            }
        }
        if let auth = r.headers.first(where: { $0.0.lowercased() == "authorization" })?.1, auth.hasPrefix("AWS4-HMAC-SHA256") {
            return sigv4(r, host: host, auth: auth, links: links, now: now)
        }
        if r.path.contains("X-Amz-Signature") { return .refuse(status: 403, reason: "presigned URLs are not supported") }
        // Two handles in one request, wherever they are: refused before which header holds which is looked at.
        if r.headers.reduce(0, { $0 + Encoded.handles($1.1).count }) > 1 { return .refuse(status: 403, reason: "more than one placeholder", code: "one-handle") }
        var out: [String: String] = [:]
        var used: Grant?
        for (k, v) in r.headers {
            // A reflecting upstream answering a Range hands the value back a few bytes at a time, under every form.
            if ["range", "if-range"].contains(k.lowercased()) { continue }
            // Stand-in's own headers (STI-Grant, STI-Agent-Says, ...) are for the swap point, never the upstream.
            // C56: they are read for handles first; a handle is never at home there.
            if k.lowercased().hasPrefix("sti-") {
                if !Encoded.handles(v).isEmpty { return .refuse(status: 403, reason: "a handle in an STI-* header", code: "handle-outside-site") }
                continue
            }
            if links != nil && k.lowercased() == "dpop" { continue }
            let hits = Encoded.handles(v)
            // Proxy-Authorization is for the hop to the swap point: searched like any header, never sent on.
            if k.lowercased() == "proxy-authorization" {
                if !hits.isEmpty { return .refuse(status: 403, reason: "a handle in Proxy-Authorization", code: "handle-outside-site") }
                continue
            }
            if hits.isEmpty { out[k] = v; continue }
            // Stand-in 7.4 step 5: an unknown (or rotated, or wrong-check) handle, then an expired one.
            guard hits.count == 1 else { return .refuse(status: 403, reason: "unknown placeholder", code: "unknown-handle") }
            let name: String
            switch lookup(hits[0], now: now) {
            case .unknown: return .refuse(status: 403, reason: "unknown placeholder", code: "unknown-handle")
            case .expired(let n): return .refuse(status: 403, reason: "\(n)'s handle expired; read the manifest for a new one", code: "expired")
            case .live(let n): name = n
            }
            guard let g = grants[name] else { return .refuse(status: 403, reason: "unknown placeholder", code: "unknown-handle") }
            guard g.query == nil else { return .refuse(status: 403, reason: "\(name) goes in the \(g.query!) query parameter, not a header", code: "handle-outside-site") }
            // A SigV4 key is only ever signed with: its value is the secret access key, which never goes on the wire.
            guard g.sigv4Site == nil else { return .refuse(status: 403, reason: "\(name) is a SigV4 key: sign the request with its handle as the access key id", code: "site-shape") }
            guard k.caseInsensitiveCompare(g.header) == .orderedSame else {
                return .refuse(status: 403, reason: "\(name) is only allowed in \(g.header)", code: "handle-outside-site")
            }
            if let u = g.basicUsername {
                guard v == "Basic " + Data("\(u):\(g.placeholderPrefix + hits[0])".utf8).base64EncodedString() else {
                    return .refuse(status: 403, reason: "\(name) is a Basic login as \(u) with the handle as the password", code: "site-shape")
                }
                guard used == nil else { return .refuse(status: 403, reason: "more than one placeholder", code: "one-handle") }
                guard r.headers.filter({ $0.0.lowercased() == "authorization" }).count == 1 else {
                    return .refuse(status: 403, reason: "a second Authorization header next to \(name)'s Basic login; send one", code: "site-shape")
                }
                if let refused = admit(g, r, host: host, links: links, now: now) { return refused }
                out[k] = "Basic " + Data("\(u):\(g.value)".utf8).base64EncodedString()
                used = g
                continue
            }
            let agentForm = Template.isBuilt(g.format) ? "{value}" : g.format
            guard v == agentForm.replacingOccurrences(of: "{value}", with: g.placeholderPrefix + hits[0]) else {
                return .refuse(status: 403, reason: "\(name) header has an unexpected shape", code: "site-shape")
            }
            guard used == nil else { return .refuse(status: 403, reason: "more than one placeholder", code: "one-handle") }
            // A second site header (or Authorization) next to the one with the placeholder: which one the upstream
            // reads is its choice, not the policy's.
            let site = r.headers.filter { $0.0.caseInsensitiveCompare(g.header) == .orderedSame || $0.0.lowercased() == "authorization" }
            guard site.count == 1 else {
                return .refuse(status: 403, reason: "a second \(site.last!.0) header next to the one with \(name)'s placeholder; send one", code: "site-shape")
            }
            if let refused = admit(g, r, host: host, links: links, now: now) { return refused }
            // Minted grants keep the placeholder here; the server swaps in the minted token or fails closed.
            if g.processor != nil { out[k] = v }
            else {
                do {
                    // S8: a signer turns the secret into what this one request needs; the secret itself never goes.
                    let used = try Signing.material(g, body: r.body, now: now)
                    out[k] = try Template.render(g.format, value: used, extra: g.extra, now: now)
                    for (h, t) in g.headers { out[h] = try Template.render(t, value: g.value, extra: g.extra, now: now) }
                } catch { return .refuse(status: 502, reason: "\(name): \(error)", code: "upstream") }
            }
            used = g
        }
        return .forward(headers: out, grant: used?.name)
    }

    /// After the site: the key's host, expiry, scope, rate, hours and quota, for a header site and a query site alike.
    func admit(_ g: Grant, _ r: Request, host: String, links: [GrantChain.Link]? = nil, now: Date) -> Decision? {
        guard g.hosts.contains(host) else { return .refuse(status: 403, reason: "\(g.name) is not bound to \(host)", code: "not-bound-here") }
        if let e = g.expiresAt, now >= e { return .refuse(status: 403, reason: "\(g.name) grant expired", code: "expired") }
        // Step 6: a remote request's path is plain whatever the key says, since every link's paths are judged on it.
        if links != nil, !Gate.plainPath(r.path) { return .refuse(status: 403, reason: "a remote request's path must be plain", code: "path-not-plain") }
        if let why = Gate.outOfScope(r, g) { return Gate.scopeRefusal(why) }
        if GrantChain.denied(r.path, g.denyPaths) { return .refuse(status: 403, reason: "\(g.name) is never used on this path (its deny_paths)", code: "out-of-scope") }
        // Step 7, every link: each must have a detail for this key that allows the origin, method and path. Every
        // detail that allows it applies (its limits below), whatever the order of the details.
        var applying: [(link: GrantChain.Link, detail: GrantChain.Detail, index: Int)] = []
        for link in links ?? [] {
            let a = GrantChain.allowing(link, name: g.name, origin: "https://\(host)", method: r.method, path: r.path)
            if a.isEmpty { return .refuse(status: 403, reason: "the grant does not allow \(Gate.named(r.method)) \(host) for \(g.name)", code: "out-of-grant") }
            applying += a.map { (link, $0.0, $0.1) }
        }
        // Stand-in 8: the strictest approval of the key and of every applying detail. A request that needs one is
        // checked against every limit but charged nothing, and is held (`Gate.held`); once approved it is decided
        // again and charged then, so a request that is not approved spends no quota.
        var level = g.approve || ApiOperation.match(g.operations, method: r.method, path: r.path)?.policy == "ask" ? 2 : (g.approveWrites ? 1 : 0)
        for a in applying { level = max(level, a.detail.approval.rank) }
        let hold = !r.approved && (level == 2 || (level == 1 && Gate.isWrite(method: r.method, headers: r.headers, path: r.path, body: r.body)))
        // Step 8: the key's limits, then each applying detail's, root first; nothing is charged unless all pass.
        lock.lock(); defer { lock.unlock() }
        let key = { () -> (refusal: Decision?, commit: () -> Void) in
            var commits: [() -> Void] = []
            if let h = g.hours, !Gate.within(hours: h, at: now, calendar: Gate.calendar(g.hoursTZ)) {
                return (.refuse(status: 403, reason: "\(g.name) may be used only between \(h) local time", code: "outside-hours"), {})
            }
            if g.perMinute > 0 {
                let window = (self.recent[g.name] ?? []).filter { now.timeIntervalSince($0) < 60 }
                if window.count >= g.perMinute {
                    return (.refuse(status: 429, reason: "\(g.name) rate limit", code: "rate-limited", retryAfter: max(1, Int((60 - now.timeIntervalSince(window.first ?? now)).rounded(.up)))), {})
                }
                commits.append { self.recent[g.name] = window + [now] }
            }
            if g.quota > 0 {
                if self.sent[g.name, default: 0] >= g.quota {
                    let span = self.quotaFromLog ? "in its receipt log" : "for this gate run; start the gate again to renew"
                    return (.refuse(status: 429, reason: "\(g.name) used its \(g.quota) requests \(span)", code: "quota", retryAfter: 3600), {})
                }
                commits.append { self.sent[g.name, default: 0] += 1 }
            }
            return (nil, { commits.forEach { $0() } })
        }
        if let remote, !applying.isEmpty { return remote.charge(applying, now: now, key: key, commit: !hold) ?? (hold ? Gate.held(g.name) : nil) }
        let k = key()
        if let r = k.refusal { return r }
        if hold { return Gate.held(g.name) }
        k.commit()
        return nil
    }

    /// 1.0.3: a request that sent nothing upstream (its token mint failed) gives back the quota it was charged. The
    /// receipt log still holds its forward line, so a gate that restores quotas from the log counts it after a restart.
    func giveBack(_ name: String) {
        lock.withLock { if (grants[name]?.quota ?? 0) > 0, let n = sent[name], n > 0 { sent[name] = n - 1 } }
    }

    /// The decision for a request waiting for a person: never sent to anyone, the server asks the approver.
    public static let heldCode = "approval-held"
    static func held(_ name: String) -> Decision { .refuse(status: 0, reason: name, code: heldCode) }

    /// Step 6's plain path: no dot segment in any spelling (`.`, `..`, `..;`), no `;`, no `%2e`, `%2f`, `%5c`, `%3b` or
    /// `%25` in any case, no `//`.
    static func plainPath(_ target: String) -> Bool {
        let path = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
        let l = path.lowercased()
        if ["%2e", "%2f", "%5c", "%3b", "%25"].contains(where: { l.contains($0) }) || l.contains("//") || l.contains("\\") { return false }
        return !path.split(separator: "/", omittingEmptySubsequences: false).contains { seg in
            let base = seg.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first ?? seg
            return base == "." || base == ".."
        }
    }

    /// Stand-in 5.2 and 7.4 step 3 and 5 for handles in the target: none in the path, one handle in headers and target
    /// together, a key with a query site, and exactly one parameter of that name (names compared percent-decoded),
    /// which is exactly NAME=PREFIX+HANDLE. The value goes there percent-encoded (encodeURIComponent); every other byte
    /// of the target stays.
    func querySite(_ r: Request, host: String, hits: [String], links: [GrantChain.Link]? = nil, now: Date) -> Decision {
        let parts = r.path.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 2, Gate.found(in: parts[0]).isEmpty else { return .refuse(status: 403, reason: "placeholder in the URL path", code: "handle-outside-site") }
        let inHeaders = r.headers.reduce(0) { $0 + Encoded.handles($1.1).count }
        guard hits.count + inHeaders == 1 else { return .refuse(status: 403, reason: "more than one placeholder", code: "one-handle") }
        let name: String
        switch lookup(hits[0], now: now) {
        case .unknown: return .refuse(status: 403, reason: "unknown placeholder", code: "unknown-handle")
        case .expired(let n): return .refuse(status: 403, reason: "\(n)'s handle expired; read the manifest for a new one", code: "expired")
        case .live(let n): name = n
        }
        guard let g = grants[name] else { return .refuse(status: 403, reason: "unknown placeholder", code: "unknown-handle") }
        guard let q = g.query else { return .refuse(status: 403, reason: "\(name) is only allowed in \(g.header)", code: "handle-outside-site") }
        let params = parts[1].split(separator: "&", omittingEmptySubsequences: false).map(String.init)
        let named = params.indices.filter { (params[$0].split(separator: "=", maxSplits: 1).first.map(String.init) ?? "").removingPercentEncoding == q }
        guard named.count == 1, params[named[0]] == "\(q)=\(g.placeholderPrefix)\(hits[0])" else {
            return .refuse(status: 403, reason: "\(name) must be the whole value of one \(q) parameter", code: "site-shape")
        }
        if let refused = admit(g, r, host: host, links: links, now: now) { return refused }
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()")
        guard let enc = g.value.addingPercentEncoding(withAllowedCharacters: unreserved) else { return .refuse(status: 403, reason: "\(name): the value cannot be encoded", code: "site-shape") }
        var out = params
        out[named[0]] = "\(q)=\(enc)"
        var headers: [String: String] = [:]
        for (k, v) in r.headers where !["range", "if-range", "proxy-authorization"].contains(k.lowercased()) && !k.lowercased().hasPrefix("sti-") && !(links != nil && k.lowercased() == "dpop") { headers[k] = v }
        return .forwardTo(path: parts[0] + "?" + out.joined(separator: "&"), headers: headers, grant: name)
    }

    /// The grant of the one live handle in the request's headers, the key whose site it uses, or nil. Only for the
    /// body_handles choice: the full site checks follow in decide.
    func siteGrant(_ r: Request, now: Date) -> Grant? {
        let hits = r.headers.flatMap { Gate.found(in: $0.1) }
        guard hits.count == 1, case .live(let name) = lookup(hits[0], now: now) else { return nil }
        return grants[name]
    }

    /// "09-18": from 09:00 to 17:59 local time; "22-06" runs across midnight. A malformed window allows nothing.
    /// The calendar hours are read in: the grant's zone, or this Mac's.
    static func calendar(_ tz: String?) -> Calendar {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = tz.flatMap(TimeZone.init(identifier:)) ?? .current
        return c
    }

    public static func within(hours: String, at: Date, calendar: Calendar = .current) -> Bool {
        let p = hours.split(separator: "-").compactMap { Int($0) }
        guard p.count == 2, (0...24).contains(p[0]), (0...24).contains(p[1]), p[0] != p[1] else { return false }
        let h = calendar.component(.hour, from: at)
        return p[0] < p[1] ? (h >= p[0] && h < p[1]) : (h >= p[0] || h < p[1])
    }

    /// S12: an imported operation set to "ask" is held for approval even when the grant itself is not.
    public func asks(grant: String, method: String, path: String) -> Bool {
        guard let g = grants[grant] else { return false }
        return g.approve || ApiOperation.match(g.operations, method: method, path: path)?.policy == "ask"
    }

    /// Method and path scopes (S3), for header and SigV4 grants alike. nil = in scope.
    /// The refusal for a scope reason from outOfScope, with its Stand-in code (an unreadable body is 415 encoded-body).
    static func scopeRefusal(_ why: String) -> Decision {
        if why.contains("path is not plain") { return .refuse(status: 403, reason: why, code: "path-not-plain") }
        if why.contains("cannot check") { return .refuse(status: 415, reason: why, code: "encoded-body") }
        if why.contains("method override") { return .refuse(status: 403, reason: why, code: "method-override") }
        return .refuse(status: 403, reason: why, code: "out-of-scope")
    }

    /// C6: a header that rewrites the path upstream (X-Original-URL, X-Rewrite-URL, X-Forwarded-Uri, X-Envoy-Original-Path;
    /// PHP reads `_` as `-`): a name that is url, uri or path, or ends in one after `-` or `_`. The checked path would not
    /// be the one the upstream acts on.
    static func rewritesPath(_ headers: [(String, String)]) -> Bool {
        headers.contains { h in
            let n = String(decoding: h.0.utf8.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 32 : $0 }, as: UTF8.self)
            return ["url", "uri", "path"].contains { n == $0 || n.hasSuffix("-" + $0) || n.hasSuffix("_" + $0) }
        }
    }

    /// A method as a refusal may name it. Any word is a method to HTTP, and the agent may have typed a value there (M10).
    static func named(_ method: String) -> String {
        ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"].contains(method) ? method : "this method"
    }

    static func outOfScope(_ r: Request, _ g: Grant) -> String? {
        if rewritesPath(r.headers) { return "\(g.name): path is not plain (a header rewrites the path upstream)" }
        let pathOnly = String(r.path.split(separator: "?", maxSplits: 1).first ?? "")
        if !g.operations.isEmpty, !isPlainPath(pathOnly) || hasControl(r.path) {
            return "\(g.name): path is not plain (dot segment, encoded dot or slash, //, ; or a control character)"
        }
        if !g.denyPaths.isEmpty, !Gate.plainPath(r.path) || hasControl(r.path) {
            return "\(g.name): path is not plain (dot segment, encoded dot or slash, //, ; or a control character)"
        }
        // Many frameworks take the real method from a header or a `_method` field, which would walk past a method
        // scope or an operation rule, and turn what an approval card shows as a read into a write (G1).
        // Stand-in 7.4 step 7, on every request that carries a handle: the body is read as UTF-8, so another coding or
        // charset is refused; on a Basic site one gzip member is taken (git), and the checks read what it decompresses to.
        var view = r
        if g.basicUsername != nil, let e = r.headers.first(where: { fieldText($0.0) == "content-encoding" })?.1, fieldText(e) == "gzip",
           r.headers.filter({ fieldText($0.0) == "content-encoding" }).count == 1, let d = Encoded.gunzip(r.body, max: Server.maxBody) {
            view.body = d
            view.headers.removeAll { fieldText($0.0) == "content-encoding" }
        }
        if let why = unreadableBody(view.headers) {
            return "\(g.name): the gate cannot check \(why) for a method override; send it uncompressed in UTF-8"
        }
        if overridesMethod(view) {
            return "\(g.name): method override is not allowed with an approval, a method scope or imported operations"
        }
        if ApiOperation.match(g.operations, method: r.method, path: r.path)?.policy == "block" {
            return "\(g.name): the user blocked \(Gate.named(r.method.uppercased())) on this path"
        }
        if !g.methods.isEmpty {
            if !g.methods.contains(r.method.uppercased()) { return "\(g.name) does not allow \(Gate.named(r.method))" }
        }
        if !g.pathPrefixes.isEmpty {
            // Upstreams resolve `..`, `%2e` and `%2f` after we compare, so a scoped path must already be plain.
            guard isPlainPath(pathOnly), !hasControl(r.path) else {
                return "\(g.name): path is not plain (dot segment, encoded dot or slash, //, ; or a control character)"
            }
            guard g.pathPrefixes.contains(where: { underPrefix(pathOnly, $0) }) else { return "\(g.name) does not allow this path" }
        }
        return nil
    }

    /// G3: a prefix matches whole segments only: "/user" covers "/user" and "/user/repos", never "/users".
    static func underPrefix(_ path: String, _ prefix: String) -> Bool {
        guard path.hasPrefix(prefix) else { return false }
        return prefix.hasSuffix("/") || path.count == prefix.count || path.dropFirst(prefix.count).first == "/"
    }

    /// No `.`/`..` segment or one that starts with `..` (`..;`), no `;` (path parameters Tomcat and Spring strip
    /// before routing), no `//`, backslash, or encoded dot, slash, backslash or semicolon.
    static func isPlainPath(_ p: String) -> Bool {
        let l = p.lowercased()
        if l.contains("//") || l.contains("\\") || l.contains(";") { return false }
        // %25 too: an encoded percent decodes to %2e or %2f at an upstream that decodes twice.
        if ["%2e", "%2f", "%5c", "%3b", "%25"].contains(where: { l.contains($0) }) { return false }
        return !p.split(separator: "/", omittingEmptySubsequences: false).contains { $0 == "." || $0.hasPrefix("..") }
    }

    /// Stand-in 7.4 step 3: a body is searched as it is, or, with `Content-Encoding: gzip` and one clean gzip member, as
    /// what it decompresses to.
    static func searchable(_ r: Request) -> Data {
        let enc = r.headers.filter { fieldText($0.0) == "content-encoding" }
        guard enc.count == 1, fieldText(enc[0].1) == "gzip", let d = Encoded.gunzip(r.body, max: Server.maxBody) else { return r.body }
        return d
    }

    static func isASCIITarget(_ s: String) -> Bool { s.utf8.allSatisfy { $0 >= 0x20 && $0 < 0x7F } }
    static func hasControl(_ s: String) -> Bool { s.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F } }

    static func overridesMethod(_ r: Request) -> Bool { overridesMethod(headers: r.headers, path: r.path, body: r.body) }

    /// A header or a `_method` field (query, form, JSON, multipart) that a framework reads as the real method.
    /// Why the gate cannot read a request body for an override: compressed, or in a charset other than UTF-8.
    static func unreadableBody(_ headers: [(String, String)]) -> String? {
        // C44: every Content-Encoding header and every member of its list counts; a charset parameter of every
        // Content-Type counts too, an empty or a repeated one as well.
        for h in headers where fieldText(h.0) == "content-encoding" {
            for m in h.1.split(separator: ",", omittingEmptySubsequences: false) {
                let e = fieldText(String(m))
                if !e.isEmpty, e != "identity" { return "a \(e) body" }
            }
        }
        for h in headers where fieldText(h.0) == "content-type" {
            for part in h.1.split(separator: ";", omittingEmptySubsequences: false).dropFirst() {
                let kv = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                guard fieldText(String(kv[0])) == "charset" else { continue }
                let v = fieldText(kv.count > 1 ? String(kv[1]) : "").trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                if !["utf-8", "utf8", "us-ascii"].contains(v) { return "a body in charset \(v)" }
            }
        }
        return nil
    }

    static func phpFieldName(_ raw: String) -> String {
        var n = String(raw.drop(while: \.isWhitespace))
        if let open = n.firstIndex(of: "["), open > n.startIndex, n[open...].contains("]") {
            n = String(n[..<open])
        }
        return n.map { ($0 == " " || $0 == "." || $0 == "[") ? "_" : $0 }
            .map(String.init).joined().trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    static func tolerantPercentDecode(_ s: String) -> String {
        let bytes = Array(s.utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count)
        func hex(_ b: UInt8) -> UInt8? {
            switch b {
            case 0x30...0x39: b - 0x30
            case 0x41...0x46: b - 0x41 + 10
            case 0x61...0x66: b - 0x61 + 10
            default: nil
            }
        }
        var i = 0
        while i < bytes.count {
            if bytes[i] == 0x25, i + 2 < bytes.count, let hi = hex(bytes[i + 1]), let lo = hex(bytes[i + 2]) {
                out.append((hi << 4) | lo)
                i += 3
            } else {
                out.append(bytes[i])
                i += 1
            }
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func jsonHasMethodKey(_ v: Any, depth: Int = 0) -> Bool {
        if depth > 64 { return true }
        if let dict = v as? [String: Any] {
            for (k, x) in dict {
                if phpFieldName(k) == "_method" || jsonHasMethodKey(x, depth: depth + 1) { return true }
            }
        } else if let arr = v as? [Any] {
            for x in arr where jsonHasMethodKey(x, depth: depth + 1) { return true }
        }
        return false
    }

    static func overridesMethod(headers: [(String, String)], path: String, body: Data) -> Bool {
        if unreadableBody(headers) != nil { return true }
        // Bytes that are not UTF-8 cannot be read for an override either (a "JSON" body that is binary).
        if String(data: body, encoding: .utf8) == nil { return true }
        if headers.contains(where: { let n = $0.0.lowercased(); return n.contains("method") && n != "access-control-request-method" }) { return true }
        let query = path.split(separator: "?", maxSplits: 1).dropFirst().first.map(String.init) ?? ""
        // Stand-in 1.0.2: the Go swap point's rules, so this gate refuses at least what that one does.
        let contentType = headers.first(where: { $0.0.lowercased() == "content-type" })?.1 ?? ""
        if MethodOverride.found(query: query, contentType: contentType, body: body) { return true }
        let hasNul = body.contains(0)
        let cleanBody = hasNul ? body.filter { $0 != 0 } : body
        let bodyText = String(decoding: cleanBody, as: UTF8.self)
        if headers.contains(where: { $0.0.lowercased() == "content-type" && $0.1.lowercased().contains("multipart/") }),
           partNamesMethod(bodyText.lowercased()) { return true }
        // Parse JSON bodies (strip optional UTF-8 BOM; only parse cleanBody separately when NUL bytes were present)
        // to catch JSON Unicode escapes (\u006d, etc.) without double-parsing clean multi-MB payloads.
        let candidates: [Data] = hasNul ? [body, cleanBody] : [body]
        for rawCandidate in candidates where !rawCandidate.isEmpty {
            let candidate: Data = rawCandidate.starts(with: [0xEF, 0xBB, 0xBF]) ? Data(rawCandidate.dropFirst(3)) : rawCandidate
            let trimmed = String(decoding: candidate, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
                if let parsed = try? JSONSerialization.jsonObject(with: candidate, options: []), jsonHasMethodKey(parsed) {
                    return true
                }
            }
        }
        // NULs dropped: UTF-16 ASCII is valid UTF-8 with a NUL after each letter, and _method hid between them.
        let fields = (query + "&" + bodyText).lowercased()
        // No plain substring test: `payment_method=card` and `a_method=z` are not overrides (SPEC 7.4 step 7).
        // PHP turns a leading space, dot or bracket in a field name into _ (".method", "+.method", "[method", "%2Emethod").
        // Tolerant percent-decoding ensures a lone `%` elsewhere never disables decoding of `%2emethod`.
        return fieldNamesMethod(tolerantPercentDecode(fields.replacingOccurrences(of: "+", with: " ")))
    }

    // The two searches below read text an agent wrote, up to `Server.maxBody` of it, so each looks at a character a
    // fixed number of times. The patterns they replace went back over a run of spaces from every space in it: 32 KB of
    // them took 44 seconds (2026-12-22).

    /// The text with one byte for each character: any space outside ASCII as a space, any other such character as 0xFF.
    private static func searchBytes(_ s: String) -> [UInt8] {
        s.unicodeScalars.map { $0.isASCII ? UInt8($0.value) : $0.properties.isWhitespace ? 0x20 : 0xFF }
    }
    private static func isSpace(_ c: UInt8) -> Bool { c == 0x20 || (c >= 0x09 && c <= 0x0D) }
    private static func afterSpaces(_ b: [UInt8], _ from: Int) -> Int {
        var i = from
        while i < b.count, isSpace(b[i]) { i += 1 }
        return i
    }
    private static func holds(_ b: [UInt8], _ word: StaticString, at i: Int) -> Bool {
        i + word.utf8CodeUnitCount <= b.count && (0..<word.utf8CodeUnitCount).allSatisfy { b[i + $0] == word.utf8Start[$0] }
    }

    /// A multipart field name a server may decode to `_method`, in lowercased text: an RFC 2231 name (`name*=`, `name*0=`)
    /// in a Content-Disposition line is never read here, so it counts; a quoted name is checked like a form field.
    static func partNamesMethod(_ lowercased: String) -> Bool {
        let b = searchBytes(lowercased)
        var disposition = false, i = 0
        while i < b.count {
            if b[i] == 0x0D || b[i] == 0x0A { disposition = false }
            if b[i] == 0x63, holds(b, "content-disposition:", at: i) { disposition = true }
            guard b[i] == 0x6E, holds(b, "name", at: i), i == 0 || !(b[i - 1] == 0x5F || (0x30...0x39).contains(b[i - 1]) || (0x61...0x7A).contains(b[i - 1])) else { i += 1; continue }
            i += 4
            if disposition, i < b.count, b[i] == 0x2A { return true }
            var j = afterSpaces(b, i)
            guard j < b.count, b[j] == 0x3D else { continue }
            j = afterSpaces(b, j + 1)
            guard j < b.count, b[j] == 0x22 else { continue }
            j += 1
            while j < b.count, isSpace(b[j]) || b[j] == 0x2E || b[j] == 0x5B || b[j] == 0x5F || b[j] == 0x2B { j += 1 }
            if holds(b, "method\"", at: j) { return true }
        }
        return false
    }

    /// `method` after at least one mark PHP reads as `_` (space, dot, `[`, `_`), at the start of a field (the text's start,
    /// or after `&`, `;`, `?`, `"`, `{`, `,` or a space) and before `=` or `":`, in lowercased, percent-decoded text.
    static func fieldNamesMethod(_ decoded: String) -> Bool {
        let b = searchBytes(decoded)
        var i = 0
        while i < b.count {
            guard b[i] == 0x6D, holds(b, "method", at: i) else { i += 1; continue }
            // Back over the marks, no further than a space with a mark after it: that space starts a field.
            var s = i, starts = false
            while !starts, s > 0, isSpace(b[s - 1]) || b[s - 1] == 0x2E || b[s - 1] == 0x5B || b[s - 1] == 0x5F {
                s -= 1
                starts = s < i - 1 && isSpace(b[s])
            }
            let first = s == 0 || [0x26, 0x3B, 0x3F, 0x22, 0x7B, 0x2C].contains(b[s - 1])
            i += 6
            guard s < i - 6, starts || first else { continue }
            var j = afterSpaces(b, i)
            if j < b.count, b[j] == 0x3D { return true }
            guard j < b.count, b[j] == 0x22 else { continue }
            j = afterSpaces(b, j + 1)
            if j < b.count, b[j] == 0x3A { return true }
        }
        return false
    }

    /// G1: what an approval treats as a write (approved once, never remembered): any method but GET and HEAD, and any
    /// request that names another method in an override.
    public static func isWrite(method: String, headers: [(String, String)], path: String, body: Data) -> Bool {
        !["GET", "HEAD"].contains(method.uppercased()) || overridesMethod(headers: headers, path: path, body: body)
    }

    /// G4: the URL built for the upstream is the host and path the gate checked, with no rewrite on the way.
    public static func forwardsAsChecked(_ url: URL, host: String, path: String) -> Bool {
        guard url.host?.lowercased() == host, url.fragment == nil else { return false }
        let sent = url.path(percentEncoded: true) + (url.query(percentEncoded: true).map { "?" + $0 } ?? "")
        return sent == path
    }

    /// Stand-in 5.2: check the agent's SigV4 request, then sign it again with the key's access key id and value.
    func sigv4Site(_ r: Request, _ g: Grant, region: String, service: String, host: String, links: [GrantChain.Link]?, now: Date) -> Decision {
        let s = g.sigv4Site!
        let shape = { (why: String) in Decision.refuse(status: 403, reason: "\(g.name): \(why)", code: "site-shape") }
        let lower = { (n: String) in r.headers.filter { $0.0.lowercased() == n } }
        guard lower("authorization").count == 1 else { return shape("send one Authorization") }
        guard region == s.region, service == s.service else { return shape("this key signs for \(s.region) \(s.service)") }
        let others = r.headers.filter { $0.0.lowercased() != "authorization" }.reduce(0) { $0 + Encoded.handles($1.1).count } + Gate.found(in: r.path).count
        guard others == 0 else { return .refuse(status: 403, reason: "more than one placeholder", code: "one-handle") }
        guard lower("x-amz-security-token").isEmpty else { return shape("a session token is not taken") }
        if lower("x-amz-content-sha256").contains(where: { $0.1.lowercased().hasPrefix("streaming-") }) {
            return .refuse(status: 415, reason: "\(g.name): a chunk-signed body cannot be signed again", code: "encoded-body")
        }
        // C44: AWS reads a signed header as ASCII (S3 metadata too): a byte past it is trimmed and hashed one way here and
        // another there, so Content-Type, Content-MD5 and x-amz-* hold printable ASCII only.
        if r.headers.contains(where: { h in
            let n = Gate.fieldText(h.0)
            return (n.hasPrefix("x-amz-") || n == "content-type" || n == "content-md5") && h.1.utf8.contains { $0 != 0x09 && ($0 < 0x20 || $0 > 0x7E) }
        }) { return shape("a header the swap point signs holds printable ASCII only") }
        guard Gate.plainPath(r.path) else { return .refuse(status: 403, reason: "a SigV4 request's path must be plain", code: "path-not-plain") }
        guard SigV4.canonicalTarget(r.path) else { return shape("encode the target the way AWS canonicalises it") }
        let own: Set = ["x-amz-algorithm", "x-amz-credential", "x-amz-date", "x-amz-expires", "x-amz-signedheaders", "x-amz-signature", "x-amz-security-token"]
        if let q = r.path.split(separator: "?", maxSplits: 1).dropFirst().first,
           q.split(separator: "&").contains(where: { own.contains((SigV4.decode(String($0.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)[0])) ?? "").lowercased()) }) {
            return shape("SigV4 is signed in Authorization, never in the query")
        }
        if let refused = admit(g, r, host: host, links: links, now: now) { return refused }
        let drop: Set = ["authorization", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token", "range", "if-range", "proxy-authorization"]
        var out: [String: String] = [:]
        for (k, v) in r.headers where !drop.contains(k.lowercased()) && !k.lowercased().hasPrefix("sti-") && !(links != nil && k.lowercased() == "dpop") { out[k] = v }
        if SigV4.s3Family.contains(service) || !lower("x-amz-content-sha256").isEmpty { out["X-Amz-Content-SHA256"] = SigV4.sha256(r.body) }
        let date = SigV4.amzDate(now)
        out["X-Amz-Date"] = date
        let sign = ["host", "content-type", "content-md5"] + out.keys.map { $0.lowercased() }.filter { $0.hasPrefix("x-amz-") }
        out["Authorization"] = SigV4.standIn(method: r.method, host: host, target: r.path, headers: out.map { ($0.key, $0.value) }, body: r.body,
                                             accessKeyId: s.accessKeyId, secret: g.value, region: s.region, service: s.service, amzDate: date, sign: sign)
        return .forward(headers: out, grant: g.name)
    }

    func sigv4(_ r: Request, host: String, auth: String, links: [GrantChain.Link]?, now: Date) -> Decision {
        guard let p = SigV4.parse(auth) else { return .refuse(status: 403, reason: "bad AWS Authorization", code: "site-shape") }
        guard let g = grants.values.first(where: { $0.signer == "sigv4" && $0.accessKeyId == p.accessKey }) else {
            return .refuse(status: 403, reason: "AWS access key id is not bound", code: "unknown-handle")
        }
        let lower = { (n: String) in r.headers.filter { $0.0.lowercased() == n } }
        guard lower("authorization").count == 1 else {
            return .refuse(status: 403, reason: "\(g.name): send one Authorization", code: "site-shape")
        }
        let others = r.headers.filter { $0.0.lowercased() != "authorization" }.reduce(0) { $0 + Encoded.handles($1.1).count } + Gate.found(in: r.path).count
        guard others == 0 else {
            return .refuse(status: 403, reason: "more than one placeholder", code: "one-handle")
        }
        guard lower("x-amz-security-token").isEmpty else {
            return .refuse(status: 403, reason: "\(g.name): a session token is not taken", code: "site-shape")
        }
        if lower("x-amz-content-sha256").contains(where: { $0.1.lowercased().hasPrefix("streaming-") }) {
            return .refuse(status: 415, reason: "\(g.name): a chunk-signed body cannot be signed again", code: "encoded-body")
        }
        if r.headers.contains(where: { h in
            let n = Gate.fieldText(h.0)
            return (n.hasPrefix("x-amz-") || n == "content-type" || n == "content-md5") && h.1.utf8.contains { $0 != 0x09 && ($0 < 0x20 || $0 > 0x7E) }
        }) { return .refuse(status: 403, reason: "\(g.name): a header the swap point signs holds printable ASCII only", code: "site-shape") }
        if let s = g.sigv4Site, (p.region != s.region || p.service != s.service) {
            return .refuse(status: 403, reason: "\(g.name): this key signs for \(s.region) \(s.service)", code: "site-shape")
        }
        guard Gate.plainPath(r.path) else {
            return .refuse(status: 403, reason: "a SigV4 request's path must be plain", code: "path-not-plain")
        }
        let own: Set = ["x-amz-algorithm", "x-amz-credential", "x-amz-date", "x-amz-expires", "x-amz-signedheaders", "x-amz-signature", "x-amz-security-token"]
        if let q = r.path.split(separator: "?", maxSplits: 1).dropFirst().first,
           q.split(separator: "&").contains(where: { own.contains((SigV4.decode(String($0.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)[0])) ?? "").lowercased()) }) {
            return .refuse(status: 403, reason: "presigned URLs are not supported", code: "site-shape")
        }
        if let refused = admit(g, r, host: host, links: links, now: now) { return refused }
        let drop: Set<String> = ["authorization", "proxy-authorization", "x-amz-content-sha256", "x-amz-security-token", "range", "if-range"]
        var h: [String: String] = [:]
        var seenAmz = Set<String>()
        for (k, v) in r.headers where !drop.contains(k.lowercased()) && !k.lowercased().hasPrefix("sti-") && !(links != nil && k.lowercased() == "dpop") {
            let lk = k.lowercased()
            if lk.hasPrefix("x-amz-") {
                if !seenAmz.insert(lk).inserted {
                    return .refuse(status: 403, reason: "\(g.name): duplicate \(lk) header", code: "site-shape")
                }
            }
            h[k] = v
        }
        // Never trust caller-supplied X-Amz-Content-SHA256: recompute from the actual request body.
        if SigV4.s3Family.contains(p.service) || !lower("x-amz-content-sha256").isEmpty {
            h["X-Amz-Content-SHA256"] = SigV4.sha256(r.body)
        }
        var signedNames = Array(Set(p.signed.map { $0.lowercased() })).sorted()
        if h["X-Amz-Content-SHA256"] != nil && !signedNames.contains("x-amz-content-sha256") {
            signedNames.append("x-amz-content-sha256")
            signedNames.sort()
        }
        guard let signed = SigV4.authorization(method: r.method, host: host, path: r.path, headers: h, signed: signedNames, body: r.body,
                                               accessKey: p.accessKey, secret: g.value, region: p.region, service: p.service) else {
            return .refuse(status: 403, reason: "\(g.name): cannot re-sign (streaming body, missing x-amz-date or unsigned host)", code: "site-shape")
        }
        h["Authorization"] = signed
        return .forward(headers: h, grant: g.name)
    }

    /// Scrubber for responses: no value goes back to the agent in any of its common encodings, and no key-shaped
    /// text the vault does not hold either (S30).
    /// Stand-in 5.2: why a minted site's policy cannot start, or nil. The kind; an https `token_url` of at most 2048
    /// printable characters with no userinfo, fragment or dot segment, as a URL parser writes it; `client_id` 1 to 256
    /// printable characters (required but for oauth_refresh and cloudflare_child); `body` 1 to 4096 characters (a JSON
    /// object for github_app, a non-empty JSON array for cloudflare_child, which requires it); an RSA private key of
    /// 2048 bits or more as the value of oauth_jwt_bearer and github_app; no control character in a Cloudflare value.
    static func mintRefusal(_ g: Grant) -> String? {
        let kinds = ["oauth_refresh", "oauth_client_credentials", "oauth_jwt_bearer", "github_app", "cloudflare_child"]
        guard let kind = g.processor, kinds.contains(kind) else { return "an unknown mint kind" }
        let printable = { (s: String) in s.utf8.allSatisfy { $0 >= 0x20 && $0 <= 0x7E } }
        guard let t = g.tokenURL, urlOK(t, allowHTTP: Minter.allowHTTP) else { return "token_url is an https URL with no userinfo, fragment or dot segment" }
        if let why = MintAssertion.refusal(kind: kind, audience: g.mintAudience, subject: g.mintSubject,
                                           acceptsURL: { urlOK($0, allowHTTP: false) }) { return why }
        if let c = g.clientId { guard (1...256).contains(c.utf8.count), printable(c) else { return "client_id is 1 to 256 printable characters" } }
        else if !["oauth_refresh", "cloudflare_child"].contains(kind) { return "\(kind) needs a client_id" }
        if let b = g.mintBody, !(1...4096).contains(b.count) { return "body is 1 to 4096 characters" }
        let json = g.mintBody.flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) }
        switch kind {
        case "github_app":
            if g.mintBody != nil, !(json is [String: Any]) { return "a github_app body is a JSON object" }
        case "cloudflare_child":
            guard let a = json as? [Any], !a.isEmpty else { return "a cloudflare_child body is a non-empty JSON array of policies" }
            guard g.value.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else { return "the value holds a control character" }
        default: break
        }
        if ["oauth_jwt_bearer", "github_app"].contains(kind) {
            guard let k = Minter.rsaKey(g.value), SecKeyGetBlockSize(k) * 8 >= 2048 else { return "the value is an RSA private key of at least 2048 bits" }
        }
        return nil
    }

    /// An https URL of at most 2048 printable characters with no userinfo, fragment or dot segment, written exactly as
    /// a URL parser writes it.
    static func urlOK(_ t: String, allowHTTP: Bool) -> Bool {
        guard t.utf8.count <= 2048, t.utf8.allSatisfy({ $0 >= 0x20 && $0 <= 0x7E }), !t.contains("#"), let u = URL(string: t), u.absoluteString == t,
              let scheme = u.scheme, scheme == "https" || (allowHTTP && scheme == "http"),
              u.user == nil, u.password == nil, let host = u.host(percentEncoded: true),
              HostName.normalize(host) == host else { return false }
        let labels = host.split(separator: ".")
        guard let last = labels.last, !last.hasPrefix("0x"), !labels.contains(where: { $0.hasPrefix("xn--") }) else { return false }
        // A numeric final label must be a canonical dotted IPv4 address in both implementations.
        if last.allSatisfy(\.isNumber) {
            guard labels.count == 4, labels.allSatisfy({ label in
                guard let octet = UInt8(label) else { return false }
                return String(octet) == label
            }) else { return false }
        }
        if let port = u.port {
            guard (1...65535).contains(port), port != (scheme == "https" ? 443 : 80) else { return false }
        }
        // Foundation preserves spellings the wire grammar normalizes, including zero-padded ports.
        let authority = host + (u.port.map { ":\($0)" } ?? "")
        guard t.hasPrefix("\(scheme)://\(authority)/") else { return false }
        return !u.path(percentEncoded: true).split(separator: "/", omittingEmptySubsequences: false)
            .contains(where: { [".", "..", "%2e", "%2e%2e", ".%2e", "%2e."].contains($0.lowercased()) })
    }

    /// Stand-in 9: what each key's quota spent before this run, from the receipt log's forward lines (rate windows
    /// and grant budgets are not rebuilt). Called once, before the first request.
    public func restoreQuotas(_ forwards: [String: Int]) {
        lock.withLock {
            for (name, n) in forwards where grants[name] != nil { sent[name, default: 0] += n }
            quotaFromLog = true
        }
    }

    /// Every value and its forms replaced by `[secret NAME]`, for a receipt's strings. No shapes: a path segment that
    /// looks like a token is the agent's own text, and the receipt keeps it as written.
    public func scrubValues(_ s: String) -> String {
        guard let needles else { return s }
        let sc = Scrubber(needles: needles)
        var out = sc.feed(Data(s.utf8))
        out.append(sc.finish())
        return String(decoding: out, as: UTF8.self)
    }

    /// One field a caller wrote, as a log may hold it (`ScrubNeedles.logSafe`).
    /// C51: values first, then known token shapes, which the agent may have typed itself; a whole handle stays.
    func logSafe(_ s: String) -> String {
        let v = needles?.logSafe(s) ?? s
        return String(decoding: Shapes.redact(Data(v.utf8), standIn: true), as: UTF8.self)
    }

    /// A request's host and path, as a log may hold them. A value can hold a `/`, and then stands half in each.
    func logTarget(_ host: String, _ path: String) -> (host: String, path: String) {
        let h = logSafe(host), p = logSafe(path)
        return logSafe(h + p) == h + p ? (h, p) : ("[secret]", "/[secret]")
    }

    public func scrubber(extra: [(name: String, value: String)] = []) -> Scrubber {
        // Minted tokens are new on every mint, so a grant that mints builds its own set for that response.
        if extra.isEmpty, let needles { return Scrubber(needles: needles, shapes: true, standIn: true) }
        return Scrubber(secrets: secrets + extra, shapes: true, standIn: true)
    }

    /// For the MCP server and other clients: names, placeholders, hosts and header shape. Never values.
    public func manifest(port: Int) -> Data {
        let iso = ISO8601DateFormatter()
        let keys = grants.values.sorted { $0.name < $1.name }.map { g -> [String: Any] in
            var k: [String: Any] = ["name": g.name, "placeholder": placeholder(for: g.name) ?? "", "hosts": g.hosts, "header": g.header,
                                    "format": Template.isBuilt(g.format) ? "{value}" : g.format, "methods": g.methods, "pathPrefixes": g.pathPrefixes]
            if let n = g.note, !n.isEmpty { k["note"] = n }
            if let b = g.bodyHandles { k["bodyHandles"] = b }
            if let q = g.query { k["query"] = q }
            // Stand-in 5.2: a SigV4 site's region and service, so the MCP server can sign with the handle; never the
            // access key id.
            if let s = g.sigv4Site { k["sigv4"] = ["region": s.region, "service": s.service] }
            if let e = g.expiresAt { k["expiresAt"] = iso.string(from: e) }
            if g.perMinute > 0 { k["perMinute"] = g.perMinute }
            if g.quota > 0 { k["quota"] = g.quota }
            if let h = g.hours { k["hours"] = h }
            // Whether any request with this key can open a card: the MCP server lets the others finish when its client goes.
            k["asks"] = g.asksForApproval
            return k
        }
        return (try? JSONSerialization.data(withJSONObject: ["port": port, "keys": keys], options: [.prettyPrinted, .sortedKeys])) ?? Data()
    }

    /// Stand-in 6: `/.well-known/stand-in`. Every key object holds name, handle, locations, site (every member),
    /// actions, paths, limits, approval, exposure and base_url; exp, handle_exp and note when set. Never a value.
    /// `receipt_jwk` checks receipt exports (9.1), from the receipt log's signing key.
    public func standInManifest(audience: String, maxBody: Int, receiptJWK: [String: String]? = nil, now: Date = Date()) -> Data {
        let keys = grants.values.sorted { $0.name < $1.name }.map { g -> [String: Any] in
            let handle = String((placeholder(for: g.name, now: now) ?? "").dropFirst(g.placeholderPrefix.count))
            let template = (Template.isBuilt(g.format) ? "{value}" : g.format).replacingOccurrences(of: "{value}", with: "{secret}")
            var limits: [String: Any] = [:]
            if g.perMinute > 0 { limits["per_minute"] = g.perMinute }
            if g.quota > 0 { limits["quota"] = g.quota }
            if let h = g.hours { limits["hours"] = h }
            if let z = g.hoursTZ { limits["tz"] = z }
            var k: [String: Any] = [
                "name": g.name, "handle": handle, "locations": g.hosts.map { "https://\($0)" },
                "site": g.basicUsername.map { ["basic": ["username": $0]] } ?? g.sigv4Site.map { ["sigv4": ["region": $0.region, "service": $0.service]] } ?? g.query.map { ["query": $0, "prefix": g.placeholderPrefix] }
                    ?? ["header": g.header, "template": template, "prefix": g.placeholderPrefix],
                "actions": g.methods, "paths": g.pathPrefixes, "limits": limits,
                "approval": g.approve ? "each" : "none", "exposure": "E0", "base_url": "\(audience)/\(g.hosts[0])",
            ]
            if let e = g.expiresAt { k["exp"] = Int(e.timeIntervalSince1970) }
            if let e = handleExpiry(for: g.name, now: now) { k["handle_exp"] = Int(e.timeIntervalSince1970) }
            if let n = g.note, !n.isEmpty { k["note"] = n }
            if g.bodyHandles == "pass" { k["body_handles"] = "pass" }
            if let kind = g.processor, var site = k["site"] as? [String: Any] { site["mint"] = ["kind": kind]; k["site"] = site }
            if !g.denyPaths.isEmpty { k["deny_paths"] = g.denyPaths }
            if let w = g.withholdFields { k["withhold_fields"] = w }
            return k
        }
        var m: [String: Any] = ["stand_in": "1.0", "audience": audience, "max_body": maxBody, "keys": keys]
        if let receiptJWK { m["receipt_jwk"] = receiptJWK }
        return (try? JSONSerialization.data(withJSONObject: m, options: [.sortedKeys])) ?? Data("{}".utf8)
    }

    /// Lines the agent sources: placeholders and base URLs only, never values.
    public func envFile(port: Int) -> String {
        var lines: [String] = []
        for g in grants.values.sorted(by: { $0.name < $1.name }) {
            guard let ph = placeholder(for: g.name) else { continue }
            lines.append("export \(g.env ?? g.name)=\(ph)")
            if let b = g.baseEnv { lines.append("export \(b)=http://127.0.0.1:\(port)/\(g.hosts[0])\(g.basePath)") }
        }
        return lines.joined(separator: "\n") + "\n"
    }
}

public enum GateError: Error, CustomStringConvertible {
    case badHost(String), noHosts(String), shortValue(String), badFormat(String), badIntake(String)
    public var description: String {
        switch self {
        case .badHost(let h): return "refused host \(h)"
        case .noHosts(let n): return "\(n) has no hosts"
        case .shortValue(let n): return "\(n) value is too short to scrub safely"
        case .badFormat(let n): return "\(n) format has no {value}"
        case .badIntake(let m): return "intake: \(m)"
        }
    }
}

public enum Intake {
    /// Stand-in 9: what the broker sends for the receipt log, on one line of its own: the receipt key and the head it
    /// kept in the keychain (absent before the first line).
    public struct ReceiptLog: Sendable {
        public let key: Data
        public let head: Receipts.Head?
    }

    /// The grant lines and, when present, the one `{"receipts": {"key_hex", "head"}}` line. A second one, or one that
    /// does not parse, stops the gate. A line for the approver is read and dropped here; `parts` keeps it.
    public static func split(_ text: String) throws -> (grants: [Grant], receipts: ReceiptLog?) {
        let p = try parts(text)
        return (p.grants, p.receipts)
    }

    /// Everything the broker sends on stdin.
    public struct Parts: Sendable {
        public let grants: [Grant]
        public let receipts: ReceiptLog?
        public let approver: URL?
    }

    /// Stand-in 8: the broker's line for the Mac's approval panel, on a line of its own:
    /// `{"approver": "http://127.0.0.1:PORT/card/TOKEN"}`. The address carries a 64-hex token, so it comes only on
    /// stdin (SPEC 8: never argv or the environment). Only a loopback address is taken, so a card can never be sent
    /// off this Mac, and the URL is never part of an error message. A second approver line, or one that does not
    /// parse, stops the gate.
    public static func parts(_ text: String) throws -> Parts {
        var rest: [Substring] = [], approver: URL?
        for line in text.split(whereSeparator: \.isNewline) {
            guard line.hasPrefix(#"{"approver":"#) else { rest.append(line); continue }
            guard approver == nil, let j = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any], j.count == 1,
                  let s = j["approver"] as? String, let u = approverURL(s) else {
                throw GateError.badIntake("the approver line did not parse")
            }
            approver = u
        }
        let (grants, log) = try splitReceipts(rest.joined(separator: "\n"))
        return Parts(grants: grants, receipts: log, approver: approver)
    }

    /// `http://127.0.0.1:PORT/card/` and 64 lowercase hex digits (or `[::1]`); no user, query or fragment.
    static func approverURL(_ s: String) -> URL? {
        guard let u = URLComponents(string: s), u.scheme == "http", u.user == nil, u.password == nil, u.query == nil, u.fragment == nil,
              let host = u.host, host == "127.0.0.1" || host == "::1", let port = u.port, (1...65535).contains(port),
              u.path.hasPrefix("/card/"), ApproverLink.isHex64(String(u.path.dropFirst("/card/".count))) else { return nil }
        return u.url
    }

    static func splitReceipts(_ text: String) throws -> (grants: [Grant], receipts: ReceiptLog?) {
        var grantLines: [Substring] = [], log: ReceiptLog?
        for line in text.split(whereSeparator: \.isNewline) {
            guard line.hasPrefix(#"{"receipts":"#) else { grantLines.append(line); continue }
            guard log == nil, let j = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any], j.count == 1,
                  let r = j["receipts"] as? [String: Any], Set(r.keys).isSubset(of: ["key_hex", "head"]),
                  let key = (r["key_hex"] as? String).flatMap(Receipts.unhex), key.count >= 32 else {
                throw GateError.badIntake("the receipts line did not parse")
            }
            var head: Receipts.Head?
            if let h = r["head"] {
                guard let h = h as? [String: Any], let n = h["count"] as? Int, n >= 0, let l = h["last"] as? String else {
                    throw GateError.badIntake("the receipts head is {count, last}")
                }
                head = .init(count: n, last: l)
            }
            log = ReceiptLog(key: key, head: head)
        }
        return (try parse(grantLines.joined(separator: "\n")), log)
    }

    /// One JSON grant per line. Any line that does not parse stops the gate (fail closed).
    public static func parse(_ text: String) throws -> [Grant] {
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return try text.split(whereSeparator: \.isNewline).map { line in
            do { return try dec.decode(Grant.self, from: Data(line.utf8)) }
            catch { throw GateError.badIntake("a grant line did not parse") }
        }
    }
}
