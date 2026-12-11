import Foundation

/// Which programs may receive which key. Stored inside the keychain (only Hushporter can read or write it), so a
/// script cannot widen it.
public struct Policy: Codable, Equatable, Sendable {
    public var keys: [String: KeyRule] = [:]
    public var settings = Settings()
    /// P7: each run program's fingerprint and slice cdhashes, by real path, with the file's stamp when they were taken.
    /// Optional: older policies lack it.
    public var fingerprints: [String: PinCache]?
    /// Not stored: this policy stands in for one the keychain refused to this build, or that did not decode. It shows
    /// no keys and must never be saved over the real one (2026-10-29: a denied read read as an empty vault).
    public var unreadable = false

    enum CodingKeys: String, CodingKey { case keys, settings, fingerprints }

    public init() {}

    /// What a read of the stored policy came to.
    public enum Stored: Equatable, Sendable { case value(Data), missing, refused(Int32) }

    /// The policy a read gives: missing is a fresh vault; refused or undecodable is `unreadable`, never "no keys".
    public static func load(_ r: Stored, decode: (Data) throws -> Policy) -> Policy {
        switch r {
        case .missing: return Policy()
        case .refused: var p = Policy(); p.unreadable = true; return p
        case .value(let d):
            if let p = try? decode(d) { return p }
            var p = Policy(); p.unreadable = true; return p
        }
    }

    /// Whether a save may replace the stored policy: never with a stand-in, never while the keychain refuses the read.
    public static func maySave(_ p: Policy, now: Stored) -> Bool {
        if p.unreadable { return false }
        if case .refused = now { return false }
        return true
    }

    public struct Settings: Codable, Equatable, Sendable {
        public var unlockHours: Double = 8
        /// M3: a longer unlock window needs Touch ID, a shorter one does not (anything may make the vault safer).
        public func raisesUnlock(to hours: Double) -> Bool { hours > unlockHours }
        public var touchIDForSudo = true
        // Added in 0.3. Optional so a policy saved by 0.2 still decodes: a missing non-optional key would fail the
        // whole decode and read as an empty vault.
        /// "keychain", "bitwarden" or "bitwardenPremium".
        public var source: String?
        /// The chosen display language. Missing or unknown follows macOS.
        public var language: String?
        /// Run the health check when the app opens or the vault unlocks, at most once a day. Default on.
        public var checkOnOpen: Bool?
        /// `hushporter gate` flags (SPEC-2 addendum). From the policy only: an agent that chose the notify command would
        /// receive the approval token and approve its own requests.
        public var gateNotify: String?
        public var gateApproveBase: String?
        /// `--intercept` (S4): from the policy only, like the two above.
        public var gateIntercept: Bool?
        /// H5: content pins for the Bitwarden CLI and the interpreter its script names (real path to
        /// `Program.fingerprint`), set with Touch ID the first time a secret would go to them.
        public var bitwardenPins: [String: String]?
        /// S28: programs (names or paths) one of whose descendants may talk to the gate; nil lets any local process.
        public var gatePeers: [String]?
        /// S15: relay consumers by name, each with its own token (vault key HUSHPORTER_RELAY_<NAME>) and limits.
        public var relayConsumers: [String: RelayRule]?
        /// S21: tool lists of wrapped MCP servers, by the server's real path.
        public var mcpPins: [String: McpToolPin]?
        /// M16: the opt-in update check. Off unless true (nil reads as off). Set with `hushporter update on`.
        public var updateCheck: Bool?
        /// M14: the Get Started card's own memory (dates and step numbers, never a value). Nil until the first window
        /// open of a fresh install, and on an install that was already working.
        public var setup: SetupRecord?
        /// M17: where backups go and how often (recovery spec section 3). Changes need Touch ID. Never a value or a secret.
        public var backup: BackupSettings?
        /// Pass step 3: "Allow full passes" in Preferences. Off unless true. Switching it on needs Touch ID; off does not,
        /// and ends a running full pass.
        public var fullPasses: Bool?
        public init() {}
        public var passwordSource: String { source ?? "bitwarden" }
    }

    public enum Decision: Equatable, Sendable {
        case allow
        case ask
        case refuse(String)
        /// Bound, but the program's content differs from what was approved (M7): ask again, naming the change.
        case changed(String)
    }

    /// What happens when `program` (a resolved real path whose `Program.fingerprint` is `fingerprint`) wants `key`.
    /// `fileSHA`: how the program's bytes are hashed when an old SHA-256 pin meets a cdhash (M5; replaceable in tests).
    public func decide(key: String, program: String, args: [String], fingerprint: String? = nil,
                       fileSHA: (String) -> String? = Program.sha256Fingerprint) -> Decision {
        guard let rule = keys[key] else { return .refuse("no key named \(key) in the vault") }
        if let why = KeyRule.portRefusal(rule.hosts) { return .refuse("\(key): \(why)") }
        if let why = Program.refusal(program) {
            // One release (0.4.59): a key already bound to Claude Code keeps running, with a warning, so an unattended
            // caller (sitebot's bot-web) can move to `hushporter claude` first. A new binding is refused now.
            guard rule.programs.contains(program), Program.isClaudeCode(program) else { return .refuse(why) }
        }
        if let why = rule.subcommandRefusal(program: program, args: args, key: key) { return .refuse(why) }
        if rule.mode == .ask { return .ask }
        guard rule.programs.contains(program) else { return .ask }
        if let pinned = rule.pins?[program], pinned != fingerprint {
            // M5: 0.4.51 and earlier pinned an ad hoc Mach-O by its SHA-256. The same bytes keep their approval and
            // the broker re-pins them by cdhash; different bytes ask, as any change does.
            let samePre051 = pinned.hasPrefix("sha256:") && fingerprint?.hasPrefix("cdhash:") == true && fileSHA(program) == pinned
            if !samePre051 { return .changed(Program.change(program, from: pinned, to: fingerprint)) }
        }
        if Program.isCurl(program), !rule.hosts.isEmpty {
            // H4: every URL, however written, on a bound host, and no option that sends it anywhere else.
            guard case .hosts(let hosts) = CurlArgs.targets(args),
                  hosts.allSatisfy({ h in rule.hosts.contains(where: { h == $0 || h.hasSuffix("." + $0) }) }) else { return .ask }
        }
        return .allow
    }
}

/// P1: a vault key that reads one field of one store item (`store-and-items-spec.md` section 7).
public struct ItemLink: Codable, Equatable, Sendable {
    public var item: String
    public var field: String
    public init(item: String, field: String) { self.item = item; self.field = field }
}

public struct KeyRule: Codable, Equatable, Sendable {
    /// Lesson 4, fail closed: why a hosts list cannot be used, or nil. A port was stripped before, so
    /// api.example.com:8443 sent the key to api.example.com on 443, another origin than the one named. A Postgres key
    /// keeps its port apart (`gate.pgPort`), so no hosts entry needs one.
    public static func portRefusal(_ hosts: [String]) -> String? {
        guard let h = hosts.first(where: { $0.contains(":") }) else { return nil }
        return "\(h): ports are not supported; the gate sends only to 443. Bind the bare host: hushporter rule NAME hosts \(h.split(separator: ":").first.map(String.init) ?? "HOST")"
    }

    public enum Mode: String, Codable, Sendable { case ask, automatic }
    public enum Source: Codable, Equatable, Sendable {
        case keychain
        case bitwarden(item: String, field: String)
    }

    public var mode: Mode = .automatic
    /// Real paths that get the key without asking (when mode is automatic).
    public var programs: [String] = []
    /// For curl: the hosts it may send the key to.
    public var hosts: [String] = []
    public var source: Source = .keychain
    /// P1: the value is a field of a store item. A separate optional field, not a `Source` case, so a build from
    /// before P1 still decodes the policy (it ignores the key it does not know, and finds no value for this key).
    public var item: ItemLink?
    public var note: String = ""
    public var added: Date = Date()
    public var lastUsed: Date?
    public var rotated: Date?
    /// Steering variables this key's programs may still receive (a staging *_BASE_URL). Optional: 0.2 policies lack it.
    public var envAllow: [String]?
    /// Content pins for `programs`, real path to `Program.fingerprint` at approval (M7). Optional: 0.3.3 lacks it.
    /// A binding without a pin takes one on its next allowed run.
    public var pins: [String: String]?
    /// How `hushporter gate` presents this key (SPEC-2). Optional: nil means the gate defaults.
    public var gate: GateRule?
    /// N7: a website login filled by the browser extension (the password is this key's value).
    public var login: LoginRule?
    /// S32: per program (real path, or a bare name for any path), the argv prefixes it may run with this key, such as
    /// `gh api` but not `gh auth token`. A program with a list runs only a listed subcommand, asking or not.
    public var subcommands: [String: [[String]]]?
    /// Pass step 2: "always ask". No pass ever answers for this key (use or full), and its rules, this mark included,
    /// change only with Touch ID, never while a pass runs. Optional: older policies lack it.
    public var alwaysAsk: Bool?

    /// Why this run is outside the program's subcommand list, or nil. The listed words must open the argv in order;
    /// flags before them do not match, so `gh --repo x auth token` cannot pass as `gh api`.
    public func subcommandRefusal(program: String, args: [String], key: String) -> String? {
        let name = (program as NSString).lastPathComponent
        let listed = ListedProgram.isListed(name)
        guard let allowed = subcommands?[program] ?? subcommands?[name], !allowed.isEmpty else {
            // Ivan's choice (2026-10-29): these programs get a key only for a named subcommand.
            return listed ? "\(name) gets \(key) only for the subcommands its rule lists, and there is none. Add one, for example: hushporter rule \(key) subcommands \(name) '\(ListedProgram.example(name))'" : nil
        }
        guard allowed.contains(where: { !$0.isEmpty && args.starts(with: $0) }) else {
            return "\(key) may run \(name) only as: " + allowed.map { ([name] + $0).joined(separator: " ") }.joined(separator: ", ")
        }
        return listed ? ListedProgram.refusal(name, args).map { "\(key) with \(name): refused, \($0)" } : nil
    }

    public init(mode: Mode = .automatic, programs: [String] = [], hosts: [String] = [], source: Source = .keychain, note: String = "") {
        self.mode = mode; self.programs = programs; self.hosts = hosts; self.source = source; self.note = note
    }

    /// Older than this, the window flags the key for rotation.
    public static let rotateAfter: TimeInterval = 180 * 86_400

    public func needsRotation(now: Date = Date()) -> Bool {
        now.timeIntervalSince(rotated ?? added) > Self.rotateAfter
    }
}

public enum KeyName {
    /// `has NAME`: true only for a valid key name the vault holds. Never reads the keychain for anything else.
    public static func has(_ name: String, read: (String) -> Data?) -> Bool { isValid(name) && read(name) != nil }

    /// Env-var shaped, so a name can never smuggle shell syntax into a panel or an environment. Never starting with
    /// `_`: the vault's own items (`_session`, `_policy`, `_audit`, the pass journal) share the keychain service with
    /// keys, and no command that takes a key name may reach them.
    public static func isValid(_ s: String) -> Bool {
        s.range(of: #"^[A-Za-z][A-Za-z0-9_]{0,63}$"#, options: .regularExpression) != nil
    }
}

/// Per-key settings for the swap proxy, set only through `rule` with Touch ID. The hosts come from `KeyRule.hosts`.
public struct GateRule: Codable, Equatable, Sendable {
    public var header: String?
    public var format: String?
    public var env: String?
    public var baseEnv: String?
    public var basePath: String?
    public var methods: [String]?
    public var pathPrefixes: [String]?
    public var perMinute: Int?
    /// S25: local hours the key may be used, "09-18" (or "22-06" across midnight), and requests per gate run.
    public var hours: String?
    public var quota: Int?
    /// S16: more headers the gate adds, as templates (`{value}`, `{key:NAME}`, `{base64:...}`).
    public var headers: [String: String]?
    /// N1: text before the placeholder so SDKs that check a key's shape accept it.
    public var placeholderPrefix: String?
    /// Stand-in C41: "pass" lets request bodies quote handles (an agent's transcript), forwarded unswapped.
    public var bodyHandles: String?
    /// Stand-in 5.2: a query site, the parameter the key's value goes in (Google's `key=`). nil: a header site.
    public var query: String?
    /// AWS: "sigv4" plus the access key id; minted tokens: "oauth_refresh" or "github_app" plus where and how to mint.
    public var signer, accessKeyId, processor, tokenURL, clientId, mintBody: String?
    /// Optional assertion claims for oauth_jwt_bearer. Absence preserves the token URL and client ID defaults.
    public var mintAudience, mintSubject: String?
    /// Hold each request for a human decision; `approveRemember` seconds skips asking again.
    public var approve: Bool?
    public var approveRemember: Int?
    /// After this the gate refuses the grant.
    public var expiresAt: Date?
    /// S12: operations imported from an OpenAPI description, each allow, ask or block; the gate enforces them.
    public var operations: [ApiOp]?
    /// N12: a Postgres password: the server's port, the login user, a default database and "require" (TLS) or "disable".
    public var pgPort: Int?
    public var pgUser, pgDatabase, pgTLS: String?
    /// N10: each session logs in as a fresh, hour-long member of this role instead of as pgUser.
    public var pgTempRole: String?
    public init() {}
}

/// S12: one imported operation as the gate reads it (GateCore.ApiOperation has the same fields).
public struct ApiOp: Codable, Equatable, Sendable {
    public var method, path, policy: String
    public init(method: String, path: String, policy: String) { self.method = method.uppercased(); self.path = path; self.policy = policy }
}

/// The JSON lines `hushporter-gate serve` reads on stdin, built from the policy so the caller never picks the hosts.
public enum GateGrants {
    struct Line: Encodable {
        var name: String, value: String, hosts: [String]
        var header, format, env, baseEnv, basePath: String?
        var methods, pathPrefixes: [String]?
        var perMinute: Int?
        var hours: String?
        var quota: Int?
        var headers: [String: String]?
        var extra: [String: String]?
        var placeholderPrefix: String?
        var bodyHandles: String?
        var query: String?
        var note: String?
        var signer, accessKeyId, processor, tokenURL, clientId, mintBody: String?
        var mintAudience, mintSubject: String?
        var approve: Bool?
        var approveRemember: Int?
        var alwaysAsk: Bool?
        var expiresAt: Date?
        var operations: [ApiOp]?
    }

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case noHosts(String)
        public var description: String {
            switch self {
            case .noHosts(let n): "\(n) has no hosts; set them first with: hushporter rule \(n) hosts HOST..."
            }
        }
    }

    /// S16: the other keys a key's header templates read (`{key:NAME}`), which go to the gate with it.
    public static func referenced(_ policy: Policy, _ names: [String]) -> [String] {
        var out: [String] = []
        for n in names {
            let g = policy.keys[n]?.gate
            let ts = [g?.format].compactMap { $0 } + Array((g?.headers ?? [:]).values)
            for t in ts { for r in templateKeys(t) where !names.contains(r) && !out.contains(r) { out.append(r) } }
        }
        return out
    }

    static func templateKeys(_ t: String) -> [String] {
        let re = try! NSRegularExpression(pattern: #"\{key:([A-Za-z0-9_]+)\}"#)
        return re.matches(in: t, range: NSRange(t.startIndex..., in: t)).compactMap { Range($0.range(at: 1), in: t).map { String(t[$0]) } }
    }

    /// Whether the gate holds any request of this key for a card: every one, or an "ask" operation. The gate refuses
    /// "always ask" on a grant that never shows a card (SPEC 8.2), so only then does the mark go on the line; a key
    /// that asks only through `run` keeps the mark in the policy, where the broker honours it.
    static func asks(_ g: GateRule) -> Bool { g.approve == true || (g.operations ?? []).contains { $0.policy == "ask" } }

    /// One line per key, in the order given. A key without hosts is refused: the gate would not know where it may go.
    /// `grants` limits the lines to those names; the other values are template inputs (S16).
    public static func build(_ policy: Policy, values: [(String, String)], grants: [String]? = nil) throws -> String {
        let all = Dictionary(values, uniquingKeysWith: { a, _ in a })
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        enc.dateEncodingStrategy = .iso8601   // what the gate decodes
        return try values.filter { grants?.contains($0.0) ?? true }.map { name, value in
            let r = policy.keys[name]
            guard let hosts = r?.hosts, !hosts.isEmpty else { throw Failure.noHosts(name) }
            let g = r?.gate ?? GateRule()
            let refs = ([g.format].compactMap { $0 } + Array((g.headers ?? [:]).values)).flatMap(templateKeys)
            let extra = Dictionary(refs.compactMap { k in all[k].map { (k, $0) } }, uniquingKeysWith: { a, _ in a })
            let line = Line(name: name, value: value, hosts: hosts, header: g.header, format: g.format, env: g.env,
                            baseEnv: g.baseEnv, basePath: g.basePath, methods: g.methods, pathPrefixes: g.pathPrefixes,
                            perMinute: g.perMinute == 0 ? nil : g.perMinute, hours: g.hours, quota: g.quota == 0 ? nil : g.quota, headers: g.headers,
                            extra: extra.isEmpty ? nil : extra, placeholderPrefix: g.placeholderPrefix,
                            bodyHandles: g.bodyHandles, query: g.query, note: (r?.note).flatMap { $0.isEmpty ? nil : $0 },
                            signer: g.signer, accessKeyId: g.accessKeyId, processor: g.processor,
                            tokenURL: g.tokenURL, clientId: g.clientId, mintBody: g.mintBody,
                            mintAudience: g.mintAudience, mintSubject: g.mintSubject, approve: g.approve,
                            approveRemember: g.approveRemember, alwaysAsk: r?.alwaysAsk == true && Self.asks(g) ? true : nil, expiresAt: g.expiresAt,
                            operations: (g.operations ?? []).isEmpty ? nil : g.operations)
            return String(decoding: try enc.encode(line), as: UTF8.self)
        }.joined(separator: "\n") + "\n"
    }
}

/// S15: what one relay consumer may do through the gate. Limits only narrow; `except` beats `only`.
public struct RelayRule: Codable, Equatable, Sendable {
    public var only: [String]?
    public var except: [String]?
    public var hosts: [String]?
    /// S20: thumbprint (RFC 7638) of the consumer's P-256 key; set, each request needs a DPoP proof from it.
    public var dpop: String?
    public init(only: [String]? = nil, except: [String]? = nil, hosts: [String]? = nil, dpop: String? = nil) { self.only = only; self.except = except; self.hosts = hosts; self.dpop = dpop }
    public static func tokenKey(_ consumer: String) -> String { "HUSHPORTER_RELAY_" + consumer.uppercased() }
}

/// `hushporter list --hosts`: each key's name and where it may go, in name order. Never a value, a note or anything
/// else from the rule: names and hosts only, so the list can be pasted anywhere.
public enum HostsList {
    public static func lines(_ p: Policy) -> [String] {
        p.keys.keys.sorted().map { name in
            let r = p.keys[name]!
            guard !r.hosts.isEmpty else { return "  \(name)  any host" }
            var line = "  \(name)  " + r.hosts.joined(separator: ", ")
            if let port = r.gate?.pgPort { line += " (Postgres on port \(port))" }
            if let why = KeyRule.portRefusal(r.hosts) { line += "  (refused: " + why.replacingOccurrences(of: "NAME", with: name) + ")" }
            return line
        }
    }
}
