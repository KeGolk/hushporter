import CryptoKit
import Foundation

/// Why a grant, a detail or a proof was refused. The text is the one the reference swap point (protocol/poc) throws.
public struct GrantError: Error, CustomStringConvertible {
    public let reason: String
    public init(_ reason: String) { self.reason = reason }
    public var description: String { reason }
}

/// The JOSE pieces grants and proofs need, on CryptoKit only: ES256 compact JWS and RFC 7638 thumbprints. The signing
/// key never comes from a JWS header: the caller names it.
enum GrantJOSE {
    struct Parsed {
        let header: [String: Any]
        let claims: [String: Any]
        /// The ASCII `header.payload` the signature covers.
        let input: String
    }

    static func sha256u(_ s: String) -> String { DPoP.enc(Data(SHA256.hash(data: Data(s.utf8)))) }

    /// Split on a byte, keeping empty parts. Bytes, not Characters: a combining mark after the separator must not
    /// glue itself to it.
    static func split(_ s: String, _ sep: UInt8) -> [String] {
        s.utf8.split(separator: sep, omittingEmptySubsequences: false).map { String(decoding: $0, as: UTF8.self) }
    }

    /// A JSON number that is not a boolean. NSNumber also carries true and false, and `as? Int` would read them as 1 and 0.
    static func number(_ v: Any?) -> Double? {
        guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        return n.doubleValue
    }

    /// A JSON number with no fraction (5.0 counts, as in JavaScript), within the range a double holds exactly.
    static func integer(_ v: Any?) -> Int? {
        guard let d = number(v), d == d.rounded(), abs(d) <= 9_007_199_254_740_991 else { return nil }
        return Int(d)
    }

    /// An EC P-256 public key as x and y, both canonical base64url of 32 bytes (a second spelling of the same key
    /// would have a second thumbprint).
    static func jwk(_ v: Any?) throws -> (x: String, y: String) {
        guard let j = v as? [String: Any], j["kty"] as? String == "EC", j["crv"] as? String == "P-256",
              let x = j["x"] as? String, let y = j["y"] as? String, canonical32(x), canonical32(y) else { throw GrantError("not a P-256 jwk") }
        return (x, y)
    }

    private static func canonical32(_ s: String) -> Bool {
        guard let d = DPoP.b64url(Substring(s)), d.count == 32 else { return false }
        return DPoP.enc(d) == s
    }

    static func publicKey(_ k: (x: String, y: String)) throws -> P256.Signing.PublicKey {
        guard let xd = DPoP.b64url(Substring(k.x)), let yd = DPoP.b64url(Substring(k.y)), xd.count == 32, yd.count == 32,
              let key = try? P256.Signing.PublicKey(x963Representation: Data([0x04]) + xd + yd) else { throw GrantError("not a P-256 jwk") }
        return key
    }

    static func thumbprint(_ k: (x: String, y: String)) -> String { DPoP.thumbprint(x: k.x, y: k.y) }

    /// Parse without checking the signature.
    static func peek(_ jws: String) throws -> (header: [String: Any], claims: [String: Any], parts: [String]) {
        let parts = split(jws, 0x2E)
        guard parts.count == 3 else { throw GrantError("not a compact JWS") }
        guard let hd = DPoP.b64url(Substring(parts[0])), let cd = DPoP.b64url(Substring(parts[1])),
              let h = try? JSONSerialization.jsonObject(with: hd) as? [String: Any],
              let c = try? JSONSerialization.jsonObject(with: cd) as? [String: Any] else { throw GrantError("unreadable JWS") }
        return (h, c, parts)
    }

    /// Parse, require ES256 and check the signature with `key`.
    static func verify(_ jws: String, key: (x: String, y: String)) throws -> Parsed {
        let (header, claims, parts) = try peek(jws)
        guard header["alg"] as? String == "ES256" else { throw GrantError("only ES256 is accepted") }
        let pub = try publicKey(key)
        guard let sd = DPoP.b64url(Substring(parts[2])), let sig = try? P256.Signing.ECDSASignature(rawRepresentation: sd),
              pub.isValidSignature(sig, for: Data("\(parts[0]).\(parts[1])".utf8)) else { throw GrantError("bad signature") }
        return Parsed(header: header, claims: claims, input: "\(parts[0]).\(parts[1])")
    }
}

/// Use grants (Stand-in section 5.3 and 5.4): what a consumer far from the custodian may do with a key, as RFC 9396
/// `secret_use` details in a chain of ES256 JWS. A holder can narrow a grant for a sub-agent; it can never widen one.
/// This is the Swift twin of protocol/poc/grant.mjs and follows it rule for rule.
public enum GrantChain {
    public static let typ = "sti-grant+jwt"
    static let maxLinks = 5
    static let maxBytes = 16384
    static let thumbprintURN = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"

    public enum Approval: String, Sendable {
        case none, writes, each
        /// Stricter is higher.
        var rank: Int { switch self { case .none: 0; case .writes: 1; case .each: 2 } }
    }

    /// One normalised `secret_use` detail.
    public struct Detail: Equatable, Sendable {
        public struct Limits: Equatable, Sendable {
            public var perMinute: Int?
            public var quota: Int?
            public var hours: String?
            public var tz: String?
            public init(perMinute: Int? = nil, quota: Int? = nil, hours: String? = nil, tz: String? = nil) {
                self.perMinute = perMinute; self.quota = quota; self.hours = hours; self.tz = tz
            }
        }
        public var identifier: String
        public var locations: [String]
        /// Uppercased. Empty means any method.
        public var actions: [String]
        /// Empty means any path.
        public var paths: [String]
        public var denyPaths: [String]
        public var limits: Limits
        public var approval: Approval
        public init(identifier: String, locations: [String], actions: [String] = [], paths: [String] = [], denyPaths: [String] = [], limits: Limits = Limits(), approval: Approval = .none) {
            self.identifier = identifier; self.locations = locations; self.actions = actions; self.paths = paths
            self.denyPaths = denyPaths; self.limits = limits; self.approval = approval
        }
    }

    /// One verified link of a chain.
    public struct Link: Sendable {
        public let iss: String
        public let sub: String
        public let aud: String
        public let iat: Int
        public let exp: Int
        public let jti: String
        public let cnfJWK: (x: String, y: String)
        public let depth: Int
        public let maxDepth: Int
        public let details: [Detail]
        /// Base64url SHA-256 of the link's signing input. Budgets are keyed by this, not by `jti`: a holder picks its
        /// child's `jti` and could otherwise pick a sibling's to spend that sibling's counters.
        public let linkSHA256: String
    }

    // MARK: detail

    private static let known: Set<String> = ["type", "identifier", "locations", "actions", "paths", "deny_paths", "limits", "approval"]
    private static let limitKeys: Set<String> = ["per_minute", "quota", "hours", "tz"]

    /// A member that is absent or null reads as absent, as `??` does in the reference.
    private static func member(_ d: [String: Any], _ k: String) -> Any? {
        guard let v = d[k], !(v is NSNull) else { return nil }
        return v
    }

    private static func strings(_ v: Any?, _ what: String) throws -> [String] {
        guard let v else { return [] }
        guard let a = v as? [Any] else { throw GrantError("\(what) is a list of strings") }
        return try a.map { guard let s = $0 as? String else { throw GrantError("\(what) is a list of strings") }; return s }
    }

    /// Closed world: a member this version does not know is refused, never ignored, so nobody can smuggle in a widening.
    public static func detail(_ d: [String: Any]) throws -> Detail {
        let unknown = GrantError("unknown member in a secret_use detail")
        var limitsRaw: [String: Any] = [:]
        if let l = member(d, "limits") {
            guard let ld = l as? [String: Any] else { throw unknown }
            limitsRaw = ld
        }
        if d.keys.contains(where: { !known.contains($0) }) || limitsRaw.keys.contains(where: { !limitKeys.contains($0) }) { throw unknown }
        if let t = member(d, "type"), t as? String != "secret_use" { throw GrantError("not a secret_use detail") }
        let locations = try strings(member(d, "locations"), "locations")
        let actions = try strings(member(d, "actions"), "actions").map { $0.uppercased() }
        let paths = try strings(member(d, "paths"), "paths")
        let deny = try strings(member(d, "deny_paths"), "deny_paths")
        if deny.count > 64 || !deny.allSatisfy(denyPattern) { throw GrantError("deny_paths is a list of up to 64 plain paths, * only as a whole segment") }
        guard let identifier = member(d, "identifier") as? String, !identifier.isEmpty, !locations.isEmpty else {
            throw GrantError("a secret_use detail needs an identifier and at least one location")
        }
        var approval = Approval.none
        if let a = member(d, "approval") {
            guard let s = a as? String, let ap = Approval(rawValue: s) else { throw GrantError("approval is none, writes or each") }
            approval = ap
        }
        var limits = Detail.Limits()
        // A limit is a positive integer: 0 would read as "no limit" in one implementation and "nothing" in another.
        for (key, slot) in [("per_minute", \Detail.Limits.perMinute), ("quota", \Detail.Limits.quota)] {
            guard let raw = limitsRaw[key] else { continue }
            guard let n = GrantJOSE.integer(raw), n > 0 else { throw GrantError("\(key) is a positive integer") }
            limits[keyPath: slot] = n
        }
        if let raw = limitsRaw["hours"] {
            guard let h = raw as? String, validHours(h) else { throw GrantError("hours is \"HH-HH\", 0 to 24, start and end different") }
            limits.hours = h
        }
        if let raw = limitsRaw["tz"] {
            guard limits.hours != nil, let tz = raw as? String, zone(tz) != nil else { throw GrantError("tz is an IANA time zone name, and only with hours") }
            limits.tz = tz
        }
        guard actions.allSatisfy({ !$0.isEmpty && $0.unicodeScalars.allSatisfy { $0.value >= 0x41 && $0.value <= 0x5A } }),
              paths.allSatisfy({ $0.utf8.first == 0x2F }) else { throw GrantError("actions are methods and paths start with /") }
        return Detail(identifier: identifier, locations: locations, actions: actions, paths: paths, denyPaths: deny, limits: limits, approval: approval)
    }

    /// "HH-HH": two ASCII digits each, 0 to 24, start and end different.
    private static func validHours(_ h: String) -> Bool {
        let b = Array(h.utf8)
        func digit(_ i: Int) -> Int? { b[i] >= 0x30 && b[i] <= 0x39 ? Int(b[i]) - 0x30 : nil }
        guard b.count == 5, b[2] == 0x2D, let a = digit(0), let c = digit(1), let d = digit(3), let e = digit(4) else { return false }
        let start = a * 10 + c, end = d * 10 + e
        return start <= 24 && end <= 24 && start != end
    }

    /// A time zone for `hours`: an IANA name as the database spells it, letter case included ("UTC", "Europe/Belgrade").
    /// A name counts only if Foundation gives it back unchanged or lists it (it hands "UTC" back as "GMT", so that one
    /// is named). Which aliases pass depends on the time zone data of the machine, as it does for Intl in the reference.
    public static func zone(_ tz: String) -> TimeZone? {
        let parts = GrantJOSE.split(tz, 0x2F)
        func isLetter(_ b: UInt8) -> Bool { (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) }
        func isNameByte(_ b: UInt8) -> Bool { isLetter(b) || (b >= 0x30 && b <= 0x39) || b == 0x5F || b == 0x2B || b == 0x2D }
        guard let first = parts.first?.utf8.first, isLetter(first),
              parts.allSatisfy({ !$0.isEmpty && $0.utf8.allSatisfy(isNameByte) }),
              let z = TimeZone(identifier: tz) else { return nil }
        return z.identifier == tz || tz == "UTC" || TimeZone.knownTimeZoneIdentifiers.contains(tz) ? z : nil
    }

    // MARK: paths

    /// Path scopes match whole segments: "/user" covers "/user" and "/user/repos", never "/users/someone". A scope that
    /// ends in "/" covers what is below it. Compared as bytes, as JavaScript compares code units: Swift String equality
    /// would treat canonically equivalent spellings as one.
    static func under(_ path: String, _ scope: String) -> Bool {
        let p = Array(path.utf8), s = Array(scope.utf8)
        if p == s { return true }
        return p.starts(with: s.last == 0x2F ? s : s + [0x2F])
    }

    private static let star: [UInt8] = [0x2A]

    static func denyPattern(_ x: String) -> Bool {
        let b = Array(x.utf8)
        guard b.count <= 1024, b.first == 0x2F, b.allSatisfy({ $0 >= 0x21 && $0 <= 0x7E }) else { return false }
        if b.contains(where: { $0 == 0x25 || $0 == 0x3B || $0 == 0x3F || $0 == 0x23 }) { return false }
        let segs = GrantJOSE.split(x, 0x2F)
        if x.contains("//") || segs.contains(".") || segs.contains("..") { return false }
        return segs.allSatisfy { $0 == "*" || !$0.contains("*") }
    }

    /// The non-empty segments of the part before the first `?`.
    private static func segments(_ p: String) -> [[UInt8]] {
        var out: [[UInt8]] = [], cur: [UInt8] = []
        for b in p.utf8 {
            if b == 0x3F { break }
            if b == 0x2F { if !cur.isEmpty { out.append(cur); cur = [] } } else { cur.append(b) }
        }
        if !cur.isEmpty { out.append(cur) }
        return out
    }

    /// A to Z lowered, nothing else, so every implementation lowers the same way.
    private static func lower(_ b: [UInt8]) -> [UInt8] { b.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 32 : $0 } }

    /// One request segment as an upstream might read it: percent-decoded as UTF-8, cut at the first `;` (catching `%3b`
    /// matrix parameters too), A to Z lowered. nil when it does not decode (what decodeURIComponent throws on).
    private static func readSegment(_ s: [UInt8]) -> [UInt8]? {
        var out: [UInt8] = []
        var i = s.startIndex
        func hex(_ b: UInt8) -> UInt8? {
            switch b {
            case 0x30...0x39: b - 0x30
            case 0x41...0x46: b - 0x41 + 10
            case 0x61...0x66: b - 0x61 + 10
            default: nil
            }
        }
        while i < s.endIndex {
            if s[i] == 0x25 {
                guard i + 2 < s.endIndex, let h = hex(s[i + 1]), let l = hex(s[i + 2]) else { return nil }
                out.append(h << 4 | l); i += 3
            } else { out.append(s[i]); i += 1 }
        }
        guard String(validating: out, as: UTF8.self) != nil else { return nil }
        let base = Array(out.prefix { $0 != 0x3B })
        return lower(base)
    }

    /// Deny paths are compared the way an upstream might read the path, not byte for byte. A `*` segment stands for any
    /// one segment. A segment that does not decode matches any segment of a deny path: how the upstream reads it is
    /// anyone's guess. Callers check the path is plain first (no dot segment, no encoded dot, slash or percent, no `//`).
    static func denied(_ path: String, _ deny: [String]) -> Bool {
        if deny.isEmpty { return false }
        // C35: white space around a segment is trimmed, and a segment of white space only is dropped (Spring MVC before the
        // CVE-2016-5007 fix); nil stays "does not decode".
        var segs: [[UInt8]?] = []
        for r in segments(path) {
            guard let d = readSegment(r) else { segs.append(nil); continue }
            let t = trimJava(d)
            if !t.isEmpty { segs.append(t) }
        }
        // The last segment is also read cut at its first '.' when something is left before it: a format suffix, which
        // Rails routes to the same action (/v1/tokens.json is /v1/tokens).
        var cut: [[UInt8]?]?
        if let last = segs.last, let l = last, let dot = l.firstIndex(of: 0x2E), dot > 0 {
            let c = trimJava(Array(l[..<dot]))
            if !c.isEmpty { cut = Array(segs.dropLast()) + [c] }
        }
        func match(_ pat: [[UInt8]], _ s: [[UInt8]?]) -> Bool {
            pat.count <= s.count && pat.indices.allSatisfy { pat[$0] == star || s[$0] == nil || s[$0]! == pat[$0] }
        }
        return deny.contains { x in
            let pat = segments(String(decoding: lower(Array(x.utf8)), as: UTF8.self))
            return match(pat, segs) || (cut.map { match(pat, $0) } ?? false)
        }
    }

    /// White space as Java's Character.isWhitespace has it (Go reference `javaSpace`).
    private static func javaSpace(_ r: Unicode.Scalar) -> Bool {
        switch r.value {
        case 0x09...0x0D, 0x1C...0x20, 0x1680, 0x2000...0x2006, 0x2008...0x200A, 0x2028, 0x2029, 0x205F, 0x3000: return true
        default: return false
        }
    }

    /// Trims `javaSpace` from both ends of a decoded (valid UTF-8) segment.
    private static func trimJava(_ b: [UInt8]) -> [UInt8] {
        var sc = Array(String(decoding: b, as: UTF8.self).unicodeScalars)
        while let f = sc.first, javaSpace(f) { sc.removeFirst() }
        while let l = sc.last, javaSpace(l) { sc.removeLast() }
        var s = String.UnicodeScalarView(); s.append(contentsOf: sc)
        return Array(String(s).utf8)
    }

    /// Does deny path `c` deny at least what `p` denies? A `*` in `c` covers anything in `p`; a name covers only itself.
    private static func denyCovers(_ c: String, _ p: String) -> Bool {
        let a = segments(String(decoding: lower(Array(c.utf8)), as: UTF8.self)), b = segments(String(decoding: lower(Array(p.utf8)), as: UTF8.self))
        return a.count <= b.count && a.indices.allSatisfy { a[$0] == star || a[$0] == b[$0] }
    }

    // MARK: narrowing

    private static func same(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }

    private static func limitOK(_ p: Int?, _ c: Int?) -> Bool {
        guard let p, p > 0 else { return true }
        guard let c else { return false }
        return c > 0 && c <= p
    }

    /// Is `child` equal to or narrower than `parent`? Both are normalised details.
    public static func narrower(parent p: Detail, child c: Detail) -> Bool {
        if !same(c.identifier, p.identifier) { return false }
        if c.locations.isEmpty || !c.locations.allSatisfy({ l in p.locations.contains { same($0, l) } }) { return false }
        if !p.actions.isEmpty && (c.actions.isEmpty || !c.actions.allSatisfy({ a in p.actions.contains { same($0, a) } })) { return false }
        if !p.paths.isEmpty && (c.paths.isEmpty || !c.paths.allSatisfy({ x in p.paths.contains { under(x, $0) } })) { return false }
        // A child denies at least what its parent denies; it may deny more.
        if !p.denyPaths.allSatisfy({ x in c.denyPaths.contains { denyCovers($0, x) } }) { return false }
        if !limitOK(p.limits.perMinute, c.limits.perMinute) || !limitOK(p.limits.quota, c.limits.quota) { return false }
        if let h = p.limits.hours, !h.isEmpty, c.limits.hours != h || c.limits.tz != p.limits.tz { return false }
        return c.approval.rank >= p.approval.rank
    }

    private static func covered(_ parents: [Detail], _ children: [Detail]) -> Bool {
        !children.isEmpty && children.allSatisfy { c in parents.contains { narrower(parent: $0, child: c) } }
    }

    // MARK: verify

    private struct Parent {
        let cnf: (x: String, y: String)
        let iat: Int, exp: Int, depth: Int, maxDepth: Int
        let details: [Detail]
        let input: String
    }

    /// Checks every link offline against one trust anchor. Returns every link's claims, root first; throws the reason on
    /// any doubt. `revoked` holds jti values: revoking a link revokes all below it.
    public static func verify(_ chain: String, anchorID: String, anchorJWK: (x: String, y: String), audience: String, revoked: Set<String>, now: Date) throws -> [Link] {
        guard chain.utf8.count <= maxBytes else { throw GrantError("grant missing or too large") }
        let links = GrantJOSE.split(chain, 0x7E)
        guard links.count <= maxLinks else { throw GrantError("grant chain too long") }
        let t = now.timeIntervalSince1970
        var parent: Parent?
        var seen = Set<String>(), all: [Link] = []
        for link in links {
            let signer = parent?.cnf ?? anchorJWK
            let p = try GrantJOSE.verify(link, key: signer)
            let claims = p.claims
            guard p.header["typ"] as? String == typ else { throw GrantError("not a grant") }
            guard let jti = claims["jti"] as? String, !jti.isEmpty else { throw GrantError("grant has no jti") }
            if seen.contains(jti) { throw GrantError("grant chain repeats a link") }
            if revoked.contains(jti) { throw GrantError("grant revoked") }
            guard let sub = claims["sub"] as? String, !sub.isEmpty else { throw GrantError("grant names no agent") }
            seen.insert(jti)
            guard let aud = claims["aud"] as? String, aud == audience else { throw GrantError("grant is for another swap point") }
            guard let expD = GrantJOSE.number(claims["exp"]), let iatD = GrantJOSE.number(claims["iat"]), expD > t, iatD <= t + 60 else {
                throw GrantError("grant expired or not yet valid")
            }
            guard let iat = GrantJOSE.integer(claims["iat"]), let exp = GrantJOSE.integer(claims["exp"]), exp - iat <= 3600 else {
                throw GrantError("a grant lives an hour at most")
            }
            guard let cnfObj = claims["cnf"] as? [String: Any], let cnfRaw = cnfObj["jwk"], !(cnfRaw is NSNull) else { throw GrantError("grant is not bound to a key") }
            let cnf = try GrantJOSE.jwk(cnfRaw)
            // A point off the curve could never sign anything; refuse it now, not when a proof first fails.
            _ = try GrantJOSE.publicKey(cnf)
            var details: [Detail] = []
            if let raw = claims["authorization_details"], !(raw is NSNull) {
                guard let arr = raw as? [Any] else { throw GrantError("unknown member in a secret_use detail") }
                details = try arr.map {
                    guard let d = $0 as? [String: Any] else { throw GrantError("unknown member in a secret_use detail") }
                    return try detail(d)
                }
            }
            let iss = claims["iss"] as? String
            let depth = GrantJOSE.integer(claims["depth"]), maxDepth = GrantJOSE.integer(claims["max_depth"])
            if let parent {
                guard iss == thumbprintURN + GrantJOSE.thumbprint(parent.cnf) else { throw GrantError("child grant not signed by the parent holder") }
                guard claims["par"] as? String == GrantJOSE.sha256u(parent.input) else { throw GrantError("child grant does not name its parent") }
                guard let depth, let maxDepth, depth == parent.depth + 1, maxDepth == parent.maxDepth, depth <= maxDepth else { throw GrantError("grant depth") }
                if exp > parent.exp { throw GrantError("child grant outlives its parent") }
                if iat < parent.iat { throw GrantError("child grant is older than its parent") }
                if !covered(parent.details, details) { throw GrantError("child grant is wider than its parent") }
            } else {
                var par = false
                if let v = claims["par"], !(v is NSNull) { par = true }
                guard iss == anchorID, depth == 0, !par else { throw GrantError("root grant not from this custodian") }
            }
            // The reference lets a root without max_depth through, which leaves the chain's depth unbounded below the
            // five-link cap. A custodian always sets it, so a root without a whole non-negative one is refused here.
            guard let depth, let maxDepth, maxDepth >= 0 else { throw GrantError("grant depth") }
            parent = Parent(cnf: cnf, iat: iat, exp: exp, depth: depth, maxDepth: maxDepth, details: details, input: p.input)
            all.append(Link(iss: iss ?? "", sub: sub, aud: aud, iat: iat, exp: exp, jti: jti, cnfJWK: cnf, depth: depth, maxDepth: maxDepth, details: details, linkSHA256: GrantJOSE.sha256u(p.input)))
        }
        return all
    }

    // MARK: allowing

    /// Every detail of a link that allows this request, each with its index in the link: [(detail, index)].
    public static func allowing(_ link: Link, name: String, origin: String, method: String, path: String) -> [(Detail, Int)] {
        let p = String(decoding: path.utf8.prefix { $0 != 0x3F }, as: UTF8.self)
        let m = method.uppercased()
        return link.details.enumerated().compactMap { i, d in
            guard same(d.identifier, name), d.locations.contains(where: { same($0, origin) }),
                  d.actions.isEmpty || d.actions.contains(where: { same($0, m) }),
                  d.paths.isEmpty || d.paths.contains(where: { under(p, $0) }),
                  !denied(p, d.denyPaths) else { return nil }
            return (d, i)
        }
    }
}
