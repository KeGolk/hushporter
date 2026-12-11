import CryptoKit
import Foundation
import Testing
@testable import GateCore

/// A P-256 test key with its public half as the base64url x and y a JWK carries.
struct GKey {
    let key = P256.Signing.PrivateKey()
    var x: String { DPoP.enc(key.publicKey.x963Representation[1..<33]) }
    var y: String { DPoP.enc(key.publicKey.x963Representation[33..<65]) }
    var xy: (x: String, y: String) { (x, y) }
    var jwk: [String: Any] { ["kty": "EC", "crv": "P-256", "x": x, "y": y] }
    var thumbprint: String { DPoP.thumbprint(x: x, y: y) }
}

/// Builds grants the way the reference does, from plain dictionaries, so a test can break one rule at a time.
enum GK {
    static let aud = "https://gate.example"
    static let anchorID = "https://custodian.example"
    static let t0 = 1_800_000_000
    /// A moment inside every default link's life: the root lives t0 to t0+900, a child t0+10 to t0+600.
    static let now = Date(timeIntervalSince1970: Double(t0 + 20))

    static var gh: [String: Any] { ["identifier": "GITHUB_TOKEN", "locations": ["https://api.github.com"], "actions": ["GET"], "paths": ["/repos/kegolk/"]] }

    static func sha256u(_ s: String) -> String { DPoP.enc(Data(SHA256.hash(data: Data(s.utf8)))) }

    static func b64(_ obj: Any) -> String {
        DPoP.enc(try! JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]))
    }

    static func jws(header: [String: Any], claims: [String: Any], key: P256.Signing.PrivateKey) -> String {
        let input = "\(b64(header)).\(b64(claims))"
        return "\(input).\(DPoP.enc(try! key.signature(for: Data(input.utf8)).rawRepresentation))"
    }

    static func header(_ edit: (inout [String: Any]) -> Void = { _ in }) -> [String: Any] {
        var h: [String: Any] = ["typ": "sti-grant+jwt", "alg": "ES256"]
        edit(&h)
        return h
    }

    static func root(custodian: GKey, holder: GKey, details: [[String: Any]] = [gh], maxDepth: Int = 2, jti: String = "root-jti",
                     header edit: (inout [String: Any]) -> Void = { _ in }, claims mutate: (inout [String: Any]) -> Void = { _ in }) -> String {
        var c: [String: Any] = ["iss": anchorID, "sub": "cloud-session", "aud": aud, "iat": t0, "exp": t0 + 900, "jti": jti,
                                "cnf": ["jwk": holder.jwk], "depth": 0, "max_depth": maxDepth, "authorization_details": details]
        mutate(&c)
        return jws(header: header(edit), claims: c, key: custodian.key)
    }

    /// Appends a child to `chain`. The parent's holder `signer` signs it unless a test says otherwise.
    static func child(_ chain: String, signer: GKey, holder: GKey, details: [[String: Any]] = [gh], jti: String = "child-jti",
                      header edit: (inout [String: Any]) -> Void = { _ in }, claims mutate: (inout [String: Any]) -> Void = { _ in }) -> String {
        let parentLink = chain.split(separator: "~", omittingEmptySubsequences: false).last.map(String.init)!
        let parts = parentLink.split(separator: ".").map(String.init)
        let parent = try! JSONSerialization.jsonObject(with: DPoP.b64url(Substring(parts[1]))!) as! [String: Any]
        let pcnf = (parent["cnf"] as! [String: Any])["jwk"] as! [String: Any]
        var c: [String: Any] = [
            "iss": "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" + DPoP.thumbprint(x: pcnf["x"] as! String, y: pcnf["y"] as! String),
            "sub": "sub-agent", "aud": aud, "iat": t0 + 10, "exp": t0 + 600, "jti": jti, "cnf": ["jwk": holder.jwk],
            "depth": (parent["depth"] as! Int) + 1, "max_depth": parent["max_depth"] as! Int,
            "par": sha256u("\(parts[0]).\(parts[1])"), "authorization_details": details,
        ]
        mutate(&c)
        return chain + "~" + jws(header: header(edit), claims: c, key: signer.key)
    }

    /// What the swap point says about a chain: the reason it refuses it, or "accepted".
    static func verdict(_ chain: String, anchor: GKey, revoked: Set<String> = [], at: Date = now, audience: String = aud) -> String {
        do {
            _ = try GrantChain.verify(chain, anchorID: anchorID, anchorJWK: anchor.xy, audience: audience, revoked: revoked, now: at)
            return "accepted"
        } catch { return "\(error)" }
    }

    static func at(_ seconds: Int) -> Date { Date(timeIntervalSince1970: Double(seconds)) }
}

// MARK: valid chains

@Test func aValidRootVerifies() throws {
    let c = GKey(), h = GKey()
    let chain = GK.root(custodian: c, holder: h)
    let links = try GrantChain.verify(chain, anchorID: GK.anchorID, anchorJWK: c.xy, audience: GK.aud, revoked: [], now: GK.now)
    #expect(links.count == 1)
    let l = links[0]
    #expect(l.iss == GK.anchorID && l.sub == "cloud-session" && l.aud == GK.aud)
    #expect(l.iat == GK.t0 && l.exp == GK.t0 + 900 && l.jti == "root-jti")
    #expect(l.depth == 0 && l.maxDepth == 2)
    #expect(l.cnfJWK.x == h.x && l.cnfJWK.y == h.y)
    #expect(l.details.count == 1 && l.details[0].identifier == "GITHUB_TOKEN" && l.details[0].paths == ["/repos/kegolk/"])
    let signingInput = chain.split(separator: ".").prefix(2).joined(separator: ".")
    #expect(l.linkSHA256 == GK.sha256u(signingInput))
}

@Test func aValidTwoLinkChainVerifiesRootFirst() throws {
    let c = GKey(), a = GKey(), b = GKey()
    let root = GK.root(custodian: c, holder: a)
    let narrow: [String: Any] = ["identifier": "GITHUB_TOKEN", "locations": ["https://api.github.com"], "actions": ["GET"], "paths": ["/repos/kegolk/hushporter"],
                                 "limits": ["quota": 1], "approval": "each"]
    let chain = GK.child(root, signer: a, holder: b, details: [narrow])
    let links = try GrantChain.verify(chain, anchorID: GK.anchorID, anchorJWK: c.xy, audience: GK.aud, revoked: [], now: GK.now)
    #expect(links.map(\.depth) == [0, 1])
    #expect(links.map(\.sub) == ["cloud-session", "sub-agent"])
    #expect(links[1].iss == "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" + a.thumbprint)
    #expect(links[1].cnfJWK.x == b.x)
    #expect(links[1].details[0].limits.quota == 1 && links[1].details[0].approval == .each)
    #expect(links[0].linkSHA256 != links[1].linkSHA256)
}

@Test func aFiveLinkChainPassesAndASixthIsTooMany() {
    let c = GKey()
    var keys = (0..<6).map { _ in GKey() }
    var chain = GK.root(custodian: c, holder: keys[0], maxDepth: 5)
    for i in 1..<5 { chain = GK.child(chain, signer: keys[i - 1], holder: keys[i], jti: "j\(i)") }
    #expect(GK.verdict(chain, anchor: c) == "accepted")
    keys.append(GKey())
    let six = GK.child(chain, signer: keys[4], holder: keys[5], jti: "j5")
    #expect(GK.verdict(six, anchor: c) == "grant chain too long")
}

@Test func aLifetimeOfExactlyAnHourIsAllowed() {
    let c = GKey(), h = GKey()
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["exp"] = GK.t0 + 3600 }), anchor: c) == "accepted")
}

// MARK: root refusals

@Test func aRootSignedByAnotherKeyIsRefused() {
    let c = GKey(), forger = GKey(), h = GKey()
    #expect(GK.verdict(GK.root(custodian: forger, holder: h), anchor: c) == "bad signature")
}

@Test func theRootMustNameThisCustodianAtDepthZeroWithNoParent() {
    let c = GKey(), h = GKey()
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["iss"] = "https://other.example" }), anchor: c) == "root grant not from this custodian")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["depth"] = 1 }), anchor: c) == "root grant not from this custodian")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["par"] = "abc" }), anchor: c) == "root grant not from this custodian")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0.removeValue(forKey: "max_depth") }), anchor: c) == "grant depth")
}

@Test func anotherAudienceIsRefused() {
    let c = GKey(), h = GKey()
    #expect(GK.verdict(GK.root(custodian: c, holder: h), anchor: c, audience: "https://other-gate.example") == "grant is for another swap point")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["aud"] = "https://other-gate.example" }), anchor: c) == "grant is for another swap point")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["aud"] = [GK.aud] }), anchor: c) == "grant is for another swap point")
}

@Test func anExpiredOrNotYetValidGrantIsRefused() {
    let c = GKey(), h = GKey()
    let chain = GK.root(custodian: c, holder: h)
    #expect(GK.verdict(chain, anchor: c, at: GK.at(GK.t0 + 900)) == "grant expired or not yet valid")
    #expect(GK.verdict(chain, anchor: c, at: GK.at(GK.t0 + 899)) == "accepted")
    // iat 61 s ahead of the clock is refused, 60 s ahead is allowed.
    #expect(GK.verdict(chain, anchor: c, at: GK.at(GK.t0 - 61)) == "grant expired or not yet valid")
    #expect(GK.verdict(chain, anchor: c, at: GK.at(GK.t0 - 60)) == "accepted")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0.removeValue(forKey: "exp") }), anchor: c) == "grant expired or not yet valid")
}

@Test func aLifetimeOverAnHourIsRefused() {
    let c = GKey(), h = GKey()
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["exp"] = GK.t0 + 3601 }), anchor: c) == "a grant lives an hour at most")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["iat"] = 1.5 }), anchor: c) == "a grant lives an hour at most")
}

@Test func theHeaderMustBeAGrantSignedWithES256() {
    let c = GKey(), h = GKey()
    #expect(GK.verdict(GK.root(custodian: c, holder: h, header: { $0["typ"] = "JWT" }), anchor: c) == "not a grant")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, header: { $0.removeValue(forKey: "typ") }), anchor: c) == "not a grant")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, header: { $0["alg"] = "HS256" }), anchor: c) == "only ES256 is accepted")
    // alg none: a header and a payload and an empty signature.
    let none = "\(GK.b64(["typ": "sti-grant+jwt", "alg": "none"])).\(GK.b64(["iss": GK.anchorID, "sub": "x", "aud": GK.aud, "iat": GK.t0, "exp": GK.t0 + 900, "jti": "n", "depth": 0, "max_depth": 2]))."
    #expect(GK.verdict(none, anchor: c) == "only ES256 is accepted")
    // A signer named in the header is never used: the key comes from the anchor.
    var forged = GK.root(custodian: GKey(), holder: h, header: { $0["jwk"] = c.jwk; $0["kid"] = "anchor" })
    #expect(GK.verdict(forged, anchor: c) == "bad signature")
    forged = "not.a.jws.at.all"
    #expect(GK.verdict(forged, anchor: c) == "not a compact JWS")
    #expect(GK.verdict("", anchor: c) == "not a compact JWS")
    #expect(GK.verdict("!!!.???.***", anchor: c) == "unreadable JWS")
}

@Test func aGrantNeedsAnAgentAJtiAndAKey() {
    let c = GKey(), h = GKey()
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0.removeValue(forKey: "sub") }), anchor: c) == "grant names no agent")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["sub"] = "" }), anchor: c) == "grant names no agent")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0.removeValue(forKey: "jti") }), anchor: c) == "grant has no jti")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0.removeValue(forKey: "cnf") }), anchor: c) == "grant is not bound to a key")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["cnf"] = ["jwk": ["kty": "EC", "crv": "P-384", "x": h.x, "y": h.y]] }), anchor: c) == "not a P-256 jwk")
    #expect(GK.verdict(GK.root(custodian: c, holder: h, claims: { $0["cnf"] = ["jwk": ["kty": "EC", "crv": "P-256", "x": h.x, "y": DPoP.enc(Data(repeating: 1, count: 32))]] }), anchor: c) == "not a P-256 jwk")
}

@Test func aRevokedLinkIsRefusedAndTakesEveryLinkBelowIt() {
    let c = GKey(), a = GKey(), b = GKey()
    let root = GK.root(custodian: c, holder: a)
    let chain = GK.child(root, signer: a, holder: b)
    #expect(GK.verdict(root, anchor: c, revoked: ["root-jti"]) == "grant revoked")
    #expect(GK.verdict(chain, anchor: c, revoked: ["root-jti"]) == "grant revoked")
    #expect(GK.verdict(chain, anchor: c, revoked: ["child-jti"]) == "grant revoked")
    #expect(GK.verdict(chain, anchor: c, revoked: ["other"]) == "accepted")
}

@Test func aChainMayNotRepeatAJti() {
    let c = GKey(), a = GKey(), b = GKey()
    let chain = GK.child(GK.root(custodian: c, holder: a), signer: a, holder: b, jti: "root-jti")
    #expect(GK.verdict(chain, anchor: c) == "grant chain repeats a link")
}

@Test func anOversizedChainIsRefusedBeforeAnythingIsParsed() {
    let c = GKey(), h = GKey()
    let big = GK.root(custodian: c, holder: h, claims: { $0["sub"] = String(repeating: "a", count: 17000) })
    #expect(big.utf8.count > 16384)
    #expect(GK.verdict(big, anchor: c) == "grant missing or too large")
}

// MARK: child refusals

@Test func aChildSignedByTheWrongKeyIsRefused() {
    let c = GKey(), a = GKey(), b = GKey(), stranger = GKey()
    let root = GK.root(custodian: c, holder: a)
    // The child's own key signing its own grant is the usual attempt.
    #expect(GK.verdict(GK.child(root, signer: b, holder: b), anchor: c) == "bad signature")
    #expect(GK.verdict(GK.child(root, signer: stranger, holder: b), anchor: c) == "bad signature")
    // The custodian's key does not sign children either.
    #expect(GK.verdict(GK.child(root, signer: c, holder: b), anchor: c) == "bad signature")
    // Signed by the right holder but claiming another issuer.
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["iss"] = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" + b.thumbprint }), anchor: c) == "child grant not signed by the parent holder")
}

@Test func aChildMustNameItsParentByHash() {
    let c = GKey(), a = GKey(), b = GKey()
    let root = GK.root(custodian: c, holder: a)
    let other = GK.root(custodian: c, holder: a, jti: "other-root")
    let otherInput = other.split(separator: ".").prefix(2).joined(separator: ".")
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["par"] = GK.sha256u(otherInput) }), anchor: c) == "child grant does not name its parent")
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0.removeValue(forKey: "par") }), anchor: c) == "child grant does not name its parent")
}

@Test func depthIsOneMoreEachLinkAndNeverOverMaxDepth() {
    let c = GKey(), a = GKey(), b = GKey(), d = GKey()
    let root = GK.root(custodian: c, holder: a, maxDepth: 1)
    #expect(GK.verdict(GK.child(root, signer: a, holder: b), anchor: c) == "accepted")
    let two = GK.child(GK.child(root, signer: a, holder: b), signer: b, holder: d, jti: "third")
    #expect(GK.verdict(two, anchor: c) == "grant depth")
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["depth"] = 0 }), anchor: c) == "grant depth")
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["depth"] = 2 }), anchor: c) == "grant depth")
    // A child cannot raise the cap it was issued under.
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["max_depth"] = 5 }), anchor: c) == "grant depth")
}

@Test func aChildNeitherOutlivesNorPredatesItsParent() {
    let c = GKey(), a = GKey(), b = GKey()
    let root = GK.root(custodian: c, holder: a)
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["exp"] = GK.t0 + 901 }), anchor: c) == "child grant outlives its parent")
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["exp"] = GK.t0 + 900 }), anchor: c) == "accepted")
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["iat"] = GK.t0 - 1 }), anchor: c) == "child grant is older than its parent")
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["iat"] = GK.t0 }), anchor: c) == "accepted")
}

@Test func aChildMustBeForTheSameAudienceAndNameAnAgent() {
    let c = GKey(), a = GKey(), b = GKey()
    let root = GK.root(custodian: c, holder: a)
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0["aud"] = "https://other.example" }), anchor: c) == "grant is for another swap point")
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, claims: { $0.removeValue(forKey: "sub") }), anchor: c) == "grant names no agent")
}

// MARK: narrowing

private var parentDetail: [String: Any] { [
    "identifier": "GITHUB_TOKEN", "locations": ["https://api.github.com"], "actions": ["GET", "POST"], "paths": ["/repos/kegolk/"], "deny_paths": ["/repos/kegolk/secret/*"],
    "limits": ["per_minute": 5, "quota": 10, "hours": "09-18", "tz": "UTC"], "approval": "writes",
] }

private func variant(_ edit: (inout [String: Any]) -> Void) -> [String: Any] {
    var d = parentDetail
    edit(&d)
    return d
}

private func limits(_ edit: (inout [String: Any]) -> Void) -> [String: Any] {
    var l = parentDetail["limits"] as! [String: Any]
    edit(&l)
    return l
}

@Test func aChildMayNarrowEveryWay() {
    let c = GKey(), a = GKey(), b = GKey()
    let root = GK.root(custodian: c, holder: a, details: [parentDetail])
    let narrower: [(String, [String: Any])] = [
        ("equal", parentDetail),
        ("fewer actions", variant { $0["actions"] = ["GET"] }),
        ("lower case actions", variant { $0["actions"] = ["get"] }),
        ("deeper path", variant { $0["paths"] = ["/repos/kegolk/hushporter", "/repos/kegolk/x/"] }),
        ("lower quota", variant { $0["limits"] = limits { $0["quota"] = 3 } }),
        ("lower per_minute", variant { $0["limits"] = limits { $0["per_minute"] = 1 } }),
        ("stricter approval", variant { $0["approval"] = "each" }),
        ("more deny paths", variant { $0["deny_paths"] = ["/repos/kegolk/secret/*", "/repos/kegolk/other"] }),
        ("wider deny path", variant { $0["deny_paths"] = ["/repos/*/*"] }),
        ("shorter deny path", variant { $0["deny_paths"] = ["/repos/kegolk/secret"] }),
        ("deny path in other case", variant { $0["deny_paths"] = ["/REPOS/kegolk/Secret/*"] }),
    ]
    for (label, d) in narrower {
        #expect(GK.verdict(GK.child(root, signer: a, holder: b, details: [d]), anchor: c) == "accepted", "\(label)")
    }
}

@Test func aChildMayNotWidenAnyWay() {
    let c = GKey(), a = GKey(), b = GKey()
    let root = GK.root(custodian: c, holder: a, details: [parentDetail])
    let wider: [(String, [String: Any])] = [
        ("another key", variant { $0["identifier"] = "OPENAI_API_KEY" }),
        ("another location", variant { $0["locations"] = ["https://api.github.com", "https://evil.example"] }),
        ("only another location", variant { $0["locations"] = ["https://evil.example"] }),
        ("an added action", variant { $0["actions"] = ["GET", "DELETE"] }),
        ("any action", variant { $0.removeValue(forKey: "actions") }),
        ("empty actions", variant { $0["actions"] = [String]() }),
        ("a path outside", variant { $0["paths"] = ["/repos/other"] }),
        ("a sibling prefix", variant { $0["paths"] = ["/repos/kegolkx"] }),
        ("the parent of the scope", variant { $0["paths"] = ["/repos"] }),
        ("any path", variant { $0.removeValue(forKey: "paths") }),
        ("root path", variant { $0["paths"] = ["/"] }),
        ("a bigger quota", variant { $0["limits"] = limits { $0["quota"] = 11 } }),
        ("no quota", variant { $0["limits"] = limits { $0.removeValue(forKey: "quota") } }),
        ("a bigger per_minute", variant { $0["limits"] = limits { $0["per_minute"] = 6 } }),
        ("no per_minute", variant { $0["limits"] = limits { $0.removeValue(forKey: "per_minute") } }),
        ("other hours", variant { $0["limits"] = limits { $0["hours"] = "09-19" } }),
        ("no hours", variant { $0["limits"] = ["per_minute": 5, "quota": 10] }),
        ("another zone", variant { $0["limits"] = limits { $0["tz"] = "Europe/Belgrade" } }),
        ("no zone", variant { $0["limits"] = limits { $0.removeValue(forKey: "tz") } }),
        ("looser approval", variant { $0["approval"] = "none" }),
        ("no approval", variant { $0.removeValue(forKey: "approval") }),
        ("no deny paths", variant { $0.removeValue(forKey: "deny_paths") }),
        ("a narrower deny path", variant { $0["deny_paths"] = ["/repos/kegolk/secret/one"] }),
    ]
    for (label, d) in wider {
        #expect(GK.verdict(GK.child(root, signer: a, holder: b, details: [d]), anchor: c) == "child grant is wider than its parent", "\(label)")
    }
    // A child with no details at all is not narrower; it is nothing.
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, details: []), anchor: c) == "child grant is wider than its parent")
    // One covered detail does not excuse a second that is not.
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, details: [parentDetail, variant { $0["identifier"] = "OTHER" }]), anchor: c) == "child grant is wider than its parent")
}

@Test func aParentWithNoActionsOrPathsLetsAChildPickAny() {
    let any: [String: Any] = ["identifier": "K", "locations": ["https://a.example"]]
    let p = try! GrantChain.detail(any)
    let c1 = try! GrantChain.detail(["identifier": "K", "locations": ["https://a.example"], "actions": ["get"], "paths": ["/x"]])
    #expect(GrantChain.narrower(parent: p, child: c1))
    // But a parent with a scope does not let a child drop it.
    #expect(!GrantChain.narrower(parent: c1, child: p))
}

@Test func theEmptyLocationListOfAChildIsNotASubset() {
    let p = GrantChain.Detail.make(["identifier": "K", "locations": ["https://a.example"]])
    var c = p
    c.locations = []
    #expect(!GrantChain.narrower(parent: p, child: c))
}

extension GrantChain.Detail {
    static func make(_ json: [String: Any]) -> GrantChain.Detail { try! GrantChain.detail(json) }
}

// MARK: closed world

@Test func aDetailWithAnUnknownMemberIsRefusedNotIgnored() {
    let c = GKey(), a = GKey(), b = GKey()
    let root = GK.root(custodian: c, holder: a)
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, details: [GK.gh.merging(["extra": "x"]) { $1 }]), anchor: c) == "unknown member in a secret_use detail")
    #expect(GK.verdict(GK.child(root, signer: a, holder: b, details: [GK.gh.merging(["limits": ["burst": 3]]) { $1 }]), anchor: c) == "unknown member in a secret_use detail")
    // A misspelt member must not turn a restriction off; here "aproval" is just another unknown.
    #expect(GK.verdict(GK.root(custodian: c, holder: a, details: [GK.gh.merging(["aproval": "each"]) { $1 }]), anchor: c) == "unknown member in a secret_use detail")
    #expect(throws: GrantError.self) { try GrantChain.detail(["identifier": "K", "locations": ["https://a.example"], "withhold_fields": ["value"]]) }
}

@Test func detailNormalisesAndRefusesWhatTheSpecRefuses() throws {
    let d = try GrantChain.detail(["identifier": "K", "locations": ["https://a.example"], "actions": ["get", "Post"], "paths": ["/a"]])
    #expect(d.actions == ["GET", "POST"] && d.approval == .none && d.limits == .init() && d.denyPaths.isEmpty)
    let base: [String: Any] = ["identifier": "K", "locations": ["https://a.example"]]
    func refused(_ edit: (inout [String: Any]) -> Void) -> String? {
        var j = base
        edit(&j)
        do { _ = try GrantChain.detail(j); return nil } catch { return "\(error)" }
    }
    #expect(refused { $0["type"] = "other" } == "not a secret_use detail")
    #expect(refused { $0.removeValue(forKey: "identifier") } == "a secret_use detail needs an identifier and at least one location")
    #expect(refused { $0["locations"] = [String]() } == "a secret_use detail needs an identifier and at least one location")
    #expect(refused { $0["approval"] = "sometimes" } == "approval is none, writes or each")
    #expect(refused { $0["actions"] = ["GET /x"] } == "actions are methods and paths start with /")
    #expect(refused { $0["actions"] = ["ge-t"] } == "actions are methods and paths start with /")
    #expect(refused { $0["paths"] = ["repos"] } == "actions are methods and paths start with /")
    for bad in [0, -1, 1.5, "5", true] as [Any] {
        #expect(refused { $0["limits"] = ["quota": bad] } == "quota is a positive integer", "quota \(bad)")
        #expect(refused { $0["limits"] = ["per_minute": bad] } == "per_minute is a positive integer", "per_minute \(bad)")
    }
    for bad in ["9-18", "09-9", "0918", "09-18 ", "25-26", "09-25", "09-09", "aa-bb", "٠٩-١٨"] {
        #expect(refused { $0["limits"] = ["hours": bad] } == "hours is \"HH-HH\", 0 to 24, start and end different", "hours \(bad)")
    }
    #expect(refused { $0["limits"] = ["hours": 9] } == "hours is \"HH-HH\", 0 to 24, start and end different")
    #expect(refused { $0["limits"] = ["hours": "22-06", "tz": "europe/belgrade"] } == "tz is an IANA time zone name, and only with hours")
    #expect(refused { $0["limits"] = ["hours": "22-06", "tz": "Not/AZone"] } == "tz is an IANA time zone name, and only with hours")
    #expect(refused { $0["limits"] = ["tz": "UTC"] } == "tz is an IANA time zone name, and only with hours")
    #expect(refused { $0["limits"] = ["hours": "22-06", "tz": "UTC"] } == nil)
    #expect(refused { $0["limits"] = ["hours": "00-24", "tz": "Europe/Belgrade"] } == nil)
    #expect(GrantChain.zone("UTC") != nil && GrantChain.zone("utc") == nil && GrantChain.zone("Europe/Belgrade") != nil)
}

@Test func denyPathsMustBePlain() {
    let base: [String: Any] = ["identifier": "K", "locations": ["https://a.example"]]
    func ok(_ deny: Any) -> Bool { (try? GrantChain.detail(base.merging(["deny_paths": deny]) { $1 })) != nil }
    #expect(ok(["/user/tokens", "/accounts/*/tokens", "/*"]))
    #expect(!ok(["user/tokens"]))
    #expect(!ok(["/user/%74okens"]))
    #expect(!ok(["/user;x"]))
    #expect(!ok(["/user?x"]))
    #expect(!ok(["/user#x"]))
    #expect(!ok(["/user//tokens"]))
    #expect(!ok(["/user/../tokens"]))
    #expect(!ok(["/user/./tokens"]))
    #expect(!ok(["/us*r"]))
    #expect(!ok(["/user/ tokens"]))
    #expect(!ok(["/usér"]))
    #expect(!ok("/user"))
    #expect(!ok((0..<65).map { "/p\($0)" }))
    #expect(ok((0..<64).map { "/p\($0)" }))
}

// MARK: allowing

@Test func allowingNamesTheDetailsThatCoverARequest() throws {
    let c = GKey(), h = GKey()
    let two: [[String: Any]] = [
        ["identifier": "GITHUB_TOKEN", "locations": ["https://api.github.com"], "actions": ["GET"], "paths": ["/repos/kegolk/"], "deny_paths": ["/repos/kegolk/secret/*"]],
        ["identifier": "GITHUB_TOKEN", "locations": ["https://api.github.com"], "actions": ["POST"], "paths": ["/user"]],
    ]
    let link = try #require(try GrantChain.verify(GK.root(custodian: c, holder: h, details: two), anchorID: GK.anchorID, anchorJWK: c.xy, audience: GK.aud, revoked: [], now: GK.now).last)
    func hits(_ name: String = "GITHUB_TOKEN", _ origin: String = "https://api.github.com", _ method: String, _ path: String) -> [Int] {
        GrantChain.allowing(link, name: name, origin: origin, method: method, path: path).map(\.1)
    }
    #expect(hits("GITHUB_TOKEN", "https://api.github.com", "get", "/repos/kegolk/hushporter") == [0])
    #expect(hits("GITHUB_TOKEN", "https://api.github.com", "GET", "/repos/kegolk/hushporter?x=1") == [0])
    #expect(hits("GITHUB_TOKEN", "https://api.github.com", "POST", "/user") == [1])
    #expect(hits("GITHUB_TOKEN", "https://api.github.com", "POST", "/user/emails") == [1])
    // Whole segments: /users/x is not under /user, /repos/kegolkx not under /repos/kegolk/.
    #expect(hits("GITHUB_TOKEN", "https://api.github.com", "POST", "/users/x").isEmpty)
    #expect(hits("GITHUB_TOKEN", "https://api.github.com", "GET", "/repos/kegolkx").isEmpty)
    #expect(hits("GITHUB_TOKEN", "https://api.github.com", "DELETE", "/user").isEmpty)
    #expect(hits("OTHER", "https://api.github.com", "GET", "/repos/kegolk/x").isEmpty)
    #expect(hits("GITHUB_TOKEN", "https://evil.example", "GET", "/repos/kegolk/x").isEmpty)
    // The deny path, however the upstream might spell it.
    for p in ["/repos/kegolk/secret/a", "/repos/kegolk/SECRET/a", "/repos/kegolk/%73ecret/a", "/repos/kegolk/secret;x=1/a", "/repos/kegolk/secret/%41", "/repos/kegolk/s%c3%a9cret/a", "/repos/kegolk/secret/%ff"] {
        // "s%c3%a9cret" decodes to "sécret", another word, so it is allowed; every other spelling reads as "secret".
        let expected = p.contains("s%c3%a9cret") ? [0] : []
        #expect(hits("GITHUB_TOKEN", "https://api.github.com", "GET", p) == expected, "\(p)")
    }
    #expect(hits("GITHUB_TOKEN", "https://api.github.com", "GET", "/repos/kegolk/secret") == [0])
    // An undecodable segment matches any name in a deny path: /repos/kegolk/%ff/a is read as possibly "secret".
    #expect(hits("GITHUB_TOKEN", "https://api.github.com", "GET", "/repos/kegolk/%ff/a").isEmpty)
}

@Test func aStarDenyPathStandsForAnyOneSegment() throws {
    let c = GKey(), h = GKey()
    let d: [String: Any] = ["identifier": "CF", "locations": ["https://api.cloudflare.com"], "deny_paths": ["/client/v4/user/tokens", "/client/v4/accounts/*/tokens"]]
    let link = try #require(try GrantChain.verify(GK.root(custodian: c, holder: h, details: [d]), anchorID: GK.anchorID, anchorJWK: c.xy, audience: GK.aud, revoked: [], now: GK.now).last)
    func ok(_ path: String) -> Bool { !GrantChain.allowing(link, name: "CF", origin: "https://api.cloudflare.com", method: "GET", path: path).isEmpty }
    #expect(ok("/client/v4/user"))
    #expect(ok("/client/v4/user/tokens-help"))
    #expect(ok("/client/v4/accounts/abc"))
    #expect(!ok("/client/v4/user/tokens"))
    #expect(!ok("/Client/V4/USER/Tokens/x"))
    #expect(!ok("/client/v4/accounts/abc/tokens"))
    #expect(!ok("/client/v4/accounts/%61bc/tokens/verify"))
    #expect(ok("/client/v4/accounts/abc/members"))
}

@Test func pathScopesCompareBytesNotCanonicalSpellings() {
    #expect(GrantChain.under("/a/b", "/a"))
    #expect(GrantChain.under("/a", "/a"))
    #expect(GrantChain.under("/a/b", "/a/"))
    #expect(!GrantChain.under("/a", "/a/"))
    #expect(!GrantChain.under("/ab", "/a"))
    // "e" followed by a combining acute is one Character in Swift and two code units in JavaScript: "/e" must not cover it.
    #expect(!GrantChain.under("/e\u{301}x", "/e"))
    #expect(GrantChain.under("/e\u{301}/x", "/e\u{301}"))
}

// MARK: byte compatibility with the reference

@Test func theReferenceChainVerifiesAndMeansWhatTheReferenceMeant() throws {
    let anchor = (x: RefVec.anchorX, y: RefVec.anchorY)
    let links = try GrantChain.verify(RefVec.chain, anchorID: RefVec.anchorID, anchorJWK: anchor, audience: RefVec.aud, revoked: [], now: GK.at(RefVec.now + 20))
    #expect(links.count == 2)
    #expect(links[0].details[0].actions == ["GET", "POST"] && links[0].details[0].limits == .init(perMinute: 30, quota: 500, hours: "09-18", tz: "Europe/Belgrade"))
    #expect(links[0].details[0].approval == .writes && links[0].details[0].denyPaths == ["/repos/kegolk/secret/*"])
    #expect(links[1].jti == "child-jti-1" && links[1].sub == "sub-agent" && links[1].depth == 1 && links[1].maxDepth == 2)
    #expect(links[1].cnfJWK.x == RefVec.subX && links[1].cnfJWK.y == RefVec.subY)
    #expect(links[1].details[0].approval == .each && links[1].details[0].limits.quota == 5)
    // The hash the reference put in `par` is the one this side computes for the root.
    #expect(links[0].linkSHA256 == GK.sha256u(RefVec.chain.split(separator: "~")[0].split(separator: ".").prefix(2).joined(separator: ".")))
    let leaf = links[1]
    #expect(!GrantChain.allowing(leaf, name: "GITHUB_TOKEN", origin: "https://api.github.com", method: "GET", path: "/repos/kegolk/hushporter/issues").isEmpty)
    #expect(GrantChain.allowing(leaf, name: "GITHUB_TOKEN", origin: "https://api.github.com", method: "POST", path: "/repos/kegolk/hushporter").isEmpty)
    #expect(GrantChain.allowing(leaf, name: "GITHUB_TOKEN", origin: "https://api.github.com", method: "GET", path: "/repos/kegolk/other").isEmpty)
    #expect(GrantChain.allowing(leaf, name: "GITHUB_TOKEN", origin: "https://api.github.com", method: "GET", path: "/repos/kegolk/hushporter2").isEmpty)
    // Altering one byte of the chain breaks it.
    let wrongAnchor = GKey()
    #expect(GK.verdict(RefVec.chain, anchor: wrongAnchor, at: GK.at(RefVec.now + 20), audience: RefVec.aud) != "accepted")
}

// VECTORS-BEGIN
// Generated by scratchpad/s6vec/vectors.mjs with the reference (protocol/poc/grant.mjs, dpop.mjs) under fixed TEST keys.
// The private halves never leave that script. now = 1800000000.
enum RefVec {
    static let now = 1800000000
    static let aud = "https://gate.example"
    static let anchorID = "https://custodian.example"
    static let anchorX = "B90SwAdDG96F9eQ8KufzPWaWNvQafynIxK5HSS9NnhQ"
    static let anchorY = "XgGObXH3nAMttFmB58WlnznpBmAQgiiuCKmuAGWXc4Y"
    static let holderX = "Y7d7wce84IdM7FEOF1RQx31GyITnwSfROB4uxpWQzuo"
    static let holderY = "Dx4POVjfP1w03oC1PZTLFy_ONk2v9eeqswaQhCEztqA"
    static let subX = "EY7Plx1Nzc_N_IjBy-r7YQFb2JXFFvcE-TBllBsvkpA"
    static let subY = "9d1K3jnXtRmkZzFIpcPqHX0Qi_X8kjC47AYNyz6spII"
    static let chain = "eyJ0eXAiOiJzdGktZ3JhbnQrand0IiwiYWxnIjoiRVMyNTYifQ.eyJpc3MiOiJodHRwczovL2N1c3RvZGlhbi5leGFtcGxlIiwic3ViIjoiY2xvdWQtc2Vzc2lvbiIsImF1ZCI6Imh0dHBzOi8vZ2F0ZS5leGFtcGxlIiwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDAwMDA5MDAsImp0aSI6ImMyZjY3MTdmLWYyMGQtNDVkNC1iNTZhLTU1ZjBjZGQ0MGI3YSIsImNuZiI6eyJqd2siOnsia3R5IjoiRUMiLCJjcnYiOiJQLTI1NiIsIngiOiJZN2Q3d2NlODRJZE03RkVPRjFSUXgzMUd5SVRud1NmUk9CNHV4cFdRenVvIiwieSI6IkR4NFBPVmpmUDF3MDNvQzFQWlRMRnlfT05rMnY5ZWVxc3dhUWhDRXp0cUEifX0sImRlcHRoIjowLCJtYXhfZGVwdGgiOjIsImF1dGhvcml6YXRpb25fZGV0YWlscyI6W3sidHlwZSI6InNlY3JldF91c2UiLCJpZGVudGlmaWVyIjoiR0lUSFVCX1RPS0VOIiwibG9jYXRpb25zIjpbImh0dHBzOi8vYXBpLmdpdGh1Yi5jb20iXSwiYWN0aW9ucyI6WyJHRVQiLCJQT1NUIl0sInBhdGhzIjpbIi9yZXBvcy9rZWdvbGsvIl0sImRlbnlfcGF0aHMiOlsiL3JlcG9zL2tlZ29say9zZWNyZXQvKiJdLCJsaW1pdHMiOnsicGVyX21pbnV0ZSI6MzAsInF1b3RhIjo1MDAsImhvdXJzIjoiMDktMTgiLCJ0eiI6IkV1cm9wZS9CZWxncmFkZSJ9LCJhcHByb3ZhbCI6IndyaXRlcyJ9XX0.8PQUVgAIHovPoTPAdO3vAC7qRFyr7RxrMQ1c9uVgtdTsV2SVruzXaH8jAdreZCzbBX8maevGtJxOpWUN793yVw~eyJ0eXAiOiJzdGktZ3JhbnQrand0IiwiYWxnIjoiRVMyNTYifQ.eyJpc3MiOiJ1cm46aWV0ZjpwYXJhbXM6b2F1dGg6andrLXRodW1icHJpbnQ6c2hhLTI1NjpsUE5BaTRqUWZWZUwycU5PNUJtQ0dfTUphNndqT1VscmthVGd0UWJYTFZNIiwic3ViIjoic3ViLWFnZW50IiwiYXVkIjoiaHR0cHM6Ly9nYXRlLmV4YW1wbGUiLCJpYXQiOjE4MDAwMDAwMTAsImV4cCI6MTgwMDAwMDYxMCwianRpIjoiY2hpbGQtanRpLTEiLCJjbmYiOnsiandrIjp7Imt0eSI6IkVDIiwiY3J2IjoiUC0yNTYiLCJ4IjoiRVk3UGx4MU56Y19OX0lqQnktcjdZUUZiMkpYRkZ2Y0UtVEJsbEJzdmtwQSIsInkiOiI5ZDFLM2puWHRSbWtaekZJcGNQcUhYMFFpX1g4a2pDNDdBWU55ejZzcElJIn19LCJkZXB0aCI6MSwibWF4X2RlcHRoIjoyLCJwYXIiOiIzN3ZDemNHUmtCazJyQXhLeDNaM1lJZ2hCZF9YcUE2dUhPOHIxaG1RYTJnIiwiYXV0aG9yaXphdGlvbl9kZXRhaWxzIjpbeyJ0eXBlIjoic2VjcmV0X3VzZSIsImlkZW50aWZpZXIiOiJHSVRIVUJfVE9LRU4iLCJsb2NhdGlvbnMiOlsiaHR0cHM6Ly9hcGkuZ2l0aHViLmNvbSJdLCJhY3Rpb25zIjpbIkdFVCJdLCJwYXRocyI6WyIvcmVwb3Mva2Vnb2xrL2h1c2hwb3J0ZXIiXSwiZGVueV9wYXRocyI6WyIvcmVwb3Mva2Vnb2xrL3NlY3JldC8qIiwiL3JlcG9zL2tlZ29say9vdGhlciJdLCJsaW1pdHMiOnsicGVyX21pbnV0ZSI6MTAsInF1b3RhIjo1LCJob3VycyI6IjA5LTE4IiwidHoiOiJFdXJvcGUvQmVsZ3JhZGUifSwiYXBwcm92YWwiOiJlYWNoIn1dfQ.rdfYtQcs-FrkH7lLkxaz_4538jaMWRpX0qlxH7tG_5UL2LwAKa6k6IFjevvhaI_irFEY3I-ifVO4FxtJNl2f5g"
    struct Proof { let name, method, host, target, body, contentType, proof: String }
    static let proofs: [Proof] = [
        Proof(name: "post", method: "POST", host: "api.github.com", target: "/repos/kegolk/hushporter/issues?state=open&x=a%20b",
              body: "{\"title\":\"héllo / \\\"q\\\"\"}", contentType: " Application/JSON; Charset=UTF-8 ",
              proof: "eyJ0eXAiOiJkcG9wK2p3dCIsImp3ayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6IkVZN1BseDFOemNfTl9JakJ5LXI3WVFGYjJKWEZGdmNFLVRCbGxCc3ZrcEEiLCJ5IjoiOWQxSzNqblh0Um1rWnpGSXBjUHFIWDBRaV9YOGtqQzQ3QVlOeXo2c3BJSSJ9LCJhbGciOiJFUzI1NiJ9.eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9nYXRlLmV4YW1wbGUvYXBpLmdpdGh1Yi5jb20vcmVwb3Mva2Vnb2xrL2h1c2hwb3J0ZXIvaXNzdWVzIiwicnFoIjoiZVhEaHBqOGxER2pRS3RyTTVmdF95U000anZUWmtGaFhTZ2UyZ2UzRW9ENCIsImlhdCI6MTgwMDAwMDAyMCwianRpIjoiMTFmZDZjOWQtNDcxOC00MDEyLWI2YmUtNjUwNmU0ZjE5ZWI5IiwiYXRoIjoiUVhsTnJmajJJRGpjb3dCZzE0eHQ3TVJkQVhFT0dNdjRDRkMyR1RYSkIyQSJ9.Zk2jtLjxAcl5Kk7w-lvGXgGSUn8mZxtt8BynOr3j6xKqEJY7bR4zFHJ0Sj66bMfPAEyklEol7GI9NItohAvkow"),
        Proof(name: "odd", method: "get", host: "api.github.com", target: "/repos/kegolk/a{b}c?q=\"z\"&t='k'",
              body: "", contentType: "text/x-\"odd\"\tvalue\u{1}",
              proof: "eyJ0eXAiOiJkcG9wK2p3dCIsImp3ayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6IkVZN1BseDFOemNfTl9JakJ5LXI3WVFGYjJKWEZGdmNFLVRCbGxCc3ZrcEEiLCJ5IjoiOWQxSzNqblh0Um1rWnpGSXBjUHFIWDBRaV9YOGtqQzQ3QVlOeXo2c3BJSSJ9LCJhbGciOiJFUzI1NiJ9.eyJodG0iOiJHRVQiLCJodHUiOiJodHRwczovL2dhdGUuZXhhbXBsZS9hcGkuZ2l0aHViLmNvbS9yZXBvcy9rZWdvbGsvYSU3QmIlN0RjIiwicnFoIjoic2VfMWtpb3YxSEt6b2VwZnFkdDdWbGZXQldHZXUwUUlUSFdKTC12aExfVSIsImlhdCI6MTgwMDAwMDAyMSwianRpIjoiN2Q0ODA3NzYtNzkyNi00NDgwLTlmZjAtMjZkOGQ4Y2I3ZjM1IiwiYXRoIjoiUVhsTnJmajJJRGpjb3dCZzE0eHQ3TVJkQVhFT0dNdjRDRkMyR1RYSkIyQSJ9.YvFtC-DKlIqS0Aa6VpKOuvgwG-sK2o0RTK-S29U28n6y1pwz4C35t87f_610WV6YrHsnSl3l3yh6O7se5fAdEw"),
        Proof(name: "nobody", method: "GET", host: "api.github.com", target: "/repos/kegolk/hushporter",
              body: "", contentType: "",
              proof: "eyJ0eXAiOiJkcG9wK2p3dCIsImp3ayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6IkVZN1BseDFOemNfTl9JakJ5LXI3WVFGYjJKWEZGdmNFLVRCbGxCc3ZrcEEiLCJ5IjoiOWQxSzNqblh0Um1rWnpGSXBjUHFIWDBRaV9YOGtqQzQ3QVlOeXo2c3BJSSJ9LCJhbGciOiJFUzI1NiJ9.eyJodG0iOiJHRVQiLCJodHUiOiJodHRwczovL2dhdGUuZXhhbXBsZS9hcGkuZ2l0aHViLmNvbS9yZXBvcy9rZWdvbGsvaHVzaHBvcnRlciIsInJxaCI6InpsdjBncEZTNjNNdGVPaTdvNGZFVmRISHNQTl93TllfVHFrdzlPdktocm8iLCJpYXQiOjE4MDAwMDAwMjIsImp0aSI6IjU1NTg5NmM0LTAzOTgtNGRiZi1iZTgwLWNhYWUwMWYxY2U0NSIsImF0aCI6IlFYbE5yZmoySURqY293QmcxNHh0N01SZEFYRU9HTXY0Q0ZDMkdUWEpCMkEifQ.fApj8-7Bo4iGDCnwq9VJLFCdsjukAjCUOU8iri2g9tIFFRWuWpn4a6PUrY-oFR0_odl6tt_CdbJ-BpJe4KIWQg"),
    ]
}
// VECTORS-END
