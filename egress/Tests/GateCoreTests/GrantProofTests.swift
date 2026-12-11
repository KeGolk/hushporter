import CryptoKit
import Foundation
import Testing
@testable import GateCore

/// A request as the swap point checked it, and a builder for the proof that is right for it.
struct GReq {
    var method = "GET"
    var host = "api.github.com"
    var target = "/repos/kegolk/hushporter"
    var body = Data()
    var contentType: String?
    var grant = "root-link~child-link"
}

enum GP {
    static let publicURL = "https://gate.example"
    static let t = 1_800_000_000
    static var now: Date { Date(timeIntervalSince1970: Double(t)) }

    static func hex(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

    /// rqh for a request whose pieces need no JSON escaping, written out by hand: the array as text, then its hash.
    static func rqh(_ r: GReq) -> String {
        let ct = (r.contentType ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        let text = "[\"\(r.method.uppercased())\",\"/\(r.host)\(r.target)\",\"\(hex(r.body))\",\"\(ct)\"]"
        return GK.sha256u(text)
    }

    static func htu(_ r: GReq) -> String { publicURL + "/" + r.host + r.target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)[0] }

    /// A proof signed by `key` that embeds `embed` (default: `key`), right for `r` unless an edit says otherwise.
    static func proof(_ key: GKey, embed: GKey? = nil, for r: GReq = GReq(), iat: Int = t, jti: String = UUID().uuidString,
                      header edit: (inout [String: Any]) -> Void = { _ in }, claims mutate: (inout [String: Any]) -> Void = { _ in }) -> String {
        var h: [String: Any] = ["typ": "dpop+jwt", "alg": "ES256", "jwk": (embed ?? key).jwk]
        edit(&h)
        var c: [String: Any] = ["htm": r.method.uppercased(), "htu": htu(r), "rqh": rqh(r), "iat": iat, "jti": jti, "ath": GK.sha256u(r.grant)]
        mutate(&c)
        return GK.jws(header: h, claims: c, key: key.key)
    }

    static func check(_ gp: GrantProof, _ proof: String, leaf: GKey, for r: GReq = GReq(), publicURL: String = GP.publicURL, now: Date = GP.now) -> String? {
        gp.check(proof, leafJWK: leaf.xy, method: r.method, publicURL: publicURL, host: r.host, target: r.target, grant: r.grant, body: r.body, contentType: r.contentType, now: now)
    }
}

@Test func aGoodProofPasses() {
    let leaf = GKey()
    #expect(GP.check(GrantProof(), GP.proof(leaf), leaf: leaf) == nil)
}

@Test func aProofWorksOnceAndAFailedOneDoesNotBurnItsJti() {
    let leaf = GKey(), gp = GrantProof()
    let p = GP.proof(leaf, jti: "once")
    // Refused for the wrong method first: that must not use the jti up.
    var wrong = GReq(); wrong.method = "POST"
    #expect(GP.check(gp, p, leaf: leaf, for: wrong) == "DPoP proof is for another method")
    #expect(GP.check(gp, p, leaf: leaf) == nil)
    #expect(GP.check(gp, p, leaf: leaf) == "DPoP proof was already used")
    // Still remembered half a minute later.
    #expect(GP.check(gp, p, leaf: leaf, now: GK.at(GP.t + 30)) == "DPoP proof was already used")
    // Another swap point instance has its own memory (sharing it is the deployment's job).
    #expect(GP.check(GrantProof(), p, leaf: leaf) == nil)
}

@Test func aProofFromAnotherKeyIsRefused() {
    let leaf = GKey(), other = GKey()
    // The thief signs with a key of its own and says so in the header.
    #expect(GP.check(GrantProof(), GP.proof(other), leaf: leaf) == "DPoP key is not the grant holder")
    // Or it names the holder's key in the header and signs with its own.
    #expect(GP.check(GrantProof(), GP.proof(other, embed: leaf), leaf: leaf) == "bad signature")
}

@Test func theHeaderMustBeADPoPProofWithES256() {
    let leaf = GKey()
    #expect(GP.check(GrantProof(), GP.proof(leaf, header: { $0["typ"] = "JWT" }), leaf: leaf) == "not a DPoP proof")
    #expect(GP.check(GrantProof(), GP.proof(leaf, header: { $0.removeValue(forKey: "jwk") }), leaf: leaf) == "not a DPoP proof")
    #expect(GP.check(GrantProof(), GP.proof(leaf, header: { $0["alg"] = "none" }), leaf: leaf) == "only ES256 is accepted")
    #expect(GP.check(GrantProof(), GP.proof(leaf, header: { $0["alg"] = "HS256" }), leaf: leaf) == "only ES256 is accepted")
    #expect(GP.check(GrantProof(), GP.proof(leaf, header: { $0["jwk"] = ["kty": "RSA", "n": "x", "e": "AQAB"] }), leaf: leaf) == "not a P-256 jwk")
    #expect(GP.check(GrantProof(), "", leaf: leaf) == "not a compact JWS")
    #expect(GP.check(GrantProof(), "a.b.c", leaf: leaf) == "unreadable JWS")
}

@Test func anotherMethodIsRefused() {
    let leaf = GKey()
    var post = GReq(); post.method = "POST"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: post), leaf: leaf) == "DPoP proof is for another method")
    // The proof's method is uppercase; a lowercase htm is another string.
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["htm"] = "get" }), leaf: leaf) == "DPoP proof is for another method")
    // The request's own method is read in upper case.
    var lower = GReq(); lower.method = "get"
    #expect(GP.check(GrantProof(), GP.proof(leaf), leaf: leaf, for: lower) == nil)
}

@Test func anotherPathALongerPathAndAShorterOneAreRefused() {
    let leaf = GKey()
    var user = GReq(); user.target = "/user"
    var repos = GReq(); repos.target = "/repos"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: repos), leaf: leaf, for: user) == "DPoP proof is for another URL")
    // A proof for /user is not one for /user/repos (prefix) or /x/user (suffix), and the other way round.
    var longer = GReq(); longer.target = "/user/repos"
    var prefixed = GReq(); prefixed.target = "/x/user"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: user), leaf: leaf, for: longer) == "DPoP proof is for another URL")
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: user), leaf: leaf, for: prefixed) == "DPoP proof is for another URL")
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: longer), leaf: leaf, for: user) == "DPoP proof is for another URL")
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: prefixed), leaf: leaf, for: user) == "DPoP proof is for another URL")
    // The relay's own old rule: a proof for /hushporter on /x/hushporter.
    var bare = GReq(); bare.target = "/hushporter"
    var deep = GReq(); deep.target = "/repos/kegolk/x/hushporter"
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["htu"] = "https://gate.example/hushporter" }), leaf: leaf, for: deep) == "DPoP proof is for another URL")
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: bare, claims: { $0["htu"] = "https://gate.example/api.github.com/hushporter" }), leaf: leaf, for: bare) == nil)
    // Another host under the same target is another URL, and so is another case of the path.
    var elsewhere = GReq(); elsewhere.host = "evil.example"
    #expect(GP.check(GrantProof(), GP.proof(leaf), leaf: leaf, for: elsewhere) == "DPoP proof is for another URL")
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["htu"] = "https://gate.example/api.github.com/REPOS/kegolk/hushporter" }), leaf: leaf) == "DPoP proof is for another URL")
}

@Test func theHtuMayNotCarryAQueryOrAFragment() {
    let leaf = GKey()
    var q = GReq(); q.target = "/user?a=1"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: q, claims: { $0["htu"] = "https://gate.example/api.github.com/user?a=1" }), leaf: leaf, for: q) == "DPoP proof is for another URL")
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: q, claims: { $0["htu"] = "https://gate.example/api.github.com/user#f" }), leaf: leaf, for: q) == "DPoP proof is for another URL")
    // Without it, a request that has a query is fine: the query is bound by rqh instead.
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: q), leaf: leaf, for: q) == nil)
}

@Test func schemeAndHostAreCaseInsensitiveAndTheDefaultPortIsDropped() {
    let leaf = GKey()
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["htu"] = "HTTPS://GATE.Example/api.github.com/repos/kegolk/hushporter" }), leaf: leaf) == nil)
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["htu"] = "https://gate.example:443/api.github.com/repos/kegolk/hushporter" }), leaf: leaf) == nil)
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["htu"] = "https://gate.example:8443/api.github.com/repos/kegolk/hushporter" }), leaf: leaf) == "DPoP proof is for another URL")
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["htu"] = "http://gate.example/api.github.com/repos/kegolk/hushporter" }), leaf: leaf) == "DPoP proof is for another URL")
    // The configured public URL is compared the same way, and may carry a path of its own.
    var r = GReq(); r.target = "/user"
    let mounted = GP.proof(leaf, for: r, claims: { $0["htu"] = "https://relay.example:8443/hp/api.github.com/user"; $0["rqh"] = GK.sha256u("[\"GET\",\"/hp/api.github.com/user\",\"\(GP.hex(Data()))\",\"\"]") })
    #expect(GP.check(GrantProof(), mounted, leaf: leaf, for: r, publicURL: "HTTPS://Relay.example:8443/hp") == nil)
    #expect(GP.check(GrantProof(), mounted, leaf: leaf, for: r, publicURL: "https://relay.example:8443") == "DPoP proof is for another URL")
}

@Test func theProofMustBindTheWholeGrantString() {
    let leaf = GKey()
    var other = GReq(); other.grant = "root-link~other-child"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: other), leaf: leaf) == "DPoP proof is for another grant")
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0.removeValue(forKey: "ath") }), leaf: leaf) == "DPoP proof is for another grant")
    // A proof for the root alone is not one for the chain.
    var rootOnly = GReq(); rootOnly.grant = "root-link"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: rootOnly), leaf: leaf) == "DPoP proof is for another grant")
}

@Test func theProofMustBindTheQueryTheBodyAndTheContentType() {
    let leaf = GKey()
    var base = GReq(); base.method = "POST"; base.target = "/repos/kegolk/hushporter/issues?state=open"
    base.body = Data(#"{"title":"a"}"#.utf8); base.contentType = "application/json"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: base), leaf: leaf, for: base) == nil)
    let wrong = "DPoP proof is for another query, body or content type"
    var query = base; query.target = "/repos/kegolk/hushporter/issues?state=closed"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: base), leaf: leaf, for: query) == wrong)
    var noQuery = base; noQuery.target = "/repos/kegolk/hushporter/issues"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: base), leaf: leaf, for: noQuery) == wrong)
    var body = base; body.body = Data(#"{"title":"b"}"#.utf8)
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: base), leaf: leaf, for: body) == wrong)
    var type = base; type.contentType = "text/plain"
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: base), leaf: leaf, for: type) == wrong)
    var none = base; none.contentType = nil
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: base), leaf: leaf, for: none) == wrong)
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0.removeValue(forKey: "rqh") }), leaf: leaf) == wrong)
    // The content type is read trimmed and lowercased; the same type spelt another way is the same type.
    var spelt = base; spelt.contentType = "  Application/JSON "
    #expect(GP.check(GrantProof(), GP.proof(leaf, for: base), leaf: leaf, for: spelt) == nil)
}

@Test func theProofMustBeFreshWithinAMinute() {
    let leaf = GKey()
    #expect(GP.check(GrantProof(), GP.proof(leaf, iat: GP.t - 60), leaf: leaf) == nil)
    #expect(GP.check(GrantProof(), GP.proof(leaf, iat: GP.t + 60), leaf: leaf) == nil)
    #expect(GP.check(GrantProof(), GP.proof(leaf, iat: GP.t - 61), leaf: leaf) == "DPoP proof too old or from the future")
    #expect(GP.check(GrantProof(), GP.proof(leaf, iat: GP.t + 61), leaf: leaf) == "DPoP proof too old or from the future")
    #expect(GP.check(GrantProof(), GP.proof(leaf, iat: GP.t - 600), leaf: leaf) == "DPoP proof too old or from the future")
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0.removeValue(forKey: "iat") }), leaf: leaf) == "DPoP proof too old or from the future")
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["iat"] = "1800000000" }), leaf: leaf) == "DPoP proof too old or from the future")
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["iat"] = true }), leaf: leaf) == "DPoP proof too old or from the future")
}

@Test func theJtiIsOneToHundredTwentyEightCharacters() {
    let leaf = GKey()
    #expect(GP.check(GrantProof(), GP.proof(leaf, jti: String(repeating: "a", count: 128)), leaf: leaf) == nil)
    #expect(GP.check(GrantProof(), GP.proof(leaf, jti: String(repeating: "a", count: 129)), leaf: leaf) == "DPoP proof has no jti")
    #expect(GP.check(GrantProof(), GP.proof(leaf, jti: "x"), leaf: leaf) == nil)
    #expect(GP.check(GrantProof(), GP.proof(leaf, jti: ""), leaf: leaf) == "DPoP proof has no jti")
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0.removeValue(forKey: "jti") }), leaf: leaf) == "DPoP proof has no jti")
    #expect(GP.check(GrantProof(), GP.proof(leaf, claims: { $0["jti"] = 7 }), leaf: leaf) == "DPoP proof has no jti")
}

@Test func theReplayMemoryHoldsUpUnderManyThreads() async {
    let leaf = GKey(), gp = GrantProof()
    let proofs = (0..<200).map { GP.proof(leaf, jti: "t\($0)") }
    // Every proof is sent four times at once: exactly one of the four wins.
    let wins = await withTaskGroup(of: Int.self) { group in
        for p in proofs { for _ in 0..<4 { group.addTask { GP.check(gp, p, leaf: leaf) == nil ? 1 : 0 } } }
        return await group.reduce(0, +)
    }
    #expect(wins == 200)
}

// MARK: how the request hash is written

@Test func theRequestHashIsWrittenLikeJSONStringify() {
    #expect(GrantProof.jsonString("a/b") == "\"a/b\"")
    #expect(GrantProof.jsonString("q\"\\") == "\"q\\\"\\\\\"")
    #expect(GrantProof.jsonString("\u{08}\u{0C}\n\r\t") == "\"\\b\\f\\n\\r\\t\"")
    #expect(GrantProof.jsonString("\u{01}\u{1F}\u{7F}") == "\"\\u0001\\u001f\u{7F}\"")
    #expect(GrantProof.jsonString("é€😀\u{2028}") == "\"é€😀\u{2028}\"")
    let empty = GP.hex(Data())
    #expect(empty == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    #expect(GrantProof.requestHash(method: "GET", pathAndQuery: "/p?q=1", body: Data(), contentType: " Text/X ") == GK.sha256u("[\"GET\",\"/p?q=1\",\"\(empty)\",\"text/x\"]"))
}

@Test func theUrlIsNormalisedTheWayAUrlParserDoes() throws {
    let a = try #require(GrantProof.normalise("HTTPS://Gate.Example:443/a b/{c}/é?x y=\"1\"&z='2'#frag"))
    #expect(a.htu == "https://gate.example/a%20b/%7Bc%7D/%C3%A9")
    #expect(a.pathAndQuery == "/a%20b/%7Bc%7D/%C3%A9?x%20y=%221%22&z=%272%27")
    let b = try #require(GrantProof.normalise("http://gate.example:80?x=1"))
    #expect(b.htu == "http://gate.example/" && b.pathAndQuery == "/?x=1")
    #expect(try #require(GrantProof.normalise("https://gate.example/p?")).pathAndQuery == "/p")
    #expect(GrantProof.normalise("ftp://gate.example/p") == nil)
    #expect(GrantProof.normalise("https://user@gate.example/p") == nil)
    #expect(GrantProof.normalise("gate.example/p") == nil)
}

// MARK: byte compatibility with the reference

@Test func theReferenceProofsPassByteForByte() {
    let leaf = (x: RefVec.subX, y: RefVec.subY)
    for (i, p) in RefVec.proofs.enumerated() {
        let gp = GrantProof()
        let check: (String) -> String? = { proof in
            gp.check(proof, leafJWK: leaf, method: p.method, publicURL: RefVec.aud, host: p.host, target: p.target, grant: RefVec.chain,
                     body: Data(p.body.utf8), contentType: p.contentType.isEmpty ? nil : p.contentType, now: GK.at(RefVec.now + 20 + i))
        }
        #expect(check(p.proof) == nil, "\(p.name)")
        #expect(check(p.proof) == "DPoP proof was already used", "\(p.name) replay")
        // The same proof on a changed request is refused for what changed.
        let tampered = GrantProof()
        #expect(tampered.check(p.proof, leafJWK: leaf, method: p.method, publicURL: RefVec.aud, host: p.host, target: p.target, grant: RefVec.chain,
                               body: Data((p.body + "x").utf8), contentType: p.contentType.isEmpty ? nil : p.contentType, now: GK.at(RefVec.now + 20 + i))
                == "DPoP proof is for another query, body or content type", "\(p.name) body")
    }
}
