import CryptoKit
import Foundation
import Testing
@testable import GateCore

/// Stand-in 7.4 steps 4, 6, 7 and 8 for remote consumers, through Gate.decide: a grant chain and a DPoP proof first,
/// then every link's detail for the key, the key's and every applying detail's limits charged together.
struct GateRemoteTests {
    let custodian = GKey(), holder = GKey()
    let value = "ghp_" + String(repeating: "r", count: 36)

    func gate(keyQuota: Int = 0) throws -> Gate {
        var g = Grant(name: "GITHUB_TOKEN", value: value, hosts: ["api.github.com"])
        g.quota = keyQuota
        let gate = try Gate(grants: [g], now: GK.now)
        gate.remote = GateRemote(custodianID: GK.anchorID, custodianJWK: custodian.xy, audience: GK.aud, publicURL: GP.publicURL)
        return gate
    }

    func call(_ gate: Gate, chain: String, target: String = "/repos/kegolk/hushporter", handle: Bool = true, proof: String? = nil) -> Decision {
        var r = GReq(); r.target = target; r.grant = chain
        var h: [(String, String)] = [("STI-Grant", chain), ("DPoP", proof ?? GP.proof(holder, for: r))]
        if handle { h.append(("Authorization", "Bearer \(gate.placeholder(for: "GITHUB_TOKEN", now: GK.now)!)")) }
        return gate.decide(Request(method: "GET", host: "api.github.com", path: target, headers: h, body: Data()), now: GK.now)
    }

    func code(_ d: Decision) -> String? { if case .refuse(_, _, let c, _) = d { return c }; return nil }

    @Test func aValidRemoteCallGoesOutWithoutItsGrantOrProof() throws {
        let g = try gate(), chain = GK.root(custodian: custodian, holder: holder)
        guard case .forward(let out, "GITHUB_TOKEN") = call(g, chain: chain) else { Issue.record("refused: \(call(g, chain: chain))"); return }
        #expect(out["Authorization"] == "Bearer \(value)")
        #expect(!out.keys.contains { ["dpop", "sti-grant"].contains($0.lowercased()) }, "the proof or the grant went upstream")
    }

    @Test func noHandleAReplayAndAStrangerAreRefused() throws {
        let g = try gate(), chain = GK.root(custodian: custodian, holder: holder)
        #expect(code(call(g, chain: chain, handle: false)) == "out-of-grant")
        var r = GReq(); r.grant = chain
        let p = GP.proof(holder, for: r)
        #expect(code(call(g, chain: chain, proof: p)) == nil)
        #expect(code(call(g, chain: chain, proof: p)) == "consumer-proof", "a replayed proof")
        #expect(code(call(g, chain: GK.root(custodian: GKey(), holder: holder))) == "consumer-proof", "a root the custodian did not sign")
    }

    @Test func theGrantNotTheKeyLimitsThePath() throws {
        let g = try gate()
        // The key allows any path; the grant only /repos/kegolk/.
        #expect(code(call(g, chain: GK.root(custodian: custodian, holder: holder, jti: "a"), target: "/user")) == "out-of-grant")
        // A path that is not plain is refused for a remote request, though the key alone would let it through.
        #expect(code(call(g, chain: GK.root(custodian: custodian, holder: holder, jti: "b"), target: "/repos/kegolk//x")) == "path-not-plain")
    }

    @Test func aRefusedDetailSpendsNothingOfTheKey() throws {
        let g = try gate(keyQuota: 2)
        var once = GK.gh; once["limits"] = ["quota": 1]
        let r1 = GK.root(custodian: custodian, holder: holder, details: [once], jti: "r1")
        #expect(code(call(g, chain: r1)) == nil)
        #expect(code(call(g, chain: r1)) == "quota", "the detail's quota of 1")
        // The key's quota of 2 has one left: the refusal above spent none of it.
        #expect(code(call(g, chain: GK.root(custodian: custodian, holder: holder, jti: "r2"))) == nil)
        #expect(code(call(g, chain: GK.root(custodian: custodian, holder: holder, jti: "r3"))) == "quota", "the key's own quota of 2")
    }

    @Test func aRevocationListMustBeTheCustodiansFreshAndNew() throws {
        let g = try gate(), chain = GK.root(custodian: custodian, holder: holder, jti: "gone")
        let list = { (seq: Int, by: GKey, iat: Int) in
            GK.jws(header: ["typ": "sti-revocation+jwt", "alg": "ES256"], claims: ["iss": GK.anchorID, "aud": GK.aud, "iat": iat, "seq": seq, "revoked": ["gone"]], key: by.key)
        }
        let t = GK.t0 + 20
        #expect(g.remote!.apply(statement: list(1, GKey(), t), now: GK.now) != nil, "a list not from the custodian")
        #expect(g.remote!.apply(statement: list(1, custodian, t - 900), now: GK.now) != nil, "a stale list")
        #expect(g.remote!.apply(statement: list(1, custodian, t), now: GK.now) == nil)
        #expect(code(call(g, chain: chain)) == "consumer-proof", "a revoked link")
        #expect(g.remote!.apply(statement: list(1, custodian, t), now: GK.now) != nil, "a seq already used")
    }

    /// Stand-in 5.5: a revocation list adds to the set. A later list that names other links leaves the earlier ones revoked.
    @Test func aSecondRevocationListAddsToTheFirst() throws {
        let g = try gate(), t = GK.t0 + 20
        let list = { (seq: Int, jtis: [String]) in
            GK.jws(header: ["typ": "sti-revocation+jwt", "alg": "ES256"], claims: ["iss": GK.anchorID, "aud": GK.aud, "iat": t, "seq": seq, "revoked": jtis], key: custodian.key)
        }
        #expect(g.remote!.apply(statement: list(1, ["first"]), now: GK.now) == nil)
        #expect(g.remote!.apply(statement: list(2, ["second"]), now: GK.now) == nil)
        #expect(code(call(g, chain: GK.root(custodian: custodian, holder: holder, jti: "first"))) == "consumer-proof", "the first list's link")
        #expect(code(call(g, chain: GK.root(custodian: custodian, holder: holder, jti: "second"))) == "consumer-proof", "the second list's link")
        #expect(code(call(g, chain: GK.root(custodian: custodian, holder: holder, jti: "third"))) == nil, "a link no list names")
    }

    /// A grant revoked while its approval card is open: the later yes sends nothing, since an approved request is decided
    /// again from the start.
    @Test func aGrantRevokedWhileItsCardIsOpenSendsNothing() throws {
        for revoke in [false, true] {
            var k = Grant(name: "GITHUB_TOKEN", value: value, hosts: ["api.github.com"])
            k.approve = true
            let g = try Gate(grants: [k], now: GK.now)
            g.remote = GateRemote(custodianID: GK.anchorID, custodianJWK: custodian.xy, audience: GK.aud, publicURL: GP.publicURL)
            let chain = GK.root(custodian: custodian, holder: holder, jti: "open")
            var q = GReq(); q.target = "/repos/kegolk/hushporter"; q.grant = chain
            var r = Request(method: "GET", host: "api.github.com", path: q.target,
                            headers: [("STI-Grant", chain), ("DPoP", GP.proof(holder, for: q)), ("Authorization", "Bearer \(g.placeholder(for: "GITHUB_TOKEN", now: GK.now)!)")], body: Data())
            #expect(code(g.decide(r, now: GK.now)) == Gate.heldCode)
            if revoke {
                let list = GK.jws(header: ["typ": "sti-revocation+jwt", "alg": "ES256"],
                                  claims: ["iss": GK.anchorID, "aud": GK.aud, "iat": GK.t0 + 20, "seq": 1, "revoked": ["open"]], key: custodian.key)
                #expect(g.remote!.apply(statement: list, now: GK.now) == nil)
            }
            r.approved = true
            #expect(code(g.decide(r, now: GK.now)) == (revoke ? "consumer-proof" : nil))
        }
    }
}
