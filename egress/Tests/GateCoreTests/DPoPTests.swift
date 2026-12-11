import CryptoKit
import Foundation
import Testing
@testable import GateCore

func proof(_ key: P256.Signing.PrivateKey, htm: String, htu: String, iat: Int, jti: String, ath: String? = nil) -> String {
    let raw = key.publicKey.x963Representation
    let x = DPoP.enc(raw[1..<33]), y = DPoP.enc(raw[33..<65])
    let h = DPoP.enc(try! JSONSerialization.data(withJSONObject: ["typ": "dpop+jwt", "alg": "ES256", "jwk": ["kty": "EC", "crv": "P-256", "x": x, "y": y]]))
    var claims: [String: Any] = ["htm": htm, "htu": htu, "iat": iat, "jti": jti]
    if let ath { claims["ath"] = ath }
    let c = DPoP.enc(try! JSONSerialization.data(withJSONObject: claims))
    let sig = try! key.signature(for: Data("\(h).\(c)".utf8)).rawRepresentation
    return "\(h).\(c).\(DPoP.enc(sig))"
}

func jkt(_ key: P256.Signing.PrivateKey) -> String {
    let raw = key.publicKey.x963Representation
    return DPoP.thumbprint(x: DPoP.enc(raw[1..<33]), y: DPoP.enc(raw[33..<65]))
}

@Test func aProofFromTheBoundKeyPassesOnce() {
    let k = P256.Signing.PrivateKey(), d = DPoP(), now = Date()
    let t = Int(now.timeIntervalSince1970)
    let p = proof(k, htm: "GET", htu: "https://relay.example.com/api.github.com/user", iat: t, jti: "a1")
    #expect(d.check(p, jkt: jkt(k), method: "GET", path: "/api.github.com/user", now: now) == nil)
    #expect(d.check(p, jkt: jkt(k), method: "GET", path: "/api.github.com/user", now: now) == "DPoP proof was already used")
}

@Test func otherKeysMethodsPathsAndTimesAreRefused() {
    let k = P256.Signing.PrivateKey(), other = P256.Signing.PrivateKey(), d = DPoP(), now = Date()
    let t = Int(now.timeIntervalSince1970), u = "https://relay.example.com/api.github.com/user"
    #expect(d.check(proof(other, htm: "GET", htu: u, iat: t, jti: "b1"), jkt: jkt(k), method: "GET", path: "/api.github.com/user", now: now) == "DPoP key is not the one bound to this relay")
    #expect(d.check(proof(k, htm: "POST", htu: u, iat: t, jti: "b2"), jkt: jkt(k), method: "GET", path: "/api.github.com/user", now: now) == "DPoP proof is for another method")
    #expect(d.check(proof(k, htm: "GET", htu: "https://relay.example.com/api.github.com/repos", iat: t, jti: "b3"), jkt: jkt(k), method: "GET", path: "/api.github.com/user", now: now) == "DPoP proof is for another URL")
    #expect(d.check(proof(k, htm: "GET", htu: u, iat: t - 600, jti: "b4"), jkt: jkt(k), method: "GET", path: "/api.github.com/user", now: now) == "DPoP proof is too old or from the future")
    #expect(d.check("not.a.proof", jkt: jkt(k), method: "GET", path: "/x", now: now) != nil)
    // A token alone, without a proof, is refused.
    #expect(d.check("", jkt: jkt(k), method: "GET", path: "/x", now: now) == "DPoP proof unreadable")
}

/// L1: a proof for one path is not good for a longer request path that ends with it.
@Test func proofPathMustBeTheRequestPath() {
    let d = DPoP(), k = P256.Signing.PrivateKey(), now = Date(), t = Int(now.timeIntervalSince1970)
    #expect(d.check(proof(k, htm: "GET", htu: "https://relay.example.com/user", iat: t, jti: "l1a"), jkt: jkt(k), method: "GET", path: "/api.evil.test/user", now: now) == "DPoP proof is for another URL")
    // Behind a path prefix on the relay's side, the proof's path ends with the request's: still fine.
    #expect(d.check(proof(k, htm: "GET", htu: "https://relay.example.com/hp/api.github.com/user", iat: t, jti: "l1b"), jkt: jkt(k), method: "GET", path: "/api.github.com/user", now: now) == nil)
}

/// L6: the proof binds the relay token it travels with.
@Test func proofMustBindTheRelayToken() {
    let d = DPoP(), k = P256.Signing.PrivateKey(), now = Date(), t = Int(now.timeIntervalSince1970)
    let u = "https://relay.example.com/api.github.com/user", tok = "relay-token-for-test-0123"
    let ath = DPoP.enc(Data(SHA256.hash(data: Data(tok.utf8))))
    #expect(d.check(proof(k, htm: "GET", htu: u, iat: t, jti: "l6a"), jkt: jkt(k), method: "GET", path: "/api.github.com/user", accessToken: tok, now: now) == "DPoP proof does not bind this relay token (ath)")
    #expect(d.check(proof(k, htm: "GET", htu: u, iat: t, jti: "l6b", ath: DPoP.enc(Data(SHA256.hash(data: Data("other".utf8))))), jkt: jkt(k), method: "GET", path: "/api.github.com/user", accessToken: tok, now: now) == "DPoP proof does not bind this relay token (ath)")
    #expect(d.check(proof(k, htm: "GET", htu: u, iat: t, jti: "l6c", ath: ath), jkt: jkt(k), method: "GET", path: "/api.github.com/user", accessToken: tok, now: now) == nil)
}
