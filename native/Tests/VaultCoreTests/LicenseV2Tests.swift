import CryptoKit
import Foundation
import Testing
@testable import VaultCore

// RT-13 (3): HPLIC2 adds a key id and a domain-separated signature, a revocation list shipped in the binary and a
// monotonic watermark (newest issuedAt and newest clock seen); HPLIC1 tokens still verify with the original key.

private func b64(_ d: Data) -> String {
    d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}
private func at(_ s: String) -> Date { ISO8601DateFormatter().date(from: s)! }

private func payload(_ c: ProLicense.Claims) throws -> Data {
    let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return try enc.encode(c)
}
private func mintV2(_ c: ProLicense.Claims, _ key: Curve25519.Signing.PrivateKey, kid: String) throws -> String {
    let p = try payload(c)
    return ProLicense.tokenPrefixV2 + b64(p) + "." + b64(try key.signature(for: ProLicense.signedBytesV2(kid: kid, payload: p)))
}
private func mintV1(_ c: ProLicense.Claims, _ key: Curve25519.Signing.PrivateKey) throws -> String {
    let p = try payload(c)
    return ProLicense.tokenPrefix + b64(p) + "." + b64(try key.signature(for: p))
}
private func claims(v: Int, kid: String?, id: String = "lic_v2_1", issued: String = "2026-12-01T00:00:00Z", expires: String = "2027-12-01T00:00:00Z") -> ProLicense.Claims {
    var c = ProLicense.Claims(v: v, id: id, tier: "pro", holder: "dev@example.test", seats: 1, issuedAt: issued, expiresAt: expires, features: [])
    c.kid = kid
    return c
}

@Suite struct LicenseV2Tests {
    let key = Curve25519.Signing.PrivateKey()
    var keys: [String: Curve25519.Signing.PublicKey] { ["test-2026": key.publicKey] }
    let now = at("2026-12-15T00:00:00Z")

    @Test func v2TokensCarryAKeyIdAndADomainSeparatedSignature() throws {
        let tok = try mintV2(claims(v: 2, kid: "test-2026"), key, kid: "test-2026")
        #expect(try ProLicense.verify(tok, keys: keys, now: now).kid == "test-2026")
        // An unknown key id, and a key id in the payload that is not the one signed for, are refused.
        #expect(throws: (any Error).self) { try ProLicense.verify(try mintV2(claims(v: 2, kid: "other"), key, kid: "other"), keys: keys, now: now) }
        #expect(throws: (any Error).self) { try ProLicense.verify(try mintV2(claims(v: 2, kid: "test-2026"), key, kid: "other"), keys: keys, now: now) }
        // A signature over the bare payload (no domain separation) does not verify as HPLIC2.
        let p = try payload(claims(v: 2, kid: "test-2026"))
        let bare = ProLicense.tokenPrefixV2 + b64(p) + "." + b64(try key.signature(for: p))
        #expect(throws: ProLicense.Failure.badSignature) { try ProLicense.verify(bare, keys: keys, now: now) }
        // An HPLIC1 signature cannot be relabelled as HPLIC2, nor a v2 payload as HPLIC1.
        let v1 = try mintV1(claims(v: 1, kid: nil), key)
        #expect(throws: (any Error).self) { try ProLicense.verify("HPLIC2." + v1.dropFirst(ProLicense.tokenPrefix.count), keys: keys, now: now) }
        #expect(throws: (any Error).self) { try ProLicense.verify(try mintV1(claims(v: 2, kid: "test-2026"), key), keys: keys, legacyKey: key.publicKey, now: now) }
    }

    @Test func hplic1TokensStillVerifyWithTheOriginalKey() throws {
        let v1 = try mintV1(claims(v: 1, kid: nil), key)
        #expect(try ProLicense.verify(v1, keys: [:], legacyKey: key.publicKey, now: now).id == "lic_v2_1")
        #expect(try ProLicense.verify(v1, publicKey: key.publicKey, now: now).tier == "pro")
    }

    @Test func aRevokedLicenseIdIsRefused() throws {
        #expect(ProLicense.revokedIDs.contains(ProLicense.revocationSelfTestID))
        let tok = try mintV2(claims(v: 2, kid: "test-2026", id: ProLicense.revocationSelfTestID), key, kid: "test-2026")
        #expect(throws: ProLicense.Failure.revoked(ProLicense.revocationSelfTestID)) { try ProLicense.verify(tok, keys: keys, now: now) }
        let v1 = try mintV1(claims(v: 1, kid: nil, id: ProLicense.revocationSelfTestID), key)
        #expect(throws: ProLicense.Failure.revoked(ProLicense.revocationSelfTestID)) { try ProLicense.verify(v1, keys: [:], legacyKey: key.publicKey, now: now) }
    }

    @Test func theWatermarkRefusesAnOlderTokenAndAClockRolledBack() throws {
        let newer = try mintV2(claims(v: 2, kid: "test-2026", issued: "2026-12-10T00:00:00Z"), key, kid: "test-2026")
        let older = try mintV2(claims(v: 2, kid: "test-2026", id: "lic_old", issued: "2026-06-01T00:00:00Z"), key, kid: "test-2026")
        let c = try ProLicense.verify(newer, keys: keys, now: now)
        let w = ProLicense.Watermark.advanced(nil, by: c, now: now)
        #expect(throws: ProLicense.Failure.rolledBack) { try ProLicense.verify(older, keys: keys, now: now, watermark: w) }
        #expect(try ProLicense.verify(newer, keys: keys, now: now, watermark: w).id == "lic_v2_1")
        // Expired on 2027-01-01; the clock is set back to 2026-12-20 after the Mac saw 2027-02-01: still expired.
        let short = try mintV2(claims(v: 2, kid: "test-2026", issued: "2026-12-10T00:00:00Z", expires: "2027-01-01T00:00:00Z"), key, kid: "test-2026")
        let seen = ProLicense.Watermark.advanced(w, by: nil, now: at("2027-02-01T00:00:00Z"))
        #expect(throws: (any Error).self) { try ProLicense.verify(short, keys: keys, now: at("2026-12-20T00:00:00Z"), watermark: seen) }
        #expect(try ProLicense.verify(short, keys: keys, now: at("2026-12-20T00:00:00Z"), watermark: w).id == "lic_v2_1")
        // The watermark round-trips through its stored form.
        #expect(ProLicense.Watermark.decode(seen.encoded()) == seen)
    }
}
