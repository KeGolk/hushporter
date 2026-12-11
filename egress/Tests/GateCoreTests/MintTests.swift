import Foundation
import Security
import Testing
@testable import GateCore

func oauthGrant() -> Grant {
    var g = Grant(name: "GOOGLE", value: "refresh-0123456789", hosts: ["www.googleapis.com"])
    g.processor = "oauth_refresh"; g.tokenURL = "https://oauth2.googleapis.com/token"; g.clientId = "cid"
    return g
}

@Test func oauthMintsCachesAndRotates() async throws {
    var calls: [String] = []
    let m = Minter(grant: oauthGrant()) { r in
        calls.append(String(decoding: r.httpBody ?? Data(), as: UTF8.self))
        return (200, Data(#"{"access_token":"at-\#(calls.count)-abcdef","expires_in":3600,"refresh_token":"refresh-rotated-999"}"#.utf8))
    }
    let t0 = Date()
    #expect(try await m.current(now: t0) == "at-1-abcdef")
    #expect(try await m.current(now: t0.addingTimeInterval(600)) == "at-1-abcdef")          // cached
    #expect(try await m.current(now: t0.addingTimeInterval(3590)) == "at-2-abcdef")         // inside the last minute: re-mint
    #expect(calls[0].contains("refresh_token=refresh-0123456789") && calls[0].contains("client_id=cid"))
    #expect(calls[1].contains("refresh_token=refresh-rotated-999"))                         // rotated token used
}

@Test func oauthFailureThrows() async {
    let m = Minter(grant: oauthGrant()) { _ in (400, Data(#"{"error":"invalid_grant"}"#.utf8)) }
    await #expect(throws: (any Error).self) { try await m.current() }
}

@Test func mintedGrantNeverPutsTheLongLivedValueInTheHeader() throws {
    let g = try Gate(grants: [oauthGrant()])
    let ph = g.placeholder(for: "GOOGLE")!
    guard case .forward(let h, "GOOGLE") = g.decide(Request(method: "GET", host: "www.googleapis.com", path: "/drive/v3/files",
                                                             headers: [("Authorization", "Bearer \(ph)")], body: Data())) else { Issue.record("refused"); return }
    #expect(h["Authorization"] == "Bearer \(ph)")    // server swaps the minted token in, or fails closed
}

@Test func mintedGrantNeedsHttpsTokenURL() {
    var g = oauthGrant(); g.tokenURL = "http://evil.test/token"
    #expect(throws: (any Error).self) { try Gate(grants: [g]) }
}

@Test(arguments: ["[::1]", "to_ken.example", "a.xn--bcher-kva.example", "auth.example:0",
                  "auth.0xx", "auth.example.", ".auth.example", "auth..example", "AUTH.example",
                  "auth.example:0443", "auth.example:443", "auth.example:65536", "127.1",
                  "127.0.0.01", "auth.12", "%61uth.example"])
func rejectsNoncanonicalMintHost(_ authority: String) {
    var grant = oauthGrant()
    grant.tokenURL = "https://\(authority)/token"
    #expect(Gate.mintRefusal(grant) != nil)
}

@Test(arguments: ["auth.example", "oauth-2.example:8443", "127.0.0.1", "localhost:65535", "0xname.example"])
func acceptsCanonicalMintHost(_ authority: String) {
    var grant = oauthGrant()
    grant.tokenURL = "https://\(authority)/token"
    #expect(Gate.mintRefusal(grant) == nil)
}

@Test func githubAppJWTVerifiesWithThePublicKey() throws {
    let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
    let priv = SecKeyCreateRandomKey(attrs as CFDictionary, nil)!
    let der = SecKeyCopyExternalRepresentation(priv, nil)! as Data             // PKCS#1, as GitHub issues it
    let pem = "-----BEGIN RSA " + "PRIVATE KEY-----\n" + der.base64EncodedString(options: .lineLength64Characters) + "\n-----END RSA " + "PRIVATE KEY-----\n"
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let jwt = try Minter.githubJWT(appId: "12345", pem: pem, now: now)
    let parts = jwt.split(separator: ".").map(String.init)
    #expect(parts.count == 3)
    func unurl(_ s: String) -> Data {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!
    }
    let claims = try JSONSerialization.jsonObject(with: unurl(parts[1])) as! [String: Any]
    #expect(claims["iss"] as? String == "12345" && claims["iat"] as? Int == 1_799_999_940 && claims["exp"] as? Int == 1_800_000_540)
    let ok = SecKeyVerifySignature(SecKeyCopyPublicKey(priv)!, .rsaSignatureMessagePKCS1v15SHA256,
                                   Data("\(parts[0]).\(parts[1])".utf8) as CFData, unurl(parts[2]) as CFData, nil)
    #expect(ok)
    #expect(!jwt.contains(der.base64EncodedString().prefix(40)))
}

@Test func githubInstallationTokenParsed() async throws {
    let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
    let der = SecKeyCopyExternalRepresentation(SecKeyCreateRandomKey(attrs as CFDictionary, nil)!, nil)! as Data
    var g = Grant(name: "GHAPP", value: "-----BEGIN RSA " + "PRIVATE KEY-----\n\(der.base64EncodedString())\n-----END RSA " + "PRIVATE KEY-----", hosts: ["api.github.com"])
    g.processor = "github_app"; g.tokenURL = "https://api.github.com/app/installations/1/access_tokens"; g.clientId = "1"
    g.mintBody = #"{"repositories":["hushporter"],"permissions":{"contents":"read"}}"#
    var sent: URLRequest?
    let m = Minter(grant: g) { r in sent = r; return (201, Data(#"{"token":"fixture-installation-token","expires_at":"2099-01-01T00:00:00Z"}"#.utf8)) }
    #expect(try await m.current() == "fixture-installation-token")
    let auth = sent.flatMap { $0.value(forHTTPHeaderField: "Authorization") } ?? ""
    let body = String(decoding: sent.flatMap { $0.httpBody } ?? Data(), as: UTF8.self)
    #expect(auth.hasPrefix("Bearer ey"))
    #expect(body.contains("hushporter"))
}

/// Stand-in C40: `expires_at` is RFC 3339 and nothing else. Foundation's ISO8601DateFormatter also reads a one-digit
/// hour (macOS 27), and a date alone must fail too; each is a token endpoint that gave no usable token.
@Test(arguments: ["2099-01-01T0:00:00Z", "2099-01-01", "2099-01-01 00:00:00Z", "2099-01-01T00:00Z", "2099-01-01T00:00:00.1234567890Z"])
func githubExpiryOutsideRFC3339Fails(at: String) async throws {
    #expect(Minter.rfc3339(at) == nil)
}

@Test(arguments: ["2099-01-01T00:00:00Z", "2099-01-01T00:00:00.5Z", "2099-01-01T02:00:00+02:00", "2099-01-01T00:00:00.123456789-05:30"])
func githubExpiryInRFC3339Parses(at: String) {
    #expect(Minter.rfc3339(at) != nil)
}
