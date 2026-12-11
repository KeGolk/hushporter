import CryptoKit
import Foundation
import Security
import Testing
@testable import GateCore

@Test func hmacSignsTheBodyWithAnOptionalTimestampPrefix() throws {
    // RFC 4231 test case 2.
    var g = Grant(name: "HOOK", value: "Jefe", hosts: ["hooks.example.test"])
    g.signer = "hmac_sha256"
    #expect(try Signing.material(g, body: Data("what do ya want for nothing?".utf8), now: Date())
            == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    g.mintBody = "{timestamp}."
    let now = Date(timeIntervalSince1970: 1_700_000_000)
    let want = HMAC<SHA256>.authenticationCode(for: Data("1700000000.{}".utf8), using: SymmetricKey(data: Data("Jefe".utf8)))
    #expect(try Signing.material(g, body: Data("{}".utf8), now: now) == Data(want).map { String(format: "%02x", $0) }.joined())
    #expect(try Template.render("t={timestamp}", value: "", extra: [:], now: now) == "t=1700000000")
}

@Test func theGateSendsTheSignatureNotTheSecret() throws {
    var g = Grant(name: "HOOK", value: "hook-secret-0123456789", hosts: ["hooks.example.test"])
    g.signer = "hmac_sha256"; g.header = "X-Signature"; g.format = "sha256={value}"
    let gate = try Gate(grants: [g])
    let ph = gate.placeholder(for: "HOOK")!
    let body = Data(#"{"event":"ping"}"#.utf8)
    guard case .forward(let h, _) = gate.decide(Request(method: "POST", host: "hooks.example.test", path: "/in", headers: [("X-Signature", "sha256=\(ph)")], body: body)) else {
        Issue.record("refused"); return
    }
    let mac = HMAC<SHA256>.authenticationCode(for: body, using: SymmetricKey(data: Data(g.value.utf8)))
    #expect(h["X-Signature"] == "sha256=" + Data(mac).map { String(format: "%02x", $0) }.joined())
    #expect(!(h["X-Signature"] ?? "").contains(g.value))
}

@Test func hs256JwtVerifiesWithTheSecret() throws {
    let now = Date(timeIntervalSince1970: 1_700_000_000)
    let jwtSecret = "jwt-" + String(repeating: "s", count: 18)
    let jwt = try Signing.jwtHS256(secret: jwtSecret, claims: #"{"iss":"hushporter"}"#, now: now)
    let p = jwt.split(separator: ".").map(String.init)
    #expect(p.count == 3)
    let mac = HMAC<SHA256>.authenticationCode(for: Data("\(p[0]).\(p[1])".utf8), using: SymmetricKey(data: Data(jwtSecret.utf8)))
    #expect(Signing.b64url(Data(mac)) == p[2])
    var b = p[1].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while b.count % 4 != 0 { b += "=" }
    let claims = try JSONSerialization.jsonObject(with: Data(base64Encoded: b)!) as! [String: Any]
    #expect(claims["iss"] as? String == "hushporter" && claims["exp"] as? Int == 1_700_000_300)
    #expect(throws: (any Error).self) { try Signing.jwtHS256(secret: "x", claims: "[1]", now: now) }
}

@Test func clientCredentialsMintsWithTheSecretInTheForm() async throws {
    var g = Grant(name: "API", value: "client-secret-0123456789", hosts: ["api.example.test"])
    g.processor = "oauth_client_credentials"; g.tokenURL = "https://auth.example.test/token"; g.clientId = "cid"; g.mintBody = "read write"
    var form = ""
    let m = Minter(grant: g) { r in
        form = String(decoding: r.httpBody ?? Data(), as: UTF8.self)
        return (200, Data(#"{"access_token":"minted-access-0123","expires_in":600}"#.utf8))
    }
    #expect(try await m.current(now: Date()) == "minted-access-0123")
    #expect(form.contains("grant_type=client_credentials") && form.contains("client_id=cid") && form.contains("scope=read%20write"))
    #expect(form.contains("client_secret=client-secret-0123456789"))
}

@Test func jwtBearerSignsWithAPkcs8Key() throws {
    let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
    let key = SecKeyCreateRandomKey(attrs as CFDictionary, nil)!
    let pkcs1 = SecKeyCopyExternalRepresentation(key, nil)! as Data
    // Wrap PKCS#1 in PKCS#8 the way Google's JSON key files carry it.
    func derLen(_ n: Int) -> [UInt8] { n < 128 ? [UInt8(n)] : [0x82, UInt8(n >> 8), UInt8(n & 0xff)] }
    let alg: [UInt8] = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]
    let inner: [UInt8] = [0x02, 0x01, 0x00] + alg + [0x04] + derLen(pkcs1.count) + [UInt8](pkcs1)
    let pkcs8 = Data([0x30] + derLen(inner.count) + inner)
    let label = "PRIVATE" + " KEY"   // split so secret scanners do not read a fixture as a key
    let pem = "-----BEGIN \(label)-----\n" + pkcs8.base64EncodedString(options: .lineLength64Characters) + "\n-----END \(label)-----\n"
    #expect(Minter.pkcs8Inner(pkcs8) == pkcs1)
    let jwt = try Minter.serviceJWT(issuer: "svc@project.iam.gserviceaccount.com", audience: "https://oauth2.googleapis.com/token",
                                    scope: "https://www.googleapis.com/auth/cloud-platform", pem: pem, now: Date())
    let p = jwt.split(separator: ".").map(String.init)
    var s = p[2].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while s.count % 4 != 0 { s += "=" }
    let ok = SecKeyVerifySignature(SecKeyCopyPublicKey(key)!, .rsaSignatureMessagePKCS1v15SHA256, Data("\(p[0]).\(p[1])".utf8) as CFData,
                                   Data(base64Encoded: s)! as CFData, nil)
    #expect(ok)
    // Stand-in 5.2 (C38): sub is the client unless named, aud as given, five minutes, a fresh jti each time.
    func claims(_ j: String) -> [String: Any] {
        var b = String(j.split(separator: ".")[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return (try? JSONSerialization.jsonObject(with: Data(base64Encoded: b)!)) as? [String: Any] ?? [:]
    }
    let c = claims(jwt)
    #expect(c["sub"] as? String == "svc@project.iam.gserviceaccount.com" && c["aud"] as? String == "https://oauth2.googleapis.com/token")
    #expect((c["exp"] as? Int ?? 0) - (c["iat"] as? Int ?? 0) == 300)
    let named = claims(try Minter.serviceJWT(issuer: "https://platform.example", subject: "agent-7f3a", audience: "https://token.example",
                                             scope: nil, pem: pem, now: Date()))
    #expect(named["sub"] as? String == "agent-7f3a" && named["aud"] as? String == "https://token.example" && named["scope"] == nil)
    let j1 = c["jti"] as? String ?? "", j2 = named["jti"] as? String ?? ""
    #expect(j1.count == 22 && j2.count == 22 && j1 != j2 && j1.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
}

@Test func cloudflareChildTokensCarryOnlyTheirPoliciesAndExpireInAnHour() async throws {
    let parent = "cf-parent-" + String(repeating: "p", count: 20)
    var g = Grant(name: "CF", value: parent, hosts: ["api.cloudflare.com"])
    g.processor = "cloudflare_child"; g.tokenURL = "https://api.cloudflare.com/client/v4/accounts/acc/tokens"; g.clientId = "-"
    g.mintBody = #"[{"effect":"allow","resources":{"com.cloudflare.api.account.acc":"*"},"permission_groups":[{"id":"read-workers"}]}]"#
    var seen: URLRequest?
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let m = Minter(grant: g) { r in
        seen = r
        return (200, Data(#"{"success":true,"result":{"id":"t1","value":"cf-child-0123456789"}}"#.utf8))
    }
    #expect(try await m.current(now: now) == "cf-child-0123456789")
    #expect(seen?.value(forHTTPHeaderField: "Authorization") == "Bearer \(parent)")
    let body = try JSONSerialization.jsonObject(with: seen!.httpBody!) as! [String: Any]
    #expect(body["expires_on"] as? String == "2027-01-15T09:00:00Z")
    #expect((body["policies"] as? [Any])?.count == 1 && (body["name"] as? String)?.hasPrefix("hushporter-cf-") == true)
    g.mintBody = nil
    await #expect(throws: (any Error).self) { try await Minter(grant: g) { _ in (200, Data()) }.current(now: now) }
}
