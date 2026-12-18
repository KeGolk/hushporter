import Foundation
import Testing
import VaultCore
@testable import GateCore

@Suite struct SecurityV110GateTests {
    @Test func composedBase64ScrubBlockedInSwiftScrubber() {
        // Contains '/' and '+' in standard Base64.
        let secret = "hp_sec_~~~///>>>_?_99887766_v11!"
        let b64 = Data(secret.utf8).base64EncodedString()
        #expect(b64.contains("/") && b64.contains("+"))

        let payloads: [(String, String)] = [
            ("json_escaped_b64_slash", #"{"d":""# + b64.replacingOccurrences(of: "/", with: #"\/"#) + #""}"#),
            ("url_encoded_b64", "q=" + (b64.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "")),
            ("mime_wrapped_b64", String(b64.prefix(12)) + "\r\n" + String(b64.dropFirst(12).prefix(12)) + "\r\n" + String(b64.dropFirst(24))),
            ("json_escaped_mime_b64", #"{"d":""# + String(b64.prefix(12)) + #"\r\n"# + String(b64.dropFirst(12)) + #""}"#),
        ]
        for (name, body) in payloads {
            let sc = Scrubber(secrets: [(name: "API_KEY", value: secret)], shapes: true, standIn: true)
            let out = sc.feed(Data(body.utf8)) + sc.finish()
            #expect(sc.isCut, "\(name) was not withheld/cut")
            #expect(!String(decoding: out, as: UTF8.self).contains(b64.prefix(12)), "\(name) leaked prefix bytes")
        }
    }

    @Test func denyPathsBlocksTraversalAndEncodedSemicolonsLocally() throws {
        var g = Grant(name: "K", value: "secret_value_12345678", hosts: ["api.example.com"])
        g.denyPaths = ["/admin", "/v1/tokens"]
        let gate = try Gate(grants: [g])
        let h = gate.placeholder(for: "K")!
        for bad in ["/foo/..;/admin", "/foo/..%2fadmin", "/foo/..%3b/admin", "/v1/..%3b/v1/tokens"] {
            let d = gate.decide(Request(method: "GET", host: "api.example.com", path: bad,
                                        headers: [("Authorization", "Bearer \(h)")], body: Data()))
            if case .refuse(let status, _, let code, _) = d {
                #expect(status == 403 && code == "path-not-plain", "\(bad) -> \(code)")
            } else {
                Issue.record("deny_paths bypass allowed: \(bad)")
            }
        }
    }

    @Test func httpParseRejectsOversizedHeadAndSpaceBeforeColon() {
        let bigHead = "GET /api.example/x HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: " + String(repeating: "a", count: 70_000) + "\r\n\r\n"
        #expect((HTTP.headLength(Data(bigHead.utf8)) ?? 0) > Server.maxHead)

        let badHeader = "GET /api.example/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length : 0\r\n\r\n"
        if case .bad(let status, _) = HTTP.parse(Data(badHeader.utf8)) {
            #expect(status == 400)
        } else {
            Issue.record("space before colon in header name was accepted")
        }
    }

    @Test func overridesMethodCatchesUTF8BOMJsonAndSkipsDoubleCopy() {
        let bomBody = Data([0xEF, 0xBB, 0xBF]) + Data(#"{"_\u006dethod":"DELETE"}"#.utf8)
        #expect(Gate.overridesMethod(headers: [("Content-Type", "application/json")], path: "/x", body: bomBody))
        let normal = Data(#"{"hello":"world"}"#.utf8)
        #expect(!Gate.overridesMethod(headers: [("Content-Type", "application/json")], path: "/x", body: normal))
    }

    @Test func legacySigV4RejectsMultiHandleAndDuplicateAmzHeaders() throws {
        var g = Grant(name: "AWS", value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                      hosts: ["s3.us-east-1.amazonaws.com"])
        g.signer = "sigv4"
        g.accessKeyId = "AKIAIOSFODNN7EXAMPLE"
        let g2 = Grant(name: "OTHER", value: "other_secret_12345678", hosts: ["api.example.com"])
        let gate = try Gate(grants: [g, g2])
        let otherH = gate.placeholder(for: "OTHER")!
        let auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261211/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=0000"
        let rMulti = Request(method: "GET", host: "s3.us-east-1.amazonaws.com", path: "/bucket",
                             headers: [("Authorization", auth), ("X-Amz-Date", "20261211T000000Z"), ("X-Other", otherH)], body: Data())
        if case .refuse(_, _, let code, _) = gate.decide(rMulti) {
            #expect(code == "one-handle")
        } else {
            Issue.record("legacy sigv4 allowed a second handle in another header")
        }
        let rDup = Request(method: "GET", host: "s3.us-east-1.amazonaws.com", path: "/bucket",
                           headers: [("Authorization", auth), ("X-Amz-Date", "20261211T000000Z"), ("x-amz-date", "20261211T000000Z")], body: Data())
        if case .refuse(_, _, let code, _) = gate.decide(rDup) {
            #expect(code == "site-shape")
        } else {
            Issue.record("legacy sigv4 allowed duplicate case-variant x-amz-date header")
        }
    }

    @Test func pgGateRefusesCleartextMD5AndSkippedSASLFinal() throws {
        let g = try JSONDecoder().decode(
            PGGate.Grant.self,
            from: Data(#"{"name":"PG","value":"secret_pg_12345678","host":"127.0.0.1","user":"app","tls":"disable"}"#.utf8)
        )
        let pg = try PGGate(grant: g, audit: Audit(url: nil))

        final class MockConn: Conn {
            var incoming: [Data]
            var sent: [Data] = []
            init(_ incoming: [Data]) { self.incoming = incoming }
            func read(_ n: Int) -> Data? {
                guard !incoming.isEmpty else { return nil }
                var d = incoming.removeFirst()
                if d.count == n { return d }
                if d.count > n {
                    let head = Data(d.prefix(n))
                    incoming.insert(Data(d.dropFirst(n)), at: 0)
                    return head
                }
                while d.count < n, !incoming.isEmpty { d.append(incoming.removeFirst()) }
                if d.count > n {
                    let head = Data(d.prefix(n))
                    incoming.insert(Data(d.dropFirst(n)), at: 0)
                    return head
                }
                return d.count == n ? d : nil
            }
            func readSome() -> Data? { incoming.isEmpty ? nil : incoming.removeFirst() }
            func write(_ d: Data) -> Bool { sent.append(d); return true }
            func shutdown() {}
            func close() {}
        }

        // 1. Cleartext (auth type 3) refused by default.
        let upClear = MockConn([PG.message("R", PG.u32(3))])
        #expect(!pg.login(upClear, nil, user: "app", password: g.value))
        #expect(upClear.sent.isEmpty)

        // 2. MD5 (auth type 5) refused by default.
        let upMD5 = MockConn([PG.message("R", PG.u32(5) + [1, 2, 3, 4])])
        #expect(!pg.login(upMD5, nil, user: "app", password: g.value))
        #expect(upMD5.sent.isEmpty)

        // 3. SCRAM-SHA-256 start (10) followed immediately by AuthenticationOk (0) without SASLFinal (12) must be refused!
        let saslInit = PG.message("R", PG.u32(10) + Array("SCRAM-SHA-256".utf8) + [0, 0])
        let authOK = PG.message("R", PG.u32(0))
        let upSkipFinal = MockConn([saslInit, authOK])
        #expect(!pg.login(upSkipFinal, nil, user: "app", password: g.value))

        // 4. Over TLS checked against the system anchors (tls require), MD5 and cleartext still log in: older RDS
        // parameter groups and PgBouncer auth_type=md5 use them (1.0.1 regression, refused with no way back).
        let gTLS = try JSONDecoder().decode(
            PGGate.Grant.self,
            from: Data(#"{"name":"PG","value":"secret_pg_12345678","host":"db.example.com","user":"app","tls":"require"}"#.utf8)
        )
        let pgTLS = try PGGate(grant: gTLS, audit: Audit(url: nil))
        let upMD5TLS = MockConn([PG.message("R", PG.u32(5) + [1, 2, 3, 4])])
        _ = pgTLS.login(upMD5TLS, nil, user: "app", password: gTLS.value)
        #expect(upMD5TLS.sent.count == 1)
        let upClearTLS = MockConn([PG.message("R", PG.u32(3))])
        _ = pgTLS.login(upClearTLS, nil, user: "app", password: gTLS.value)
        #expect(upClearTLS.sent.count == 1)
    }
}
