import Foundation
import Testing
@testable import GateCore

/// Stand-in 5.2, the SigV4 site: the swap point signs with the key's real access key id and value. Held to the botocore
/// 1.35.0 vectors in protocol/poc/test/sigv4-vectors.json, which the reference and the Go implementation also give.
struct SigV4SiteTests {
    struct Vectors: Decodable {
        struct Case: Decodable { let service, region, method, url, body: String; let headers: [String: String]; let signed: [String: String] }
        let access_key_id, test_secret, when: String
        let cases: [Case]
    }

    @Test func botocoreVectors() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../protocol/poc/test/sigv4-vectors.json")
        let v = try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
        #expect(v.cases.count == 5)
        for c in v.cases {
            let u = try #require(URLComponents(string: c.url))
            let target = u.percentEncodedPath + (u.percentEncodedQuery.map { "?" + $0 } ?? "")
            var headers = c.headers.map { ($0.key, $0.value) }
            headers.append(("X-Amz-Date", v.when))
            if let p = c.signed["X-Amz-Content-SHA256"] { headers.append(("X-Amz-Content-SHA256", p)) }
            let want = try #require(c.signed["Authorization"])
            let sign = want.components(separatedBy: "SignedHeaders=")[1].components(separatedBy: ",")[0].split(separator: ";").map(String.init)
            let got = SigV4.standIn(method: c.method, host: try #require(u.host), target: target, headers: headers, body: Data(c.body.utf8),
                                    accessKeyId: v.access_key_id, secret: v.test_secret, region: c.region, service: c.service, amzDate: v.when, sign: sign)
            #expect(got == want, "\(c.service) \(c.method)")
        }
    }

    /// The key's value is the secret access key: no lane but signing may use it, a bearer header least of all.
    @Test func theValueNeverGoesInAHeader() throws {
        var g = Grant(name: "AWS_S3", value: "planted-" + UUID().uuidString, hosts: ["s3.eu-central-1.amazonaws.com"])
        g.sigv4Site = .init(accessKeyId: "AKIDCONFORMANCE0001", region: "eu-central-1", service: "s3")
        let gate = try Gate(grants: [g])
        let h = try #require(gate.placeholder(for: "AWS_S3"))
        let bearer = Request(method: "GET", host: "s3.eu-central-1.amazonaws.com", path: "/b/k", headers: [("Authorization", "Bearer \(h)")], body: Data())
        guard case .refuse(_, _, let code, _) = gate.decide(bearer) else { Issue.record("a bearer header with a SigV4 key's handle was forwarded"); return }
        #expect(code == "site-shape")
        // The signed lane works and carries neither the value nor the handle.
        let day = SigV4.amzDate(Date()).prefix(8)
        let auth = "AWS4-HMAC-SHA256 Credential=\(h)/\(day)/eu-central-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=\(String(repeating: "0", count: 64))"
        guard case .forward(let out, _) = gate.decide(Request(method: "GET", host: "s3.eu-central-1.amazonaws.com", path: "/b/k", headers: [("Authorization", auth)], body: Data())) else {
            Issue.record("the signed request was refused"); return
        }
        #expect(out["Authorization"]?.hasPrefix("AWS4-HMAC-SHA256 Credential=AKIDCONFORMANCE0001/") == true)
        #expect(!out.values.contains { $0.contains(g.value) || $0.contains(h) })
    }

    @Test func onlyCanonicalTargetsAreSigned() {
        for t in ["/my-bucket/a%20b.json?x-id=PutObject", "/a/b~c", "/", "/k?list-type=2&prefix=photos%2F"] { #expect(SigV4.canonicalTarget(t), "\(t)") }
        for t in ["/my-bucket/a*b", "/my-bucket/a%2a", "/a b", "/k?", "/k?=v", "/k?a=%zz"] { #expect(!SigV4.canonicalTarget(t), "\(t)") }
    }
}
