import Foundation
import Testing
@testable import GateCore

// Stand-in 1.0.3 (C37, 5.2): s3, s3-outposts, s3-object-lambda and s3express sign the path as it is and always send
// the payload hash; every other service encodes the path once more and sends the hash only when the agent did.
@Suite struct S3FamilyTests {
    static let family = ["s3", "s3-outposts", "s3-object-lambda", "s3express"]

    func forward(_ service: String) throws -> [String: String]? {
        var g = Grant(name: "AWS_KEY", value: "planted-" + UUID().uuidString, hosts: ["svc.eu-central-1.amazonaws.com"])
        g.sigv4Site = .init(accessKeyId: "AKIDCONFORMANCE0001", region: "eu-central-1", service: service)
        let gate = try Gate(grants: [g])
        let h = try #require(gate.placeholder(for: "AWS_KEY"))
        let day = SigV4.amzDate(Date()).prefix(8)
        let auth = "AWS4-HMAC-SHA256 Credential=\(h)/\(day)/eu-central-1/\(service)/aws4_request, SignedHeaders=host;x-amz-date, Signature=\(String(repeating: "0", count: 64))"
        guard case .forward(let out, _) = gate.decide(Request(method: "PUT", host: "svc.eu-central-1.amazonaws.com", path: "/b/k",
                                                              headers: [("Authorization", auth)], body: Data("x".utf8))) else { return nil }
        return out
    }

    @Test(arguments: family) func theFamilySendsThePayloadHash(service: String) throws {
        let out = try #require(try forward(service), "\(service) was refused")
        #expect(out["X-Amz-Content-SHA256"] == SigV4.sha256(Data("x".utf8)), "\(service): no payload hash")
        #expect(out["Authorization"]?.contains("x-amz-content-sha256") == true, "\(service): the payload hash is not signed")
    }

    @Test func anotherServiceSendsNoHashUnasked() throws {
        let out = try #require(try forward("execute-api"))
        #expect(out["X-Amz-Content-SHA256"] == nil)
    }

    /// The path: the family signs it as sent; another service encodes it once more.
    @Test func thePathIsSignedOnceForTheFamily() {
        for s in S3FamilyTests.family { #expect(SigV4.canonicalURI("/b/a%20b", service: s) == "/b/a%20b", "\(s)") }
        #expect(SigV4.canonicalURI("/b/a%20b", service: "execute-api") == "/b/a%2520b")
    }
}
