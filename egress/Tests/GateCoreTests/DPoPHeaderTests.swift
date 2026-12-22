import Foundation
import Testing
@testable import GateCore

/// Stand-in 7.4 step 8 and C56: `DPoP` is for the swap point. It is searched for handles like any header and never goes
/// upstream, on the local route too, with or without a handle in the request.
struct DPoPHeaderTests {
    static let host = "api.example.test"

    private func names(_ d: Decision) -> [String]? {
        switch d {
        case .forward(let h, _): return h.keys.map { $0.lowercased() }
        case .forwardTo(_, let h, _): return h.keys.map { $0.lowercased() }
        default: return nil
        }
    }

    @Test func dpopNeverGoesUpstream() throws {
        var q = Grant(name: "QUERY_KEY", value: "sk-test-" + String(repeating: "q", count: 24), hosts: [Self.host])
        q.query = "key"
        var aws = Grant(name: "AWS_S3", value: "sk-test-" + String(repeating: "a", count: 24), hosts: ["s3.eu-central-1.amazonaws.com"])
        aws.sigv4Site = .init(accessKeyId: "AKIDCONFORMANCE0001", region: "eu-central-1", service: "s3")
        let gate = try Gate(grants: [Grant(name: "SITE_KEY", value: "sk-test-" + String(repeating: "s", count: 24), hosts: [Self.host]), q, aws])
        let extra: [(String, String)] = [("DPoP", "ey.x.y"), ("dpop", "ey.x.z"), ("X-Kept", "1")]
        func get(_ path: String, _ h: [(String, String)], host: String = Self.host) -> [String]? {
            names(gate.decide(Request(method: "GET", host: host, path: path, headers: h + extra, body: Data())))
        }
        let day = SigV4.amzDate(Date()).prefix(8)
        let auth = "AWS4-HMAC-SHA256 Credential=\(gate.placeholder(for: "AWS_S3")!)/\(day)/eu-central-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=\(String(repeating: "0", count: 64))"
        let got: [(String, [String]?)] = [
            ("no handle", get("/v1/me", [])),
            ("a header key", get("/v1/me", [("Authorization", "Bearer \(gate.placeholder(for: "SITE_KEY")!)")])),
            ("a query key", get("/v1/me?key=\(gate.placeholder(for: "QUERY_KEY")!)", [])),
            ("a SigV4 key", get("/b/k", [("Authorization", auth)], host: "s3.eu-central-1.amazonaws.com")),
        ]
        for (what, n) in got {
            let n = try #require(n, "\(what): refused")
            #expect(n.contains("x-kept"), "\(what): the control header is gone")
            #expect(!n.contains("dpop"), "\(what): DPoP went upstream")
        }
    }

    @Test func aHandleInDPoPIsRefused() throws {
        let gate = try Gate(grants: [Grant(name: "SITE_KEY", value: "sk-test-" + String(repeating: "s", count: 24), hosts: [Self.host])])
        let h = gate.placeholder(for: "SITE_KEY")!
        guard case .refuse(_, _, let code, _) = gate.decide(Request(method: "GET", host: Self.host, path: "/v1/me", headers: [("DPoP", h)], body: Data())) else {
            Issue.record("a handle in DPoP was forwarded"); return
        }
        #expect(code == "handle-outside-site")
    }
}
