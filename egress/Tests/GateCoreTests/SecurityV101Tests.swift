import Foundation
import Testing
@testable import GateCore
@testable import VaultCore

@Suite struct SecurityV101GateCoreTests {
    @Test func crit01_legacySigV4EnforcesAdmitLimitsAndRecomputesBodyHash() throws {
        var g = Grant(name: "AWS_LEGACY", value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", hosts: ["s3.eu-central-1.amazonaws.com"])
        g.signer = "sigv4"
        g.accessKeyId = "AKIAIOSFODNN7EXAMPLE"
        g.approve = true
        g.quota = 1
        let gate = try Gate(grants: [g])
        let auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261211/eu-central-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=" + String(repeating: "0", count: 64)
        let req = Request(
            method: "PUT",
            host: "s3.eu-central-1.amazonaws.com",
            path: "/bucket/obj",
            headers: [
                ("Authorization", auth),
                ("X-Amz-Date", "20261211T120000Z"),
                ("X-Amz-Content-SHA256", "0000000000000000000000000000000000000000000000000000000000000000"),
                ("Range", "bytes=0-10"),
                ("STI-Reason", "test"),
            ],
            body: Data("hello-sigv4".utf8)
        )
        // Must hold for approval first (admit() enforces approve=true)
        if case .refuse(_, _, let code, _) = gate.decide(req, now: Date()) {
            #expect(code == Gate.heldCode, "CRIT-01: legacy sigv4 must enforce approval via admit(), got \(String(describing: code))")
        } else {
            Issue.record("CRIT-01: legacy sigv4 bypassed approval completely")
        }
        // Once approved, must recompute X-Amz-Content-SHA256 from real body and strip Range & STI-*
        var approved = req
        approved.approved = true
        if case .forward(let out, _) = gate.decide(approved, now: Date()) {
            #expect(out["X-Amz-Content-SHA256"] == SigV4.sha256(req.body), "CRIT-01: must recompute body SHA-256")
            #expect(!out.keys.contains { $0.lowercased() == "range" }, "CRIT-01: must strip Range header")
            #expect(!out.keys.contains { $0.lowercased().hasPrefix("sti-") }, "CRIT-01: must strip STI-* headers")
        } else {
            Issue.record("CRIT-01: approved legacy sigv4 should forward")
        }
        // Second call must hit quota=1
        if case .refuse(let status, _, let code, _) = gate.decide(approved, now: Date()) {
            #expect(status == 429 && code == "quota", "CRIT-01: legacy sigv4 must enforce quota via admit()")
        } else {
            Issue.record("CRIT-01: legacy sigv4 bypassed quota")
        }
    }

    @Test func high02_duplicateContentTypeBasicDupAuthAndMethodOverrides() throws {
        var g = Grant(name: "BASIC_KEY", value: "v101-basic-secret-val", hosts: ["git.example.com"])
        g.basicUsername = "x-access-token"
        let gate = try Gate(grants: [g])
        let handle = gate.placeholder(for: "BASIC_KEY")!
        let basicAuth = "Basic " + Data("x-access-token:\(handle)".utf8).base64EncodedString()

        // Duplicate Authorization on Basic site must be refused
        let dupAuth = Request(
            method: "GET", host: "git.example.com", path: "/repo",
            headers: [("Authorization", basicAuth), ("Authorization", "Basic ZHVwOmR1cA==")],
            body: Data()
        )
        if case .refuse(let st, _, let code, _) = gate.decide(dupAuth, now: Date()) {
            #expect(st == 403 && code == "site-shape")
        } else {
            Issue.record("HIGH-02: duplicate Authorization on Basic site bypassed check")
        }

        // Duplicate Content-Type must be refused with 400 bad-request
        let dupCT = Request(
            method: "POST", host: "git.example.com", path: "/repo",
            headers: [("Authorization", basicAuth), ("Content-Type", "application/json"), ("Content-Type", "text/plain")],
            body: Data("{}".utf8)
        )
        if case .refuse(let st, _, let code, _) = gate.decide(dupCT, now: Date()) {
            #expect(st == 400 && code == "bad-request")
        } else {
            Issue.record("HIGH-02: duplicate Content-Type was not refused")
        }

        // JSON unicode escape for _method (not just \u005f) and lone % in query/form
        #expect(Gate.overridesMethod(headers: [("Content-Type", "application/json")], path: "/x", body: Data(#"{"_\u006dethod":"DELETE"}"#.utf8)), "HIGH-02: JSON unicode escape _\\u006dethod must be detected")
        #expect(Gate.overridesMethod(headers: [("Content-Type", "application/x-www-form-urlencoded")], path: "/x", body: Data("q=%zz&%2emethod=DELETE".utf8)), "HIGH-02: lone % must not disable percent decoding for method override")
        #expect(Gate.overridesMethod(headers: [("X-Custom-Method-Override", "DELETE")], path: "/x", body: Data()), "HIGH-02: any header containing 'method' must be detected")
    }

    @Test func high03_denyPathsDecodesPercent3B() {
        #expect(GrantChain.denied("/v1/tokens%3Bfoo", ["/v1/tokens"]), "HIGH-03: /v1/tokens%3Bfoo must match deny path /v1/tokens")
        #expect(GrantChain.denied("/v1/tokens%3bbar", ["/v1/tokens"]), "HIGH-03: /v1/tokens%3bbar must match deny path /v1/tokens")
    }

    @Test func high12_httpParseDuplicateContentLengthAndOperationsNormalization() {
        let rawDupCL = Data("POST /api.example/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nabcd".utf8)
        if case .bad(let st, _) = HTTP.parse(rawDupCL) {
            #expect(st == 400)
        } else {
            Issue.record("HIGH-12: duplicate Content-Length must be rejected with 400")
        }

        let op = ApiOperation(method: "DELETE", path: "/users/me", policy: "block")
        #expect(op.matches(method: "DELETE", path: "/users/me/"), "HIGH-12: trailing slash must match operation")
        #expect(op.matches(method: "DELETE", path: "/Users/Me"), "HIGH-12: case difference must match operation")
        #expect(op.matches(method: "DELETE", path: "/users/%6de"), "HIGH-12: percent-encoded segment must match operation")
    }
}
