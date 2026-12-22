import Foundation
import Network
import Testing
import VaultCore
@testable import GateCore

/// 1.0.3: a remembered read approves the request the person saw, headers included. The card's digest stays as SPEC 8
/// has it (headers come with Stand-in 1.1); the remembered entry is also tied to a hash of the request's headers, on
/// the panel path and the notification-link path alike. A short, fixed list of headers that change on every request
/// is left out of the hash; any other header that differs asks again.
@Suite(.serialized) struct RememberHeadersTests {
    @Test func theHeaderKeyIgnoresOnlyTheListedHeaders() {
        let base: [(String, String)] = [("Host", "127.0.0.1:1"), ("Authorization", "Bearer h"), ("Accept", "*/*")]
        let k = Approvals.headerKey(base)
        // Per-request and framing headers do not change it, in any letter case.
        #expect(Approvals.headerKey(base + [("traceparent", "00-aa-01"), ("X-Request-Id", "1"), ("x-stainless-retry-count", "0"),
                                            ("Sentry-Trace", "s"), ("tracestate", "t"), ("Content-Length", "0"), ("Connection", "close")]) == k)
        #expect(Approvals.headerKey([("HOST", "other:2"), ("authorization", "Bearer h"), ("accept", "*/*")]) == k)
        // Anything else does: a new header, another value, a second copy.
        #expect(Approvals.headerKey(base + [("Sudo", "root")]) != k)
        #expect(Approvals.headerKey(base + [("X-Admin", "1")]) != k)
        #expect(Approvals.headerKey([("Host", "x"), ("Authorization", "Bearer h"), ("Accept", "application/json")]) != k)
        #expect(Approvals.headerKey(base + [("Accept", "*/*")]) != k)
    }

    @Test func theNotificationPathScopeCarriesTheHeaders() async {
        let a = Approvals(timeout: 5)
        let plain: [(String, String)] = [("Authorization", "Bearer h"), ("traceparent", "00-aa-01")]
        let scope = Approvals.scope(grant: "G", method: "GET", path: "/v1/me", headers: plain)
        _ = await a.ask(scope: scope, summary: "s", write: false) { t in DispatchQueue.global().async { a.resolve(t, true, remember: 600) } }
        #expect(a.isApproved(Approvals.scope(grant: "G", method: "GET", path: "/v1/me", headers: [("Authorization", "Bearer h"), ("traceparent", "00-bb-01")])))
        #expect(!a.isApproved(Approvals.scope(grant: "G", method: "GET", path: "/v1/me", headers: plain + [("Sudo", "root")])))
    }

    @Test func thePanelPathAsksAgainForAnotherHeader() async throws {
        let up = try NewTokenShapeGateTests.Upstream(body: "ok")
        var g = Grant(name: "READ_KEY", value: "sk-test-" + String(repeating: "r", count: 24), hosts: ["api.example.test"])
        g.approve = true
        let gate = try Gate(grants: [g])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        s.testUpstream = "http://127.0.0.1:\(up.port)/{host}"
        let stub = CA.Stub()
        stub.answer = { ["decision": "allow", "digest": $0["digest"] as! String, "remember": 600, "uses": 20] }
        s.approver = CA.approver(stub)
        let port = try await s.start()
        let h = gate.placeholder(for: "READ_KEY")!
        let t = LocalAddressTests()
        func get(_ extra: String) -> String {
            String(t.send(port, "GET /api.example.test/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\n\(extra)Connection: close\r\n\r\n").prefix(12))
        }
        #expect(get("traceparent: 00-aa-01\r\n") == "HTTP/1.1 200")
        #expect(stub.cards.count == 1)
        #expect(get("traceparent: 00-bb-01\r\nX-Request-Id: 7\r\n") == "HTTP/1.1 200")
        #expect(stub.cards.count == 1, "a changed traceparent asked again")
        #expect(get("traceparent: 00-cc-01\r\nSudo: root\r\n") == "HTTP/1.1 200")
        #expect(stub.cards.count == 2, "Sudo: root was approved by the remembered read")
        #expect(get("X-Admin: 1\r\n") == "HTTP/1.1 200")
        #expect(stub.cards.count == 3, "X-Admin: 1 was approved by the remembered read")
        withExtendedLifetime((s, up)) {}
    }
}
