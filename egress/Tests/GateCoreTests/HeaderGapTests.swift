import Foundation
import Testing
@testable import GateCore

/// Conformance step 1, gaps 3 and 4 (2026-10-28): STI-* request headers, and a second site header.
struct HeaderGapTests {
    let gate: Gate = {
        var x = Grant(name: "X_KEY", value: "pv_" + UUID().uuidString, hosts: ["api.example.com"])
        x.header = "X-Api-Key"; x.format = "{value}"
        return try! Gate(grants: [Grant(name: "OPENAI", value: "pv_" + UUID().uuidString, hosts: ["api.openai.com"]), x])
    }()
    func bearer() -> (String, String) { ("Authorization", "Bearer \(gate.placeholder(for: "OPENAI")!)") }
    func req(_ host: String, _ h: [(String, String)]) -> Request { Request(method: "GET", host: host, path: "/v1/x", headers: h, body: Data()) }

    @Test func stiHeadersNeverGoUpstream() {
        guard case .forward(let out, _) = gate.decide(req("api.openai.com", [bearer(), ("STI-Agent-Says", "x"), ("sti-agent-says", "y"), ("Accept", "a")])) else {
            Issue.record("refused"); return
        }
        #expect(!out.keys.contains { $0.lowercased().hasPrefix("sti-") })
        #expect(out["Accept"] == "a")
        // STI-Grant makes a request remote (7.4 step 4): a swap point that takes no grants refuses it.
        guard case .refuse(401, _, "consumer-proof", _) = gate.decide(req("api.openai.com", [bearer(), ("STI-Grant", "x")])) else {
            Issue.record("a grant went through a swap point that takes none"); return
        }
    }

    @Test func aSecondSiteHeaderIsRefused() {
        for second in [("Authorization", "Bearer other"), ("authorization", "Basic eA==")] {
            guard case .refuse(let s, let why, let code, _) = gate.decide(req("api.openai.com", [bearer(), second])) else {
                Issue.record("forwarded with a second \(second.0)"); continue
            }
            #expect(s == 403 && code == "site-shape" && why.contains("second"))
        }
        let x = ("X-Api-Key", gate.placeholder(for: "X_KEY")!)
        for second in [("x-api-key", "other"), ("Authorization", "Bearer other")] {
            if case .forward = gate.decide(req("api.example.com", [x, second])) { Issue.record("forwarded with a second \(second.0)") }
        }
        // One site header, and an unrelated Authorization on a key whose site is another header, are both fine.
        if case .refuse(_, let why, _, _) = gate.decide(req("api.openai.com", [bearer()])) { Issue.record("plain request refused: \(why)") }
    }
}
