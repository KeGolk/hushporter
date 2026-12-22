import Foundation
import Testing
@testable import GateCore

// Stand-in 1.0.3 (C51, section 9): a refusal's detail does not repeat a host the agent typed. The agent may have typed
// a value there, and the refusal is in front of the agent and in logs.
// Stand-in 1.0.3 (C56, 7.4): STI-* headers are read for handles before they are dropped.
@Suite struct RefusalEchoTests {
    @Test func anUnboundHostIsNotRepeated() throws {
        let g = try gate()
        let typed = "typed-\(secret)"
        for host in ["\(typed).example.com", typed, "\(typed.uppercased()).example"] {
            guard case .refuse(403, let why, "host-not-bound", _) = g.decide(req(g, host: host)) else {
                Issue.record("\(host) was not refused as host-not-bound"); continue
            }
            #expect(!why.lowercased().contains(typed.lowercased()), "the refusal repeats the host: \(why)")
        }
    }

    /// C51: a credential the agent typed in a path is cleaned from what the logs and receipts write, a handle is not.
    @Test func aTypedCredentialLeavesTheLoggedPath() throws {
        let g = try gate(), cred = "gh" + "p_" + String(repeating: "Ab1", count: 12), h = g.placeholder(for: "OPENAI")!
        let t = g.logTarget("nowhere.example", "/x/\(cred)/y")
        #expect(!t.path.contains(cred.dropFirst(4)), "\(t.path)")
        #expect(t.path.hasPrefix("/x/") && t.path.hasSuffix("/y"), "\(t.path)")
        #expect(g.logTarget("api.openai.com", "/v1/\(h)").path == "/v1/\(h)", "a handle in a path was cut")
    }

    @Test func aSecondHandleInAnSTIHeaderIsOneHandle() throws {
        let g = try gate(), h = g.placeholder(for: "OPENAI")!
        for name in ["STI-Reason", "sti-note", "STI-Grant-Extra"] {
            let r = Request(method: "GET", host: "api.openai.com", path: "/v1/models",
                            headers: [("Authorization", "Bearer \(h)"), (name, h)], body: Data())
            guard case .refuse(_, _, let code, _) = g.decide(r) else { Issue.record("\(name): forwarded"); continue }
            #expect(code == "one-handle", "\(name): \(code)")
        }
        let alone = Request(method: "GET", host: "api.openai.com", path: "/v1/models", headers: [("STI-Reason", h)], body: Data())
        guard case .refuse(_, _, let code, _) = g.decide(alone) else { Issue.record("a handle in STI-Reason alone was forwarded"); return }
        #expect(code == "handle-outside-site", "\(code)")
    }
}
