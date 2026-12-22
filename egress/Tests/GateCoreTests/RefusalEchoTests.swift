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

    /// M10: a value of letters only can stand where a method stands, and a host with a port is refused before it is read.
    @Test func aTypedMethodOrAHostWithAPortIsNotRepeated() throws {
        let typed = "QWERTZUIOPLKJHGFDSA"
        for g in [try gate(), try gate { $0.methods = ["GET"] }] {
            for r in [Request(method: typed, host: "api.openai.com", path: "/v1/models", headers: [("Authorization", "Bearer \(g.placeholder(for: "OPENAI")!)")], body: Data()),
                      Request(method: typed.lowercased(), host: "api.openai.com", path: "/v1/models", headers: [("Authorization", "Bearer \(g.placeholder(for: "OPENAI")!)")], body: Data()),
                      Request(method: "GET", host: "\(typed).example:443", path: "/", headers: [], body: Data())] {
                guard case .refuse(_, let why, _, _) = g.decide(r) else { continue }
                #expect(!why.lowercased().contains(typed.lowercased()), "the refusal repeats what was typed: \(why)")
            }
        }
        // The log takes the method too, and http_request raises it to upper case: the value's case is all that is lost.
        let word = try gate { $0.value = typed.lowercased() + "abcdefgh" }
        #expect(!word.logSafe(typed + "ABCDEFGH").lowercased().contains(typed.lowercased()), "the log holds a value in another case")
        // A method everyone knows is still named: the text is there to help.
        let g = try gate { $0.methods = ["GET"] }
        guard case .refuse(403, let why, "out-of-scope", _) = g.decide(req(g, method: "DELETE")) else { Issue.record("DELETE was not out of scope"); return }
        #expect(why == "OPENAI does not allow DELETE")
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

    /// The MCP server drops a call at the end of its input only when a card may be open for it; the manifest says which.
    @Test func theManifestSaysWhichKeysAsk() throws {
        func asks(_ edit: (inout Grant) -> Void) throws -> Bool? {
            let j = try JSONSerialization.jsonObject(with: try gate(edit).manifest(port: 1)) as? [String: Any]
            return (j?["keys"] as? [[String: Any]])?.first?["asks"] as? Bool
        }
        #expect(try asks { _ in } == false)
        #expect(try asks { $0.approve = true } == true)
        #expect(try asks { $0.approveWrites = true } == true)
        #expect(try asks { $0.operations = [ApiOperation(method: "DELETE", path: "/x", policy: "ask")] } == true)
    }
}
