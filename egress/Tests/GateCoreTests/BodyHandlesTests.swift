import Foundation
import Testing
@testable import GateCore

/// Stand-in C41, `body_handles` (2026-10-29): an agent whose request body is its own transcript (Claude Code) quotes a
/// handle whenever a tool printed one (`env`), and a refused body ended the session. On the key whose site the request
/// uses, "pass" forwards every handle in the body byte for byte, whatever key it belongs to, and never swaps one;
/// "refuse" (the default) refuses as before. Header and target rules do not change, and a request whose only handles are
/// in the body is still refused.
struct BodyHandlesTests {
    static let value = "sk-ant-api03-" + String(repeating: "v", count: 30)
    static let other = "sk-test-" + String(repeating: "o", count: 30)

    func gate(pass: Bool?) throws -> Gate {
        var a = Grant(name: "ANTHROPIC_API_KEY", value: BodyHandlesTests.value, hosts: ["api.anthropic.com"])
        a.header = "x-api-key"; a.format = "{value}"; a.placeholderPrefix = "sk-ant-"
        if let pass { a.bodyHandles = pass ? "pass" : "refuse" }
        return try Gate(grants: [a, Grant(name: "OTHER", value: BodyHandlesTests.other, hosts: ["api.example.test"])])
    }

    func req(_ g: Gate, body: String, headers extra: [(String, String)] = [], path: String = "/v1/messages", site: Bool = true) -> Request {
        var h = extra
        if site { h.append(("x-api-key", g.placeholder(for: "ANTHROPIC_API_KEY")!)) }
        return Request(method: "POST", host: "api.anthropic.com", path: path, headers: h, body: Data(body.utf8))
    }

    func transcript(_ g: Gate) -> String {
        "{\"messages\":[{\"role\":\"user\",\"content\":\"ANTHROPIC_API_KEY=\(g.placeholder(for: "ANTHROPIC_API_KEY")!)\\nOTHER=\(g.placeholder(for: "OTHER")!)\"}]}"
    }

    @Test func withPassTheBodyQuotesHandlesAndGoesThrough() throws {
        let g = try gate(pass: true)
        guard case .forward(let h, "ANTHROPIC_API_KEY") = g.decide(req(g, body: transcript(g))) else { Issue.record("refused"); return }
        #expect(h["x-api-key"] == BodyHandlesTests.value, "the site was not swapped")
    }

    @Test func withoutPassItIsRefusedAsBefore() throws {
        for p in [nil, false] {
            let g = try gate(pass: p)
            guard case .refuse(_, _, let code, _) = g.decide(req(g, body: transcript(g))) else { Issue.record("\(String(describing: p)): a body handle went out"); continue }
            #expect(code == "handle-outside-site")
        }
    }

    @Test func passNeverChangesTheHeaderAndTargetRules() throws {
        let g = try gate(pass: true)
        let ph = g.placeholder(for: "ANTHROPIC_API_KEY")!
        // Only body handles: no site handle, still refused.
        if case .forward = g.decide(req(g, body: transcript(g), site: false)) { Issue.record("a request whose only handles are in the body went out") }
        // A handle in the target, a second one in a header: refused as before.
        if case .forward = g.decide(req(g, body: transcript(g), path: "/v1/messages?k=\(ph)")) { Issue.record("a handle in the URL went out") }
        if case .forward = g.decide(req(g, body: transcript(g), headers: [("x-copy", ph)])) { Issue.record("a second header handle went out") }
    }

    @Test func aBadValueStopsTheGate() {
        var a = Grant(name: "K", value: BodyHandlesTests.value, hosts: ["api.anthropic.com"])
        a.bodyHandles = "allow"
        #expect(throws: (any Error).self) { try Gate(grants: [a]) }
    }

    @Test func theMemberDecodesFromAGrantLine() throws {
        let line = #"{"name":"K","value":"\#(BodyHandlesTests.value)","hosts":["api.anthropic.com"],"bodyHandles":"pass"}"#
        let g = try JSONDecoder().decode(Grant.self, from: Data(line.utf8))
        #expect(g.bodyHandles == "pass")
    }

    /// SPEC 6: the manifest shows `body_handles` "pass" on that key alone, so an agent knows its bodies may quote handles.
    @Test func theManifestShowsPassOnThatKeyAlone() throws {
        for pass in [true, false] {
            let m = try JSONSerialization.jsonObject(with: try gate(pass: pass).standInManifest(audience: "http://a", maxBody: 1)) as? [String: Any]
            let keys = m?["keys"] as? [[String: Any]] ?? []
            #expect(keys.count == 2)
            #expect(keys.first { $0["name"] as? String == "ANTHROPIC_API_KEY" }?["body_handles"] as? String == (pass ? "pass" : nil))
            #expect(keys.first { $0["name"] as? String == "OTHER" }?["body_handles"] == nil)
        }
    }
}
