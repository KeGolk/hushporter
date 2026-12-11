import Foundation
import Testing
@testable import GateCore

/// Stand-in 5.1: `sti1_NAME_<24 random><6 check>` handles, minted by the gate, with an expiry and a rotation. Names a
/// handle cannot hold (lowercase) keep the legacy `hp_NAME_<24>`, which is still looked up.
struct HandleTests {
    let secret = "sk-test-" + String(repeating: "q", count: 24)

    func req(_ handle: String, at: String = "/x") -> Request {
        Request(method: "GET", host: "api.example.test", path: at, headers: [("Authorization", "Bearer \(handle)")], body: Data())
    }
    func code(_ d: Decision) -> String? { if case .refuse(_, _, let c, _) = d { return c }; return nil }
    func forwards(_ d: Decision) -> Bool { if case .forward = d { return true }; return false }

    /// Vectors from the reference (protocol/poc/handle.mjs checksum()).
    @Test func checkMatchesTheReference() {
        #expect(Gate.handleCheck(name: "GITHUB_TOKEN", random: "Q8x3aaaaBBBBccccDDDD0123") == "z0bC2I")
        #expect(Gate.handleCheck(name: "K", random: "zzzzzzzzzzzzzzzzzzzzzzzz") == "gynML1")
        #expect(Gate.handleCheck(name: "A_1", random: "000000000000000000000000") == "zX2XNi")
    }

    @Test func mintsSti1WithAValidCheck() throws {
        let gate = try Gate(grants: [Grant(name: "GITHUB_TOKEN", value: secret, hosts: ["api.example.test"])])
        let h = try #require(gate.placeholder(for: "GITHUB_TOKEN"))
        #expect(h.range(of: #"^sti1_GITHUB_TOKEN_[A-Za-z0-9]{30}$"#, options: .regularExpression) != nil, "\(h)")
        let tail = h.suffix(30)
        #expect(Gate.handleCheck(name: "GITHUB_TOKEN", random: String(tail.prefix(24))) == String(tail.suffix(6)))
        #expect(!h.contains(secret))
        #expect(forwards(gate.decide(req(h))))
    }

    /// L8 still holds: the 24 random characters are uniform over the alphabet.
    @Test func randomPartIsUniform() {
        var counts: [Character: Int] = [:]
        for _ in 0..<4000 { for ch in Gate.makePlaceholder("K").dropFirst("sti1_K_".count).prefix(24) { counts[ch, default: 0] += 1 } }
        #expect(counts.count == 62)
        let first8 = "ABCDEFGH".map { counts[$0] ?? 0 }.reduce(0, +) / 8
        #expect(first8 < 1610, "\(first8)")
    }

    @Test func aNameASti1HandleCannotHoldKeepsTheLegacyForm() throws {
        let gate = try Gate(grants: [Grant(name: "lower_key", value: secret, hosts: ["api.example.test"])])
        let h = try #require(gate.placeholder(for: "lower_key"))
        #expect(h.range(of: #"^hp_lower_key_[A-Za-z0-9]{24}$"#, options: .regularExpression) != nil, "\(h)")
        #expect(forwards(gate.decide(req(h))))
    }

    @Test func aWrongCheckIsAHandleButUnknown() throws {
        let gate = try Gate(grants: [Grant(name: "K", value: secret, hosts: ["api.example.test"])])
        let h = try #require(gate.placeholder(for: "K"))
        let last = h.last!, other: Character = last == "A" ? "B" : "A"
        let bad = String(h.dropLast()) + String(other)
        #expect(code(gate.decide(req(bad))) == "unknown-handle")
        // Still found where handles are: in the body it is outside its site.
        let r = Request(method: "POST", host: "api.example.test", path: "/x", headers: [("Authorization", "Bearer \(h)")], body: Data("{\"t\":\"\(bad)\"}".utf8))
        #expect(code(gate.decide(r)) == "handle-outside-site")
        // A handle glued to more letters is no handle (5.1 lookarounds), so nothing is swapped in.
        guard case .forward(let out, let grant) = gate.decide(req(h + "x")) else { Issue.record("refused"); return }
        #expect(grant == nil && !out.values.contains { $0.contains(secret) })
    }

    @Test func aHandleExpiresAndTheManifestGivesANewOne() throws {
        let t0 = Date()
        let gate = try Gate(grants: [Grant(name: "K", value: secret, hosts: ["api.example.test"])], handleTTL: 600, now: t0)
        let first = try #require(gate.placeholder(for: "K", now: t0))
        let exp = try #require(gate.handleExpiry(for: "K", now: t0))
        #expect(abs(exp.timeIntervalSince(t0) - 600) < 1)
        #expect(forwards(gate.decide(req(first), now: t0.addingTimeInterval(599))))
        let later = t0.addingTimeInterval(601)
        #expect(code(gate.decide(req(first), now: later)) == "expired")
        let second = try #require(gate.placeholder(for: "K", now: later))
        #expect(second != first)
        #expect(code(gate.decide(req(first), now: later)) == "expired")
        #expect(forwards(gate.decide(req(second), now: later)))
        // Without a TTL a handle has no expiry.
        let plain = try Gate(grants: [Grant(name: "K", value: secret, hosts: ["api.example.test"])])
        #expect(plain.handleExpiry(for: "K") == nil)
        #expect(forwards(plain.decide(req(plain.placeholder(for: "K")!), now: t0.addingTimeInterval(86400 * 365))))
    }

    @Test func rotationStopsTheOldHandleAtOnce() throws {
        let gate = try Gate(grants: [Grant(name: "K", value: secret, hosts: ["api.example.test"]), Grant(name: "J", value: secret + "j", hosts: ["api.example.test"])])
        let before = try #require(gate.placeholder(for: "K")), other = try #require(gate.placeholder(for: "J"))
        #expect(gate.rotate("K"))
        let after = try #require(gate.placeholder(for: "K"))
        #expect(after != before)
        #expect(code(gate.decide(req(before))) == "unknown-handle")
        #expect(forwards(gate.decide(req(after))))
        #expect(gate.placeholder(for: "J") == other)
        #expect(!gate.rotate("NOPE"))
    }

    @Test func auditLinesMaskBothForms() throws {
        let gate = try Gate(grants: [Grant(name: "K", value: secret, hosts: ["api.example.test"]), Grant(name: "lower", value: secret + "l", hosts: ["api.example.test"])])
        let a = try #require(gate.placeholder(for: "K")), b = try #require(gate.placeholder(for: "lower"))
        let line = Audit.line(Date(), "GET", "api.example.test", "/x/\(a)/\(b)", "K", 403, "saw \(a)")
        #expect(!line.contains(a) && !line.contains(b), "\(line)")
    }
}
