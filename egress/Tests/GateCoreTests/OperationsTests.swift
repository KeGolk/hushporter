import Foundation
import Testing
@testable import GateCore

func opsGate(_ ops: [ApiOperation], approve: Bool = false) throws -> Gate {
    var g = Grant(name: "GH", value: "gh-secret-0123456789", hosts: ["api.github.com"])
    g.operations = ops; g.approve = approve
    return try Gate(grants: [g])
}

func req(_ gate: Gate, _ m: String, _ p: String, _ extra: [(String, String)] = []) -> Decision {
    gate.decide(Request(method: m, host: "api.github.com", path: p, headers: [("Authorization", "Bearer \(gate.placeholder(for: "GH")!)")] + extra, body: Data()))
}

@Test func templatesMatchOneSegmentEach() {
    let o = ApiOperation(method: "get", path: "/repos/{owner}/{repo}/issues", policy: "allow")
    #expect(o.matches(method: "GET", path: "/repos/a/b/issues?state=open"))
    #expect(!o.matches(method: "GET", path: "/repos/a/issues"))
    #expect(!o.matches(method: "GET", path: "/repos/a//issues"))
    #expect(!o.matches(method: "POST", path: "/repos/a/b/issues"))
    let me = ApiOperation(method: "GET", path: "/users/me", policy: "block"), id = ApiOperation(method: "GET", path: "/users/{id}", policy: "allow")
    #expect(ApiOperation.match([id, me], method: "GET", path: "/users/me") == me)
    #expect(ApiOperation.match([id, me], method: "GET", path: "/users/42") == id)
}

@Test func aBlockedOperationIsRefusedEvenThroughPlainHttp() throws {
    let gate = try opsGate([ApiOperation(method: "DELETE", path: "/repos/{o}/{r}", policy: "block"),
                            ApiOperation(method: "GET", path: "/repos/{o}/{r}", policy: "allow")])
    guard case .refuse(403, _, _, _) = req(gate, "DELETE", "/repos/a/b") else { Issue.record("delete went through"); return }
    guard case .forward = req(gate, "GET", "/repos/a/b") else { Issue.record("get refused"); return }
    // Ways around the block: a method override, an encoded slash.
    guard case .refuse = req(gate, "POST", "/repos/a/b", [("X-HTTP-Method-Override", "DELETE")]) else { Issue.record("override passed"); return }
    guard case .refuse = req(gate, "GET", "/repos/a%2Fb/c") else { Issue.record("encoded slash passed"); return }
}

@Test func anAskOperationIsHeldAndOthersAreNot() throws {
    let gate = try opsGate([ApiOperation(method: "POST", path: "/repos/{o}/{r}/issues", policy: "ask")])
    #expect(gate.asks(grant: "GH", method: "POST", path: "/repos/a/b/issues"))
    #expect(!gate.asks(grant: "GH", method: "GET", path: "/repos/a/b/issues"))
    #expect(try opsGate([], approve: true).asks(grant: "GH", method: "GET", path: "/x"))
    #expect(throws: (any Error).self) { try opsGate([ApiOperation(method: "GET", path: "/x", policy: "maybe")]) }
}
