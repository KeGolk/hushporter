import Foundation
import Testing
@testable import GateCore

/// Stand-in 5.3 (C35): a key's deny_paths, never used on a path under one, in any spelling an upstream might read the
/// same way; and the start refuses a bad deny_paths or withhold_fields.
struct DenyPathsTests {
    func gate(_ edit: (inout Grant) -> Void = { _ in }) throws -> Gate {
        var g = Grant(name: "DENY_KEY", value: "dv_" + UUID().uuidString, hosts: ["deny.example.com"])
        g.denyPaths = ["/v1/tokens", "/accounts/*/keys"]
        edit(&g)
        return try Gate(grants: [g])
    }
    func code(_ g: Gate, _ path: String) -> String? {
        let r = Request(method: "GET", host: "deny.example.com", path: path, headers: [("Authorization", "Bearer \(g.placeholder(for: "DENY_KEY")!)")], body: Data())
        if case .refuse(_, _, let c, _) = g.decide(r) { return c }
        return nil
    }

    @Test func aDeniedPathIsRefusedInEverySpelling() throws {
        let g = try gate()
        for p in ["/v1/tokens", "/v1/tokens/", "/v1/tokens/abc", "/v1/tokens?x=1", "/V1/Tokens", "/v1/%74okens", "/v1/%54OKENS", "/v1/tokens;a=b",
                  "/v1;x/tokens", "/accounts/abc/keys", "/accounts/ABC/KEYS/1", "/v1/%zz/x", "/v1//tokens"] {
            #expect(code(g, p) != nil, "\(p) went through")
        }
        for p in ["/v1/tokens-list", "/v1/models", "/accounts/abc", "/accounts/abc/keysets"] { #expect(code(g, p) == nil, "\(p) refused") }
        #expect(code(g, "/v1/tokens") == "out-of-scope")
    }

    @Test func aBadPolicyStopsTheStart() {
        let bads: [(inout Grant) -> Void] = [{ $0.denyPaths = ["v1/x"] }, { $0.denyPaths = ["/v1/%74"] }, { $0.denyPaths = ["/v1/x*"] },
                                           { $0.denyPaths = ["/a/../b"] }, { $0.denyPaths = Array(repeating: "/a", count: 65) },
                                           { $0.withholdFields = [] }, { $0.withholdFields = ["a b"] }, { $0.withholdFields = [String(repeating: "x", count: 65)] },
                                           { $0.withholdFields = Array(repeating: "a", count: 65) }]
        for bad in bads {
            #expect(throws: GateError.self) { try gate(bad) }
        }
        #expect(throws: Never.self) { try gate { $0.withholdFields = ["value", "secret_key-2"] } }
    }
}
