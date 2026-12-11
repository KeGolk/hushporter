import Foundation
import Testing
@testable import GateCore

/// Stand-in 5.2, the query site (item 5): `{ "query": "key", "prefix": "" }`. The handle stands as the whole value of
/// that one parameter; the gate puts the percent-encoded value there and leaves every other byte of the target as it
/// was. A second parameter of that name, the handle anywhere else, or a query-site handle in a header is refused.
struct QuerySiteTests {
    static let value = "maps-" + String(repeating: "k", count: 24) + " &=/é"
    static let gh = "ghp_" + String(repeating: "g", count: 36)

    func gate() throws -> Gate {
        var m = Grant(name: "MAPS_KEY", value: QuerySiteTests.value, hosts: ["maps.example.com"])
        m.query = "key"
        return try Gate(grants: [m, Grant(name: "GITHUB_TOKEN", value: QuerySiteTests.gh, hosts: ["api.github.com"])])
    }

    func get(_ g: Gate, _ host: String, _ path: String, _ headers: [(String, String)] = []) -> Decision {
        g.decide(Request(method: "GET", host: host, path: path, headers: headers, body: Data()))
    }

    func code(_ d: Decision) -> String? { if case .refuse(_, _, let c, _) = d { return c }; return nil }

    @Test func theValueTakesTheHandlesPlaceExactlyAndNowhereElse() throws {
        let g = try gate(), h = g.placeholder(for: "MAPS_KEY")!
        guard case .forwardTo(let path, let headers, "MAPS_KEY") = get(g, "maps.example.com", "/v1/geo?q=paris&key=\(h)&z=1") else {
            Issue.record("refused: \(get(g, "maps.example.com", "/v1/geo?q=paris&key=\(h)&z=1"))"); return
        }
        let enc = QuerySiteTests.value.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"))!
        #expect(path == "/v1/geo?q=paris&key=\(enc)&z=1", "\(path)")
        #expect(enc.contains("%20%26%3D%2F%C3%A9"), "encodeURIComponent: \(enc)")
        #expect(!headers.values.contains { $0.contains(QuerySiteTests.value) || $0.contains(enc) }, "the value went into a header too")
    }

    @Test func everyOtherPlaceIsRefused() throws {
        let g = try gate(), h = g.placeholder(for: "MAPS_KEY")!
        for (path, want) in [("/v1/geo?q=\(h)", "site-shape"), ("/v1/geo?key=x&key=\(h)", "site-shape"), ("/v1/geo?key=\(h)&key=x", "site-shape"),
                             ("/v1/geo?key=x&%6Bey=\(h)", "site-shape"), ("/v1/geo?key=x-\(h)", "site-shape"), ("/v1/\(h)", "handle-outside-site")] {
            #expect(code(get(g, "maps.example.com", path)) == want, "\(path): \(get(g, "maps.example.com", path))")
        }
        #expect(code(get(g, "maps.example.com", "/v1/geo", [("Authorization", "Bearer \(h)")])) == "handle-outside-site", "a query-site handle in a header")
        #expect(code(get(g, "api.github.com", "/user?key=\(g.placeholder(for: "GITHUB_TOKEN")!)")) == "handle-outside-site", "a header-site handle in the query")
        #expect(code(get(g, "maps.example.com", "/v1/geo?key=\(h)", [("Authorization", "Bearer \(g.placeholder(for: "GITHUB_TOKEN")!)")])) == "one-handle")
        #expect(code(get(g, "api.github.com", "/x?key=\(h)")) == "not-bound-here", "a query handle on another key's host")
    }

    @Test func aBadParameterNameStopsTheGate() {
        var m = Grant(name: "K", value: QuerySiteTests.value, hosts: ["maps.example.com"])
        for bad in ["", "a b", "k&y", String(repeating: "k", count: 65)] {
            m.query = bad
            #expect(throws: (any Error).self) { try Gate(grants: [m]) }
        }
    }
}
