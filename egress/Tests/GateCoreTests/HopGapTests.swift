import Foundation
import Testing
@testable import GateCore

/// Conformance gaps C6, C35, C44, C45 (16.15): path-rewriting headers, deny paths read as an upstream might, header values read as
/// bytes, and the headers for this hop only.
struct HopGapTests {
    let gate: Gate = {
        var d = Grant(name: "DENY_KEY", value: "dv_" + UUID().uuidString, hosts: ["deny.example.com"])
        d.denyPaths = ["/v1/tokens", "/accounts/*/keys"]
        return try! Gate(grants: [d, Grant(name: "GITHUB_TOKEN", value: "gh_" + UUID().uuidString, hosts: ["api.github.com"])])
    }()
    func code(_ host: String, _ key: String, _ path: String, extra: [(String, String)] = [], method: String = "GET", body: String = "") -> String? {
        let h = [("Authorization", "Bearer \(gate.placeholder(for: key)!)")] + extra
        if case .refuse(_, _, let c, _) = gate.decide(Request(method: method, host: host, path: path, headers: h, body: Data(body.utf8))) { return c }
        return nil
    }

    @Test func aFormatSuffixAndWhiteSpaceDoNotWalkPastADenyPath() {
        for p in ["/v1/tokens.json", "/V1/Tokens.JSON;a=b", "/v1/tokens.", "/accounts/abc/keys.xml", "/v1/tokens.json?x=1", "/v1/tokens%20", "/v1/%20tokens",
                  "/v1/tokens%09", "/v1%0D/tokens", "/v1/%20/tokens", "/v1/tokens%E3%80%80", "/v1/tokens%20.json"] {
            #expect(code("deny.example.com", "DENY_KEY", p) == "out-of-scope", "\(p) went through")
        }
        for p in ["/v1/models.json", "/v1/tokensjson", "/v1/.json", "/accounts/abc.keys", "/v1/to%20kens", "/v1/tokens%C2%A0", "/v1/tokens-list"] {
            #expect(code("deny.example.com", "DENY_KEY", p) == nil, "\(p) was refused")
        }
    }

    @Test func aHeaderThatRewritesThePathIsRefused() {
        for n in ["x-original-url", "X-Rewrite-URL", "x_original_url", "x-original-uri", "x-forwarded-uri", "x-envoy-original-path", "url"] {
            #expect(code("api.github.com", "GITHUB_TOKEN", "/repos/kegolk/x", extra: [(n, "/orgs/x")]) == "path-not-plain", "\(n)")
        }
        for n in ["x-urls", "x-pathway", "x-request-id"] {
            #expect(code("api.github.com", "GITHUB_TOKEN", "/repos/kegolk/x", extra: [(n, "/orgs/x")]) == nil, "\(n)")
        }
    }

    @Test func headerValuesAreReadAsBytes() {
        #expect(Gate.fieldText(" \tGZip\t ") == "gzip")
        #expect(Gate.fieldText("gzip\u{a0}") == "gzip\u{a0}", "a no-break space is not trimmed")
        #expect(Gate.fieldText("\u{c0}") == "\u{c0}", "a Latin-1 capital does not fold")
        let post = "{}"
        for (h, bad) in [([("Content-Encoding", "identity\u{a0}")], true), ([("Content-Encoding", "identity, identity")], false), ([("Content-Encoding", "gzip, identity")], true),
                         ([("Content-Type", "application/json; charset=utf-8; charset=utf-16le")], true), ([("Content-Type", "application/json; charset=")], true),
                         ([("Content-Type", "application/json; charset=utf-8\u{a0}")], true), ([("Content-Type", "application/json; Charset=\"UTF-8\"")], false)] {
            #expect((code("api.github.com", "GITHUB_TOKEN", "/repos/kegolk/x", extra: h, method: "POST", body: post) == "encoded-body") == bad, "\(h)")
        }
    }

    @Test func expectTrailerAndWhatConnectionNamesAreDroppedBeforeTheDecision() {
        let h: [(String, String)] = [("Authorization", "Bearer x"), ("Expect", "100-continue"), ("Trailer", "X"), ("Connection", "x-foo, Keep-Alive"), ("X-Foo", "1"),
                                     ("Keep-Alive", "5"), ("Proxy-Authorization", "p"), ("X-Kept", "1")]
        let names = Gate.forThisHop(h).map { $0.0 }
        #expect(names == ["Authorization", "Proxy-Authorization", "X-Kept"], "\(names)")
        #expect(Gate.forThisHop([("Connection", "authorization"), ("Authorization", "a")]).isEmpty)
        // An upgrade named after a no-break space is not an upgrade; a plain one still is.
        #expect(!Gate.wantsUpgrade([("Connection", "\u{a0}upgrade")]))
        #expect(Gate.wantsUpgrade([("Connection", "x-foo, Upgrade"), ("Upgrade", "websocket")]))
    }
}
