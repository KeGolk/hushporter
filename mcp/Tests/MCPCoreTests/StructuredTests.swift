import Foundation
import Testing
@testable import MCPCore

/// Stand-in 7.3: every tool result keeps the text clients show today and adds structuredContent; a refusal is isError
/// with the section 7.6 problem object. Neither form ever holds a value or a placeholder.
struct StructuredTests {
    static let value = "sk-test-" + UUID().uuidString.replacingOccurrences(of: "-", with: "")

    /// A gate stand-in: /.well-known/stand-in gives key objects, /api.github.com/refuse a refusal, anything else
    /// reflects the request's Authorization header (holding the placeholder) in its body and a header.
    func server(standIn: Bool = true) throws -> MCPServer {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let m: [String: Any] = ["port": 8899, "keys": [["name": "GH", "placeholder": ph, "hosts": ["api.github.com"], "header": "Authorization", "format": "token {value}"]]]
        let url = dir.appendingPathComponent("manifest.json")
        try JSONSerialization.data(withJSONObject: m).write(to: url)
        return MCPServer(manifestURL: url, trustPort: { _ in true }, fetch: { r in
            let path = r.url?.path ?? ""
            if path == "/.well-known/stand-in" {
                guard standIn else { return .init(status: 404, headers: [:], body: Data()) }
                let keys: [[String: Any]] = [["name": "GH", "handle": "sti1_GH_" + String(repeating: "B", count: 30), "locations": ["https://api.github.com"],
                                              "site": ["header": "Authorization", "template": "token {secret}"], "exposure": "E0"]]
                return .init(status: 200, headers: [:], body: try JSONSerialization.data(withJSONObject: ["stand_in": "1.0", "keys": keys]))
            }
            if path.hasSuffix("/refuse") {
                let p: [String: Any] = ["type": "tag:ivanm.dev,2026-03:stand-in:refusal:out-of-scope", "title": "out of scope", "status": 403, "detail": "not in GH's paths"]
                return .init(status: 403, headers: ["Content-Type": "application/problem+json", "STI-Refusal": "out-of-scope"], body: try JSONSerialization.data(withJSONObject: p))
            }
            let auth = r.value(forHTTPHeaderField: "Authorization") ?? ""
            return .init(status: 200, headers: ["Content-Type": "application/json", "X-Echo": auth], body: Data("{\"echo\":\"\(auth)\"}".utf8))
        }, run: { _ in (0, "") })
    }

    func tool(_ s: MCPServer, _ name: String, _ args: [String: Any]) async -> (text: String, structured: [String: Any]?, isError: Bool, raw: String) {
        let r = await s.handle(["jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["name": name, "arguments": args]])
        let res = r?["result"] as? [String: Any] ?? [:]
        let raw = String(decoding: (try? JSONSerialization.data(withJSONObject: res)) ?? Data(), as: UTF8.self)
        return (((res["content"] as? [[String: Any]])?.first?["text"] as? String) ?? "", res["structuredContent"] as? [String: Any], res["isError"] as? Bool ?? true, raw)
    }

    @Test func listKeysGivesTheGatesKeyObjectsAndTheSameText() async throws {
        let r = await tool(try server(), "list_keys", [:])
        #expect(!r.isError && r.text == "GH: hosts api.github.com; header Authorization")
        let k = try #require((r.structured?["keys"] as? [[String: Any]])?.first)
        #expect(k["name"] as? String == "GH" && (k["handle"] as? String)?.hasPrefix("sti1_GH_") == true && k["site"] != nil && k["locations"] != nil)
        let fallback = await tool(try server(standIn: false), "list_keys", [:])
        let f = try #require((fallback.structured?["keys"] as? [[String: Any]])?.first)
        #expect(f["locations"] as? [String] == ["https://api.github.com"] && (f["site"] as? [String: Any])?["template"] as? String == "token {secret}")
    }

    @Test func httpRequestGivesStatusHeadersAndBodyAndTheSameText() async throws {
        let r = await tool(try server(), "http_request", ["key": "GH", "url": "https://api.github.com/user"])
        #expect(!r.isError && r.text.hasPrefix("HTTP 200 (application/json)\n"))
        let s = try #require(r.structured)
        #expect(s["status"] as? Int == 200)
        #expect((s["headers"] as? [String: String])?["content-type"] == "application/json")
        #expect((s["body"] as? String)?.hasPrefix("{\"echo\":\"token ") == true)
    }

    @Test func aGateRefusalIsAToolErrorWithItsProblemObject() async throws {
        let r = await tool(try server(), "http_request", ["key": "GH", "url": "https://api.github.com/refuse"])
        #expect(r.isError && r.text.hasPrefix("HTTP 403"))
        #expect(r.structured?["type"] as? String == "tag:ivanm.dev,2026-03:stand-in:refusal:out-of-scope" && r.structured?["status"] as? Int == 403)
    }

    @Test(arguments: [("https://api.github.com/x#f", "bad-host"), ("http://api.github.com/x", "bad-host"), ("https://u@api.github.com/", "bad-host"),
                      // Another port is another origin, which the gate refuses as host-not-bound (SPEC 7.4); the reference does too.
                      ("https://api.github.com:8443/x", "host-not-bound")])
    func aRefusalOfItsOwnHasAProblemObjectToo(url: String, code: String) async throws {
        let r = await tool(try server(), "http_request", ["key": "GH", "url": url])
        #expect(r.isError && r.structured?["type"] as? String == "tag:ivanm.dev,2026-03:stand-in:refusal:\(code)", "\(url): \(r.structured ?? [:])")
        let unknown = await tool(try server(), "http_request", ["key": "NOPE", "url": "https://api.github.com/"])
        #expect(unknown.isError && unknown.structured?["type"] as? String == "tag:ivanm.dev,2026-03:stand-in:refusal:unknown-key")
    }

    /// The default port written out is another origin too, as the gate has it over HTTP (Stand-in 7.4).
    @Test func theDefaultPortWrittenOutIsRefused() async throws {
        let r = await tool(try server(), "http_request", ["key": "GH", "url": "https://api.github.com:443/user"])
        #expect(r.isError && r.structured?["type"] as? String == "tag:ivanm.dev,2026-03:stand-in:refusal:host-not-bound")
    }

    /// The placeholder the gate reflects is in neither form: not in the text, not in structuredContent's body or
    /// headers. The MCP server never holds a value; this is the scrub of what it echoes.
    @Test func neitherFormHoldsThePlaceholderOrAValue() async throws {
        let r = await tool(try server(), "http_request", ["key": "GH", "url": "https://api.github.com/user"])
        #expect(!r.raw.contains(ph) && !r.raw.contains(StructuredTests.value), "the result held the placeholder or a value")
        #expect(r.raw.contains("hp_…"), "the positive control: the reflected placeholder is there, masked")
        let k = await tool(try server(), "list_keys", [:])
        #expect(!k.raw.contains(StructuredTests.value))
    }
}
