import Foundation
import Testing
@testable import MCPCore

let ph = "hp_GH_" + String(repeating: "A", count: 24)

func server(_ seen: @escaping (URLRequest) -> Void = { _ in }) throws -> MCPServer {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let m: [String: Any] = ["port": 8899, "keys": [["name": "GH", "placeholder": ph, "hosts": ["api.github.com"], "header": "Authorization", "format": "token {value}"]]]
    let url = dir.appendingPathComponent("manifest.json")
    try JSONSerialization.data(withJSONObject: m).write(to: url)
    return MCPServer(manifestURL: url, trustPort: { _ in true }, fetch: { r in seen(r); return .init(status: 200, headers: ["Content-Type": "application/json"], body: Data("{\"echo\":\"\(ph)\"}".utf8)) },
                     run: { args in
                         // As the broker's `api verify`: every file named (these tests stand for files the user imported).
                         if args.prefix(2) == ["api", "verify"] { return (0, args.dropFirst(2).map { String($0.split(separator: "=")[0]) }.joined(separator: "\n")) }
                         return (0, args.joined(separator: " "))
                     })
}

func call(_ s: MCPServer, _ name: String, _ args: [String: Any]) async -> (String, Bool) {
    let r = await s.handle(["jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["name": name, "arguments": args]])
    let res = r?["result"] as? [String: Any]
    let text = ((res?["content"] as? [[String: Any]])?.first?["text"] as? String) ?? ""
    return (text, res?["isError"] as? Bool ?? true)
}

@Test func noToolReturnsAValue() {
    let names = MCPServer.tools.compactMap { $0["name"] as? String }
    #expect(names == ["list_keys", "http_request", "request_key", "run_with_keys"])
    #expect(!names.contains { $0.contains("get") || $0.contains("read") || $0.contains("reveal") })
}

@Test func httpRequestRoutesThroughGateWithPlaceholder() async throws {
    var got: URLRequest?
    let s = try server { got = $0 }
    let (text, err) = await call(s, "http_request", ["key": "GH", "url": "https://api.github.com/user?x=1", "headers": ["Authorization": "token stolen", "Accept": "x"]])
    #expect(!err)
    #expect(got?.url?.absoluteString == "http://127.0.0.1:8899/api.github.com/user?x=1")
    #expect(got?.value(forHTTPHeaderField: "Authorization") == "token \(ph)")   // agent cannot override the bound header
    #expect(got?.value(forHTTPHeaderField: "Accept") == "x")
    #expect(text.hasPrefix("HTTP 200"))
    #expect(!text.contains(ph))                                                  // placeholder not echoed back
}

@Test(arguments: ["http://api.github.com/user", "https://u:p@api.github.com/", "ftp://x", "not a url"])
func httpRequestRefusesNonHttps(url: String) async throws {
    let (_, err) = await call(try server(), "http_request", ["key": "GH", "url": url])
    #expect(err)
}

@Test func unknownKeyAndMissingGate() async throws {
    #expect(await call(try server(), "http_request", ["key": "NOPE", "url": "https://api.github.com/"]).1)
    let s = MCPServer(manifestURL: URL(fileURLWithPath: "/nonexistent/manifest.json"), fetch: { _ in fatalError() }, run: { _ in fatalError() })
    let (text, err) = await call(s, "list_keys", [:])
    #expect(err && text.contains("not running"))
}

@Test func runGoesThroughBrokerWithSeparator() async throws {
    let (text, err) = await call(try server(), "run_with_keys", ["keys": ["GH"], "program": "/opt/homebrew/bin/gh", "args": ["api", "user"]])
    #expect(!err)
    #expect(text == "exit 0\nrun GH -- /opt/homebrew/bin/gh api user")
    #expect(await call(try server(), "run_with_keys", ["keys": ["GH --"], "program": "x"]).1)
}

@Test func initializeAndList() async throws {
    let s = try server()
    let i = await s.handle(["jsonrpc": "2.0", "id": 0, "method": "initialize", "params": ["protocolVersion": "2025-06-18"]])
    #expect(((i?["result"] as? [String: Any])?["protocolVersion"] as? String) == "2025-06-18")
    #expect(await s.handle(["jsonrpc": "2.0", "method": "notifications/initialized"]) == nil)
    let (text, err) = await call(s, "list_keys", [:])
    #expect(!err && text == "GH: hosts api.github.com; header Authorization")
}

@Test func rejectedKeyNoticeReachesTheAgent() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let m: [String: Any] = ["port": 8899, "keys": [["name": "GH", "placeholder": ph, "hosts": ["api.github.com"]]]]
    let url = dir.appendingPathComponent("manifest.json")
    try JSONSerialization.data(withJSONObject: m).write(to: url)
    let s = MCPServer(manifestURL: url, trustPort: { _ in true }, fetch: { _ in .init(status: 401, headers: ["X-Hushporter-Notice": "api.github.com rejected GH (401)"], body: Data("{}".utf8)) },
                      run: { _ in (0, "") })
    let (text, _) = await call(s, "http_request", ["key": "GH", "url": "https://api.github.com/user"])
    #expect(text.hasPrefix("hushporter: api.github.com rejected GH (401)\nHTTP 401"))
}

@Test func listKeysCarriesTheNoteAndLimits() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let m: [String: Any] = ["port": 8899, "keys": [["name": "GH", "placeholder": ph, "hosts": ["api.github.com"], "header": "Authorization",
                                                     "format": "token {value}", "note": "read-only, KeGolk repos", "methods": ["GET"],
                                                     "perMinute": 30, "quota": 500, "hours": "09-18", "expiresAt": "2026-12-31T00:00:00Z"]]]
    let url = dir.appendingPathComponent("manifest.json")
    try JSONSerialization.data(withJSONObject: m).write(to: url)
    // list_keys asks the gate for its Stand-in key objects; a gate without them answers 404 and the text is unchanged.
    let s = MCPServer(manifestURL: url, trustPort: { _ in true }, fetch: { _ in .init(status: 404, headers: [:], body: Data()) }, run: { _ in fatalError() })
    let (text, err) = await call(s, "list_keys", [:])
    #expect(!err)
    #expect(text == "GH: hosts api.github.com; header Authorization; note: read-only, KeGolk repos; methods GET; 30 a minute; 500 per gate run; hours 09-18 local; expires 2026-12-31T00:00:00Z")
}


@Test func requestKeyOpensThePanelAndReturnsNoValue() async throws {
    let (text, err) = await call(try server(), "request_key", ["name": "OPENAI_API_KEY", "host": "API.openai.com", "reason": "list models"])
    #expect(!err)
    #expect(text.hasPrefix("stored OPENAI_API_KEY"))
    #expect(await call(try server(), "request_key", ["name": "lower"]).1)
}

@Test func importedOperationsAreToolsThatGoThroughTheGate() async throws {
    var seen: URLRequest?
    let s = try server { seen = $0 }
    let apis = s.manifestURL.deletingLastPathComponent().appendingPathComponent("apis")
    try FileManager.default.createDirectory(at: apis, withIntermediateDirectories: true)
    let t: [String: Any] = ["api": "gh", "key": "GH", "base": "https://api.github.com", "tools": [
        ["name": "gh_getIssue", "method": "GET", "path": "/repos/{owner}/{repo}/issues/{n}", "description": "Get an issue", "body": false,
         "params": [["name": "owner", "location": "path", "required": true], ["name": "repo", "location": "path", "required": true],
                    ["name": "n", "location": "path", "required": true], ["name": "state", "location": "query", "required": false]]]]]
    try JSONSerialization.data(withJSONObject: t).write(to: apis.appendingPathComponent("gh.json"))
    let s2 = MCPServer(manifestURL: s.manifestURL, apisDir: apis, trustPort: { _ in true }, fetch: s.fetch, run: s.run)
    let list = await s2.handle(["jsonrpc": "2.0", "id": 1, "method": "tools/list"])
    let names = ((list?["result"] as? [String: Any])?["tools"] as? [[String: Any]])?.compactMap { $0["name"] as? String } ?? []
    #expect(names.last == "gh_getIssue")
    let (text, err) = await call(s2, "gh_getIssue", ["owner": "a", "repo": "b", "n": 7, "state": "open"])
    #expect(!err && text.hasPrefix("HTTP 200"))
    #expect(seen?.url?.absoluteString == "http://127.0.0.1:8899/api.github.com/repos/a/b/issues/7?state=open")
    #expect(seen?.value(forHTTPHeaderField: "Authorization") == "token \(ph)")
    // A path value is one segment: a slash or a dot segment cannot reach another path.
    seen = nil
    let (t2, e2) = await call(s2, "gh_getIssue", ["owner": "a", "repo": "..", "n": 1])
    #expect(e2 && t2.contains("bad repo") && seen == nil)
    _ = await call(s2, "gh_getIssue", ["owner": "a/../x", "repo": "b", "n": 1])
    #expect(seen?.url?.absoluteString.contains("a%2F..%2Fx") == true)
    let (_, e3) = await call(s2, "gh_getIssue", ["owner": "a"])
    #expect(e3)
}

/// L3: a port other than 443 is refused with a message that says why; 443 written out still works.
@Test func httpRequestRefusesOtherPorts() async throws {
    let (text, err) = await call(try server(), "http_request", ["key": "GH", "url": "https://api.github.com:8443/user"])
    #expect(err && text.contains("port 443 only"))
    var got: URLRequest?
    let (_, err443) = await call(try server { got = $0 }, "http_request", ["key": "GH", "url": "https://api.github.com:443/user"])
    #expect(!err443 && got?.url?.absoluteString == "http://127.0.0.1:8899/api.github.com/user")
}

/// Stand-in handles are hidden from the model like the legacy placeholders, a vendor prefix before them or not.
@Test func stiHandlesAreHiddenToo() {
    let h = "sti1_GITHUB_TOKEN_" + String(repeating: "Q", count: 24) + "z0bC2I"
    let out = MCPServer.hidePlaceholders("{\"a\":\"\(h)\",\"b\":\"sk-proj-\(h)\",\"c\":\"\(ph)\"}")
    #expect(!out.contains(h) && !out.contains(ph), "\(out)")
    #expect(out.contains("sti1_…") && out.contains("hp_…"))
}
