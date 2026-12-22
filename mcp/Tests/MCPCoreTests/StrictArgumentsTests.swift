import Foundation
import Testing
@testable import MCPCore

/// Stand-in 1.0.3 (7.3, M10): http_request takes what its schema names, in the types it names, and the URL as it is
/// written. A body of another type used to be left out, and the request went to the API without it.
struct StrictArgumentsTests {
    final class Sent: @unchecked Sendable {
        private let lock = NSLock()
        private var requests: [URLRequest] = []
        func add(_ r: URLRequest) { lock.withLock { requests.append(r) } }
        var last: URLRequest? { lock.withLock { requests.last } }
        var count: Int { lock.withLock { requests.count } }
    }

    func server(_ sent: Sent) throws -> MCPServer {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let m: [String: Any] = ["port": 8899, "keys": [["name": "GH", "placeholder": ph, "hosts": ["api.github.com"], "header": "Authorization", "format": "token {value}"]]]
        let url = dir.appendingPathComponent("manifest.json")
        try JSONSerialization.data(withJSONObject: m).write(to: url)
        return MCPServer(manifestURL: url, trustPort: { _ in true },
                         fetch: { r in sent.add(r); return .init(status: 200, headers: [:], body: Data("ok".utf8)) }, run: { _ in (0, "") })
    }

    func ask(_ s: MCPServer, _ args: [String: Any]) async -> (code: String?, isError: Bool) {
        let r = await s.handle(["jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["name": "http_request", "arguments": args]])
        let res = r?["result"] as? [String: Any] ?? [:]
        let type = (res["structuredContent"] as? [String: Any])?["type"] as? String
        return (type.flatMap { $0.split(separator: ":").last.map(String.init) }, res["isError"] as? Bool ?? true)
    }

    @Test func whatTheSchemaDoesNotNameIsRefused() async throws {
        let url = "https://api.github.com/repos/x", sent = Sent(), s = try server(sent)
        let cases: [(String, [String: Any], String)] = [
            ("a body that is an object", ["url": url, "method": "POST", "body": ["a": 1]], "bad-request"),
            ("a method that is a number", ["url": url, "method": 5], "bad-request"),
            ("a header that is a number", ["url": url, "headers": ["x-a": 1]], "bad-request"),
            ("headers that are a list", ["url": url, "headers": ["x-a"]], "bad-request"),
            ("a header value with a line end", ["url": url, "headers": ["x-a": "b\r\nx-c: d"]], "bad-request"),
            ("a header name that is not one", ["url": url, "headers": ["x a": "b"]], "bad-request"),
            ("a reason that is a number", ["url": url, "reason": 1], "bad-request"),
            ("a url that is a number", ["url": 1], "bad-request"),
            ("an argument it does not know", ["url": url, "timeout": "5"], "bad-request"),
            ("a method that is not one", ["url": url, "method": "GET /x"], "bad-request"),
            ("an STI-* header", ["url": url, "headers": ["STI-Reason": "x"]], "site-shape"),
            ("no url", [:], "bad-host"),
            ("a fragment", ["url": url + "#x"], "bad-host"),
            ("an empty fragment", ["url": url + "#"], "bad-host"),
            ("userinfo", ["url": "https://a@api.github.com/x"], "bad-host"),
            ("http", ["url": "http://api.github.com/x"], "bad-host"),
            ("an encoded slash in the host", ["url": "https://api.github.com%2Fx/y"], "bad-host"),
            ("the default port", ["url": "https://api.github.com:443/x"], "host-not-bound"),
            ("an empty port", ["url": "https://api.github.com:/x"], "host-not-bound"),
            ("another port", ["url": "https://api.github.com:8443/x"], "host-not-bound"),
            ("a dot segment", ["url": "https://api.github.com/a/../x"], "path-not-plain"),
            ("an encoded dot segment", ["url": "https://api.github.com/a/%2E%2e/x"], "path-not-plain"),
            ("a space", ["url": url + "?q=a b"], "path-not-plain"),
            ("a letter outside ASCII", ["url": url + "?q=\u{e9}"], "path-not-plain"),
            ("a percent sign that encodes nothing", ["url": url + "?q=%zz"], "path-not-plain"),
        ]
        for (what, args, code) in cases {
            let before = sent.count
            let r = await ask(s, args.merging(["key": "GH"]) { a, _ in a })
            #expect(r.isError && r.code == code, "\(what): \(r.code ?? "no code"), want \(code)")
            #expect(sent.count == before, "\(what): it was sent")
        }
    }

    @Test func whatWasFineStaysFine() async throws {
        let sent = Sent(), s = try server(sent), gate = "http://127.0.0.1:8899/"
        let blank = await ask(s, ["key": "GH", "url": "https://api.github.com/repos/x?q=a%20b&r=1..2", "method": NSNull(), "headers": NSNull(), "body": NSNull(), "reason": NSNull()])
        #expect(!blank.isError, "a null is not taken as left out")
        #expect(sent.last?.url?.absoluteString == gate + "api.github.com/repos/x?q=a%20b&r=1..2")
        let post = await ask(s, ["key": "GH", "url": "https://api.github.com", "method": "post", "headers": ["X-A": "b"], "body": "{}", "reason": "why"])
        #expect(!post.isError)
        let r = try #require(sent.last)
        #expect(r.httpMethod == "POST" && r.httpBody == Data("{}".utf8) && r.value(forHTTPHeaderField: "X-A") == "b")
        #expect(r.url?.absoluteString == gate + "api.github.com/")
        // A character a URL may not hold is encoded, as before, and what is encoded already stays as it is.
        #expect(await !ask(s, ["key": "GH", "url": "https://api.github.com?family=A|B&f[x]=%5B%20"]).isError)
        #expect(sent.last?.url?.absoluteString == gate + "api.github.com/?family=A%7CB&f%5Bx%5D=%5B%20")
    }
}

/// Stand-in 1.0.3 (section 8, M9): a client that closed the server's input waits for nothing. A call to the gate that is
/// still open may have a card on the screen, and a yes that comes after must send nothing.
/// A key whose requests open no card: its call finishes and answers, as a script that pipes a request in needs. One
/// that may ask, or a gate that does not say, is dropped.
@Test(arguments: [false, true, nil] as [Bool?])
func theEndOfInputLeavesACallThatOpensNoCard(asks: Bool?) async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    var key: [String: Any] = ["name": "GH", "placeholder": ph, "hosts": ["api.github.com"]]
    if let asks { key["asks"] = asks }
    let url = dir.appendingPathComponent("manifest.json")
    try JSONSerialization.data(withJSONObject: ["port": 8899, "keys": [key]]).write(to: url)
    let running = Started()
    let s = MCPServer(manifestURL: url, trustPort: { _ in true }, fetch: { _ in
        await running.add(); try await Task.sleep(for: .milliseconds(300)); return .init(status: 200, headers: [:], body: Data("ok".utf8))
    }, run: { _ in (0, "") })
    let sent = StrictArgumentsTests.Sent()
    let requests = StdioRequests(handle: s.handle, send: { _ in sent.add(URLRequest(url: URL(string: "x:answer")!)) })
    let t = try #require(await requests.receive(["jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["name": "http_request",
        "arguments": ["key": "GH", "url": "https://api.github.com/x"]]]))
    while await running.count < 1 { await Task.yield() }
    await requests.inputEnded()
    #expect(await requests.dropped == (asks == false ? 0 : 1))
    await t.value
    #expect(sent.count == (asks == false ? 1 : 0))
}

/// The same with the input closed at once, as a pipe does (egress/scripts/leakcheck.sh): the server has not read yet
/// whether the key asks. One that doesn't is sent and answers; one that may ask is never sent.
@Test(arguments: [false, true, nil] as [Bool?])
func anInputClosedAtOnceLosesNoCallThatOpensNoCard(asks: Bool?) async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    var key: [String: Any] = ["name": "GH", "placeholder": ph, "hosts": ["api.github.com"]]
    if let asks { key["asks"] = asks }
    let url = dir.appendingPathComponent("manifest.json")
    try JSONSerialization.data(withJSONObject: ["port": 8899, "keys": [key]]).write(to: url)
    let fetched = StrictArgumentsTests.Sent(), sent = StrictArgumentsTests.Sent()
    let s = MCPServer(manifestURL: url, trustPort: { _ in true }, fetch: { r in
        fetched.add(r); return .init(status: 200, headers: [:], body: Data("ok".utf8))
    }, run: { _ in (0, "") })
    let gate = Gate()
    let requests = StdioRequests(handle: { m in await gate.wait(); return await s.handle(m) },
                                 send: { _ in sent.add(URLRequest(url: URL(string: "x:answer")!)) })
    let t = try #require(await requests.receive(["jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["name": "http_request",
        "arguments": ["key": "GH", "url": "https://api.github.com/x"]]]))
    await requests.inputEnded()
    await gate.open()
    await t.value
    #expect(await requests.dropped == (asks == false ? 0 : 1))
    #expect(fetched.count == (asks == false ? 1 : 0))
    #expect(sent.count == (asks == false ? 1 : 0))
}

/// Holds a handler back until the test lets it go.
private actor Gate {
    private var isOpen = false
    func open() { isOpen = true }
    func wait() async { while !isOpen { await Task.yield() } }
}

@Test func theEndOfInputStopsCallsToTheGateAndNoOthers() async throws {
    let running = Started()
    let stopped = StrictArgumentsTests.Sent()
    let requests = StdioRequests(handle: { msg in
        let name = (msg["params"] as? [String: Any])?["name"] as? String ?? ""
        if ["http_request", "gh_getIssue"].contains(name) { try? await StdioRequests.aboutToSend(asks: true) }
        await running.add()
        do { try await Task.sleep(for: .milliseconds(1500)) } catch { stopped.add(URLRequest(url: URL(string: "x:\(msg["id"]!)")!)) }
        return ["id": msg["id"]!, "result": "done"]
    }, send: { _ in })
    func tool(_ id: String, _ name: String) async throws -> Task<Void, Never> {
        try #require(await requests.receive(["jsonrpc": "2.0", "id": id, "method": "tools/call", "params": ["name": name]]))
    }
    let http = try await tool("http", "http_request"), api = try await tool("api", "gh_getIssue")
    let run = try await tool("run", "run_with_keys"), list = try #require(await requests.receive(["jsonrpc": "2.0", "id": "list", "method": "tools/list"]))
    // An id JSON-RPC doesn't have: nothing can cancel this one by name, and it is stopped all the same.
    let odd = try #require(await requests.receive(["jsonrpc": "2.0", "id": 1.5, "method": "tools/call", "params": ["name": "http_request"]]))
    while await running.count < 5 { await Task.yield() }
    await requests.inputEnded()
    #expect(await requests.dropped == 3)
    #expect(http.isCancelled && api.isCancelled && odd.isCancelled, "a call to the gate went on after the client had gone")
    #expect(!run.isCancelled && !list.isCancelled)
    for t in [http, api, odd, run, list] { await t.value }
    #expect(stopped.count == 3)
}

private actor Started { var count = 0; func add() { count += 1 } }
