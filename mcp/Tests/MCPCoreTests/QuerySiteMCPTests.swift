import Foundation
import Testing
@testable import MCPCore

/// Stand-in 7.3 for a query site: the server puts the handle in the key's parameter itself, sends no site header, and
/// refuses a URL that already holds that parameter (site-shape).
struct QuerySiteMCPTests {
    func server(_ seen: @escaping (URLRequest) -> Void) throws -> MCPServer {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let m: [String: Any] = ["port": 8899, "keys": [["name": "MAPS_KEY", "placeholder": "sti1_MAPS_KEY_" + String(repeating: "A", count: 30), "hosts": ["maps.example.com"],
                                                       "header": "Authorization", "format": "Bearer {value}", "query": "key"]]]
        let url = dir.appendingPathComponent("manifest.json")
        try JSONSerialization.data(withJSONObject: m).write(to: url)
        return MCPServer(manifestURL: url, trustPort: { _ in true }, fetch: { r in seen(r); return .init(status: 200, headers: [:], body: Data("{}".utf8)) }, run: { _ in (0, "") })
    }

    @Test func theHandleGoesInTheParameterAndNoHeader() async throws {
        nonisolated(unsafe) var got: URLRequest?
        let s = try server { got = $0 }
        let r = await s.handle(["jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["name": "http_request", "arguments": ["key": "MAPS_KEY", "url": "https://maps.example.com/v1/geo?q=paris"]]])
        #expect((r?["result"] as? [String: Any])?["isError"] as? Bool == false)
        #expect(got?.url?.absoluteString == "http://127.0.0.1:8899/maps.example.com/v1/geo?q=paris&key=sti1_MAPS_KEY_" + String(repeating: "A", count: 30))
        #expect(got?.value(forHTTPHeaderField: "Authorization") == nil)
    }

    @Test func aURLThatAlreadyHasTheParameterIsRefused() async throws {
        let s = try server { _ in Issue.record("it was sent") }
        let r = await s.handle(["jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["name": "http_request", "arguments": ["key": "MAPS_KEY", "url": "https://maps.example.com/v1/geo?key=mine"]]])
        let res = r?["result"] as? [String: Any]
        #expect(res?["isError"] as? Bool == true && (res?["structuredContent"] as? [String: Any])?["type"] as? String == "tag:ivanm.dev,2026-03:stand-in:refusal:site-shape")
    }
}
