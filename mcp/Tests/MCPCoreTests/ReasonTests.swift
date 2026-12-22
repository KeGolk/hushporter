import Foundation
import Testing
@testable import MCPCore

/// The reason is masked and cut by the programs that log it. Cut here at 200 characters first, a token across the cut
/// reached them as a piece that no longer looks like one.
struct ReasonTests {
    let token = "gh" + "p_" + String(repeating: "Zq7", count: 12)
    var reason: String { String(repeating: "word ", count: 38) + token + " and more" }

    @Test func theReasonIsHandedOnWhole() async throws {
        nonisolated(unsafe) var got: URLRequest?
        nonisolated(unsafe) var ran: [[String]] = []
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let m: [String: Any] = ["port": 8899, "keys": [["name": "K", "placeholder": "sti1_K_" + String(repeating: "A", count: 30), "hosts": ["api.example.com"],
                                                       "header": "Authorization", "format": "Bearer {value}"]]]
        let url = dir.appendingPathComponent("manifest.json")
        try JSONSerialization.data(withJSONObject: m).write(to: url)
        let s = MCPServer(manifestURL: url, trustPort: { _ in true }, fetch: { r in got = r; return .init(status: 200, headers: [:], body: Data("{}".utf8)) }, run: { a in ran.append(a); return (0, "") })
        for (tool, args) in [("http_request", ["key": "K", "url": "https://api.example.com/v1"] as [String: Any]),
                             ("run_with_keys", ["keys": ["K"], "program": "curl"]), ("request_key", ["name": "NEW_KEY"])] {
            _ = await s.handle(["jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["name": tool, "arguments": args.merging(["reason": reason]) { $1 }]])
        }
        #expect(got?.value(forHTTPHeaderField: "X-Hushporter-Reason") == reason)
        #expect(ran.count == 2)
        for a in ran { #expect(a.firstIndex(of: "--reason").map { a[$0 + 1] } == reason, "\(a.first ?? "")") }
    }

    @Test func aVeryLongReasonIsCutBetweenWords() {
        let long = String(repeating: "word ", count: 399) + token   // the token crosses character 2000
        let cut = MCPServer.reason(long)
        #expect(cut.count <= 2000 && !cut.contains("Zq7") && cut.hasPrefix("word word"))
        #expect(MCPServer.reason("why not") == "why not")
    }
}
