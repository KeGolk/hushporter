import Foundation
import Testing
@testable import MCPCore

struct ProtocolVersionTests {
    let current = "2026-07-28"
    let legacy = "2025-06-18"
    let versionKey = "io.modelcontextprotocol/protocolVersion"
    let capabilitiesKey = "io.modelcontextprotocol/clientCapabilities"
    let serverKey = "io.modelcontextprotocol/serverInfo"

    private func server() -> MCPServer {
        MCPServer(manifestURL: URL(fileURLWithPath: "/nonexistent/fixture-manifest"),
                  fetch: { _ in throw URLError(.unsupportedURL) },
                  run: { _ in Issue.record("Unexpected broker call"); return (1, "") })
    }

    private func request(_ method: String, meta: [String: Any]) -> [String: Any] {
        ["jsonrpc": "2.0", "id": 7, "method": method, "params": ["_meta": meta]]
    }

    @Test func discoverAndListWithoutInitialization() async throws {
        let s = server()
        let meta: [String: Any] = [versionKey: current, capabilitiesKey: [:] as [String: Any]]
        let discover = await s.handle(request("server/discover", meta: meta))
        let result = try #require(discover?["result"] as? [String: Any])
        #expect(result["supportedVersions"] as? [String] == [current, legacy])
        #expect((result["capabilities"] as? [String: Any])?["tools"] != nil)
        #expect(result["resultType"] as? String == "complete")
        let identity = (result["_meta"] as? [String: Any])?[serverKey] as? [String: String]
        #expect(identity?["name"] == "hushporter")
        #expect(identity?["version"]?.isEmpty == false)

        let listed = await s.handle(request("tools/list", meta: meta))
        let tools = try #require(listed?["result"] as? [String: Any])
        #expect(tools["resultType"] as? String == "complete")
        #expect((tools["tools"] as? [[String: Any]])?.contains { $0["name"] as? String == "list_keys" } == true)
        let old = await s.handle(["jsonrpc": "2.0", "id": 8, "method": "tools/list"])
        #expect((old?["result"] as? [String: Any])?["resultType"] == nil)
    }

    @Test func unsupportedVersionReturnsRetryInformation() async throws {
        let invalid = request("tools/call", meta: [versionKey: "2090-01-01", capabilitiesKey: [:] as [String: Any]])
        let reply = await server().handle(invalid)
        let error = try #require(reply?["error"] as? [String: Any])
        #expect(error["code"] as? Int == -32022)
        let data = try #require(error["data"] as? [String: Any])
        #expect(data["requested"] as? String == "2090-01-01")
        #expect(data["supported"] as? [String] == [current, legacy])
    }

    @Test func incompleteModernMetadataIsRejected() async {
        let cases: [[String: Any]] = [[:], [versionKey: current], [capabilitiesKey: [:] as [String: Any]],
                                      [versionKey: current, capabilitiesKey: "invalid"], [versionKey: 7]]
        for meta in cases {
            let reply = await server().handle(request("server/discover", meta: meta))
            #expect((reply?["error"] as? [String: Any])?["code"] as? Int == -32602)
        }
    }

    @Test func malformedRequestsAndUnknownToolsReturnProtocolErrors() async {
        let s = server()
        let meta: [String: Any] = [versionKey: current, capabilitiesKey: [:] as [String: Any]]
        var malformed = request("tools/call", meta: meta)
        malformed["id"] = NSNull()
        let invalid = await s.handle(malformed)
        #expect((invalid?["error"] as? [String: Any])?["code"] as? Int == -32600)
        let missingName = await s.handle(request("tools/call", meta: meta))
        #expect((missingName?["error"] as? [String: Any])?["code"] as? Int == -32602)
        let unknown = await s.handle(["jsonrpc": "2.0", "id": "abc", "method": "tools/call",
            "params": ["name": "absent", "_meta": meta] as [String: Any]])
        #expect((unknown?["error"] as? [String: Any])?["code"] as? Int == -32602)
    }

    @Test func legacyHandshakeDoesNotClaimModernNegotiation() async {
        let s = server()
        let reply = await s.handle(["jsonrpc": "2.0", "id": 1, "method": "initialize",
                                    "params": ["protocolVersion": current]])
        #expect((reply?["result"] as? [String: Any])?["protocolVersion"] as? String == legacy)
        let meta: [String: Any] = [versionKey: current, capabilitiesKey: [:] as [String: Any]]
        let ping = await s.handle(request("ping", meta: meta))
        #expect((ping?["error"] as? [String: Any])?["code"] as? Int == -32601)
        let call = await s.handle(["jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": ["name": "list_keys", "arguments": [:] as [String: Any], "_meta": meta] as [String: Any]])
        let result = call?["result"] as? [String: Any]
        #expect(result?["resultType"] as? String == "complete")
        #expect(result?["isError"] as? Bool == true)
    }
}
