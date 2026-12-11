import Foundation
import Testing
@testable import GateCore

/// Stand-in step 2, item 1: every refusal has its code, and the gaps the codes exposed in the suite are closed.
struct RefusalCodeTests {
    let gate: Gate = {
        var g = Grant(name: "K", value: "pv_" + UUID().uuidString, hosts: ["api.example.test"])
        g.methods = ["GET", "POST"]; g.pathPrefixes = ["/repos/"]; g.quota = 1
        return try! Gate(grants: [g])
    }()
    func req(_ method: String = "GET", _ path: String = "/repos/x", headers extra: [(String, String)] = [], body: Data = Data()) -> Request {
        Request(method: method, host: "api.example.test", path: path, headers: [("Authorization", "Bearer \(gate.placeholder(for: "K")!)")] + extra, body: body)
    }
    func code(_ d: Decision) -> String? { if case .refuse(_, _, let c, _) = d { return c }; return nil }

    @Test func gapsTheSuiteFound() {
        // C6: a double-encoded dot reaches an upstream that decodes twice as a traversal.
        #expect(code(gate.decide(req("GET", "/repos/%252e%252e/orgs"))) == "path-not-plain")
        // C6e: a "JSON" body that is not UTF-8 cannot be read for a method override.
        #expect(code(gate.decide(req("POST", headers: [("Content-Type", "application/json")], body: Data([0xff, 0xfe, 0x5f, 0x6d])))) == "method-override")
        // C4: two handles, one of them in another header, is one-handle.
        #expect(code(gate.decide(req(headers: [("X-Other", gate.placeholder(for: "K")!)]))) == "one-handle")
        // C29: methods never forwarded, and a body on GET.
        for m in ["TRACE", "CONNECT", "get"] { #expect(code(gate.decide(req(m))) == "bad-request", "\(m)") }
        #expect(code(gate.decide(req("GET", body: Data("x".utf8)))) == "bad-request")
        // R4, C29: only exact targets, whether the key has path rules or not.
        for path in ["/repos/./x", "/repos/x#y", "/repos/x?", "/a/../repos/x"] { #expect(code(gate.decide(req("GET", path))) == "path-not-plain", "\(path)") }
        // R4: encoded dot segments are dot segments.
        for path in ["/repos/%2e%2e/x", "/repos/.%2E/x", "/repos/%2e/x"] { #expect(code(gate.decide(req("GET", path))) == "path-not-plain", "\(path)") }
        // C6e: multipart names that decode to _method.
        let mp = [("Content-Type", "multipart/form-data; boundary=b")]
        for body in ["--b\r\nContent-Disposition: form-data; name=\".method\"\r\n\r\nDELETE\r\n--b--",
                     "--b\r\nContent-Disposition: form-data; name*=utf-8''%5Fmethod\r\n\r\nDELETE\r\n--b--",
                     "--b\r\nContent-Disposition: form-data; name*0=\"_met\"; name*1=\"hod\"\r\n\r\nDELETE\r\n--b--"] {
            #expect(code(gate.decide(req("POST", headers: mp, body: Data(body.utf8)))) == "method-override", "\(body.prefix(60))")
        }
        #expect(code(gate.decide(req("POST", headers: mp, body: Data("--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nx\r\n--b--".utf8)))) == nil, "an ordinary multipart field")
        // C6: X-Method is an override header too; C6e: UTF-16 ASCII (NULs between letters) hides nothing.
        #expect(code(gate.decide(req("POST", headers: [("X-Method", "DELETE")]))) == "method-override")
        #expect(code(gate.decide(req("POST", headers: [("Content-Type", "application/json")], body: Data("{\"_method\":\"DELETE\"}".utf16.flatMap { [UInt8($0 & 0xff), UInt8($0 >> 8)] })))) == "method-override")
    }

    @Test func aQuotaAnswersWithRetryAfter() {
        _ = gate.decide(req())
        guard case .refuse(429, _, "quota", let after) = gate.decide(req()) else { Issue.record("no quota refusal"); return }
        #expect(after != nil)
    }

    /// C33: a request asking to change protocol (WebSocket, h2c) is never forwarded: the swap point checks HTTP/1.1
    /// requests, not what a connection turns into after one.
    @Test func anUpgradeIsRefused() {
        for h in [[("Upgrade", "websocket"), ("Connection", "Upgrade")], [("Upgrade", "h2c")], [("HTTP2-Settings", "AAMAAABkAAQAAP__")],
                  [("Connection", "keep-alive, Upgrade")], [("upgrade", "websocket")]] {
            #expect(Gate.wantsUpgrade(h), "\(h)")
        }
        #expect(!Gate.wantsUpgrade([("Connection", "keep-alive"), ("X-Upgrade-Note", "no")]))
    }
}
