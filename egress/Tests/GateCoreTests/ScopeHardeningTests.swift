import Foundation
import Testing
@testable import GateCore

/// G1 to G4: ways a request walked past a grant's approval or scope.
struct ScopeHardeningTests {
    func r(_ g: Gate, _ method: String = "GET", _ path: String = "/v1/models", extra: [(String, String)] = [], body: String = "") -> Request {
        Request(method: method, host: "api.openai.com", path: path,
                headers: [("Authorization", "Bearer \(g.placeholder(for: "OPENAI")!)")] + extra, body: Data(body.utf8))
    }
    /// A request held for approval (Stand-in 8) is not refused: it goes on to the card.
    func refused(_ d: Decision) -> Bool { if case .refuse(_, _, let code, _) = d, code != Gate.heldCode { return true }; return false }

    /// G1: a GET that is really a DELETE must not pass as a read on an approve grant (it could be remembered).
    @Test func overrideOnAnApproveGrantIsRefused() throws {
        let g = try gate { $0.approve = true }
        #expect(refused(g.decide(r(g, extra: [("X-HTTP-Method-Override", "DELETE")]))))
        #expect(!refused(g.decide(r(g))))
    }

    @Test(arguments: [
        ("h", "X-Original-HTTP-Method", "DELETE", "/v1/models", ""),
        ("q", "", "", "/v1/models?%5Fmethod=DELETE", ""),
        ("q", "", "", "/v1/models?%5fMETHOD=delete", ""),
        ("b", "", "", "/v1/models", "%5Fmethod=DELETE"),
        ("b", "", "", "/v1/models", #"{"_method" : "DELETE"}"#),
        ("b", "", "", "/v1/models", #"{"_method":"DELETE"}"#),
        ("b", "", "", "/v1/models", "--x\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--x--"),
        ("b", "", "", "/v1/models", "--x\r\nContent-Disposition: form-data; name=_method\r\n\r\nDELETE\r\n--x--"),
    ])
    func moreOverrideShapes(kind: String, header: String, value: String, path: String, body: String) throws {
        let g = try gate { $0.methods = ["GET", "POST"] }
        let extra = kind == "h" ? [(header, value)] : []
        #expect(refused(g.decide(r(g, kind == "b" ? "POST" : "GET", path, extra: extra, body: body))), "\(kind) \(path) \(body)")
    }

    /// G1: the server treats any override as a write, approved once and never remembered.
    @Test func overrideCountsAsWrite() {
        #expect(Gate.isWrite(method: "GET", headers: [("X-HTTP-Method-Override", "DELETE")], path: "/x", body: Data()))
        #expect(Gate.isWrite(method: "GET", headers: [], path: "/x?_method=DELETE", body: Data()))
        #expect(Gate.isWrite(method: "POST", headers: [], path: "/x", body: Data()))
        #expect(!Gate.isWrite(method: "GET", headers: [], path: "/x?limit=2", body: Data()))
        #expect(!Gate.isWrite(method: "HEAD", headers: [], path: "/x", body: Data()))
    }

    /// G2: a remembered read covers its query too, so `?id=1` approved does not approve `?id=2`.
    @Test func rememberedScopeKeepsTheQuery() {
        #expect(Approvals.scope(grant: "K", method: "GET", path: "/v1/x?id=1") != Approvals.scope(grant: "K", method: "GET", path: "/v1/x?id=2"))
    }

    @Test func cardShowsTheQuery() {
        let s = Approvals.target("/v1/files?purpose=fine-tune&id=7")
        #expect(s == "/v1/files?purpose=fine-tune&id=7")
        let long = Approvals.target("/v1/x?" + String(repeating: "a", count: 2000))
        #expect(long.count < 400 && long.contains("sha256 "))
        #expect(!Approvals.target("/v1/x?\u{202E}gpj.exe").contains("\u{202E}"))
    }

    /// G3: "/user" is not a prefix of "/users/x".
    @Test(arguments: ["/users/x", "/user-admin", "/user.json", "/userx"])
    func prefixOnlyAtASegmentBoundary(path: String) throws {
        let g = try gate { $0.pathPrefixes = ["/user"] }
        #expect(refused(g.decide(r(g, "GET", path))), "\(path)")
    }

    @Test(arguments: ["/user", "/user/", "/user/repos", "/user?per_page=5"])
    func prefixStillMatches(path: String) throws {
        let g = try gate { $0.pathPrefixes = ["/user"] }
        #expect(!refused(g.decide(r(g, "GET", path))), "\(path)")
        let slash = try gate { $0.pathPrefixes = ["/repos/"] }
        #expect(!refused(slash.decide(r(slash, "GET", "/repos/a/b"))))
    }

    @Test(arguments: ["/user/..;/admin", "/user/x;jsessionid=1", "/user/\tx", "/user/a\u{0}b", "/user/..%3b/x"])
    func oddSegmentsAreNotPlain(path: String) throws {
        let g = try gate { $0.pathPrefixes = ["/user"] }
        #expect(refused(g.decide(r(g, "GET", path))), "\(path.debugDescription)")
    }

    /// G4: what goes out is exactly what was checked.
    @Test func forwardedURLMustMatchTheCheck() {
        #expect(Gate.forwardsAsChecked(URL(string: "https://api.openai.com/v1/models?x=1")!, host: "api.openai.com", path: "/v1/models?x=1"))
        #expect(!Gate.forwardsAsChecked(URL(string: "https://api.openai.com.evil.test/v1")!, host: "api.openai.com", path: "/v1"))
        #expect(!Gate.forwardsAsChecked(URL(string: "https://api.openai.com/v2")!, host: "api.openai.com", path: "/v1"))
    }
}
