import Foundation
import Testing
@testable import GateCore

/// The protocol thread's second security review, checked against GateCore (2026-10-28).
struct ReviewFindingsTests {
    func r(_ g: Gate, _ method: String = "POST", _ path: String = "/v1/models", extra: [(String, String)] = [], body: Data = Data()) -> Request {
        Request(method: method, host: "api.openai.com", path: path, headers: [("Authorization", "Bearer \(g.placeholder(for: "OPENAI")!)")] + extra, body: body)
    }
    func refused(_ d: Decision) -> Bool { if case .refuse = d { return true }; return false }

    /// (1) An override the gate cannot read: in a compressed or UTF-16 body, or a name PHP turns into _method.
    struct Hidden: Sendable, CustomStringConvertible {
        let name: String, headers: [String], body: Data
        var description: String { name }
    }
    static let form = "Content-Type: application/x-www-form-urlencoded"
    static let hidden: [Hidden] = [
        Hidden(name: "gzip", headers: ["Content-Encoding: gzip"], body: Data([0x1f, 0x8b, 0x08, 0x00])),
        Hidden(name: "br", headers: ["Content-Encoding: br"], body: Data("x".utf8)),
        Hidden(name: "utf16", headers: ["Content-Type: application/x-www-form-urlencoded; charset=utf-16"],
               body: Data(Array("_method=DELETE".utf16).flatMap { [UInt8($0 & 0xff), UInt8($0 >> 8)] })),
        Hidden(name: "dot", headers: [form], body: Data(".method=DELETE".utf8)),
        Hidden(name: "plusdot", headers: [form], body: Data("+.method=DELETE".utf8)),
        Hidden(name: "bracket", headers: [form], body: Data("[method=DELETE".utf8)),
        Hidden(name: "encdot", headers: [form], body: Data("%2Emethod=DELETE".utf8)),
        Hidden(name: "deepjson", headers: ["Content-Type: application/json"], body: Data(#"{"a":{"b":{"c":{"_method":"DELETE"}}}}"#.utf8)),
    ]

    @Test(arguments: hidden)
    func hiddenOverrideOnAScopedGrant(h: Hidden) throws {
        let g = try gate { $0.approve = true; $0.methods = ["GET", "POST"] }
        let hs = h.headers.map { l -> (String, String) in let p = l.split(separator: ":", maxSplits: 1); return (String(p[0]), p[1].trimmingCharacters(in: .whitespaces)) }
        #expect(refused(g.decide(r(g, extra: hs, body: h.body))), "\(h.name)")
    }

    @Test func plainBodiesStillPass() throws {
        let g = try gate { $0.methods = ["GET", "POST"] }
        #expect(!refused(g.decide(r(g, extra: [("Content-Type", "application/json; charset=utf-8")], body: Data(#"{"name":"x"}"#.utf8)))))
        #expect(!refused(g.decide(r(g, extra: [("Content-Encoding", "identity")], body: Data("a=1".utf8)))))
    }

    /// (2) Range and If-Range let a reflecting upstream hand a value back a few bytes at a time, under every scrub form.
    @Test func rangeHeadersAreNotForwarded() throws {
        let g = try gate()
        guard case .forward(let h, _) = g.decide(r(g, "GET", extra: [("Range", "bytes=0-5"), ("If-Range", "\"x\"")])) else { Issue.record("refused"); return }
        #expect(!h.keys.contains { ["range", "if-range"].contains($0.lowercased()) })
    }

    /// (4) A grant is closed world: an unknown member (a typo such as "aproval") or a zero limit is refused, not ignored.
    @Test(arguments: [
        #"{"name":"K","value":"value-12345678","hosts":["a.example"],"aproval":true}"#,
        #"{"name":"K","value":"value-12345678","hosts":["a.example"],"quota":0}"#,
        #"{"name":"K","value":"value-12345678","hosts":["a.example"],"perMinute":0}"#,
        #"{"name":"K","value":"value-12345678","hosts":["a.example"],"quota":-1}"#,
    ])
    func grantsAreClosedWorld(json: String) {
        #expect(throws: (any Error).self) { try JSONDecoder().decode(Grant.self, from: Data(json.utf8)) }
    }

    @Test func aGoodGrantStillDecodes() throws {
        let g = try JSONDecoder().decode(Grant.self, from: Data(#"{"name":"K","value":"value-12345678","hosts":["a.example"],"quota":5,"perMinute":3,"approve":true}"#.utf8))
        #expect(g.quota == 5 && g.perMinute == 3 && g.approve)
    }
}
