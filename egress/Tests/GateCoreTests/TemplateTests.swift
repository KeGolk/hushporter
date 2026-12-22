import Foundation
import Testing
@testable import GateCore

@Test func templatesRenderValuesKeysAndBase64() throws {
    let extra = ["API_USER": "user-for-test"]
    #expect(try Template.render("Bearer {value}", value: "v-12345678", extra: [:]) == "Bearer v-12345678")
    #expect(try Template.render("Basic {base64:{key:API_USER}:{value}}", value: "pass-1234", extra: extra)
            == "Basic " + Data("user-for-test:pass-1234".utf8).base64EncodedString())
    #expect(throws: Template.Bad.self) { try Template.render("{key:MISSING}", value: "x", extra: [:]) }
    #expect(throws: Template.Bad.self) { try Template.render("{nope}", value: "x", extra: [:]) }
    #expect(throws: Template.Bad.self) { try Template.render("Basic {base64:{value}", value: "x", extra: [:]) }
    #expect(Template.references("Basic {base64:{key:A}:{key:B_2}} {value}") == ["A", "B_2"])
}

@Test func basicAuthFromTwoKeysAndAnExtraHeader() throws {
    var g = Grant(name: "API_PASS", value: "pass-value-1234", hosts: ["api.example.test"])
    g.format = "Basic {base64:{key:API_USER}:{value}}"
    g.extra = ["API_USER": "user-value-1234", "API_ACCOUNT": "acct-value-1234"]
    g.headers = ["X-Account": "{key:API_ACCOUNT}"]
    let gate = try Gate(grants: [g])
    let ph = gate.placeholder(for: "API_PASS")!
    // The agent sends the placeholder alone; the gate builds the header.
    let r = Request(method: "GET", host: "api.example.test", path: "/", headers: [("Authorization", ph)], body: Data())
    guard case .forward(let h, _) = gate.decide(r) else { Issue.record("refused"); return }
    #expect(h["Authorization"] == "Basic " + Data("user-value-1234:pass-value-1234".utf8).base64EncodedString())
    #expect(h["X-Account"] == "acct-value-1234")
    // The scrubber knows the template inputs too.
    let s = gate.scrubber()
    let out = String(decoding: s.feed(Data("echo user-value-1234 acct-value-1234".utf8)) + s.finish(), as: UTF8.self)
    #expect(out == "echo [secret API_USER] [secret API_ACCOUNT]")
    // A template that cannot render is refused at load.
    var bad = g; bad.extra = [:]
    #expect(throws: (any Error).self) { try Gate(grants: [bad]) }
}

/// G5: a value is never read as a replacement pattern or a template, whatever it holds.
@Test func valuesComeOutByteForByte() throws {
    let tricky = #"a$&b$`c$'d\1e$1f\\g{value}h{key:X}i%@j"#
    #expect(try Template.render("Bearer {value}", value: tricky, extra: [:]) == "Bearer " + tricky)
    #expect(try Template.render("{key:X}:{value}", value: tricky, extra: ["X": tricky]) == tricky + ":" + tricky)
    #expect(try Template.render("Basic {base64:{value}}", value: tricky, extra: [:]) == "Basic " + Data(tricky.utf8).base64EncodedString())
    // And through the gate: the swapped header is the value exactly.
    let g = try Gate(grants: [Grant(name: "OPENAI", value: tricky, hosts: ["api.openai.com"])])
    let r = Request(method: "GET", host: "api.openai.com", path: "/v1", headers: [("Authorization", "Bearer \(g.placeholder(for: "OPENAI")!)")], body: Data())
    guard case .forward(let h, _) = g.decide(r) else { Issue.record("refused"); return }
    #expect(h["Authorization"] == "Bearer " + tricky)
}

/// Stand-in 1.0.3 (C59, 5.2): a letter or a digit right next to the handle hides it from the gate, which then sent the
/// request on with the handle in it and no key. Such a format never worked; the gate now says so when it starts.
@Test func aLetterNextToTheHandleStopsTheStart() throws {
    for bad in ["token{value}", "Bearer x{value}", "9{value}", "{value}x", "key={value}0"] {
        do { _ = try gate { $0.format = bad }; Issue.record("started with \(bad)") } catch {
            let said = "\(error)"
            #expect(said.contains("OPENAI") && said.contains("hushporter rule OPENAI format"), "\(said)")
            #expect(!said.contains(secret))
        }
    }
    for good in ["{value}", "Bearer {value}", "token={value}", "key_{value}", "{value}:x", "x-{value}-y"] { _ = try gate { $0.format = good } }
    // After a prefix the handle is found, and a format the gate builds itself never has the handle in it.
    _ = try gate { $0.format = "x{value}"; $0.placeholderPrefix = "sk-" }
    _ = try gate { $0.format = "Basic {base64:u{value}}" }
}
