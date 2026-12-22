import Foundation
import Testing
@testable import GateCore

let secret = "fixture-value-not-a-key"

func gate(_ edit: (inout Grant) -> Void = { _ in }) throws -> Gate {
    var g = Grant(name: "OPENAI", value: secret, hosts: ["API.OpenAI.com."])
    edit(&g)
    return try Gate(grants: [g])
}

func req(_ g: Gate, host: String = "api.openai.com", path: String = "/v1/models", method: String = "GET",
         header: String = "Authorization", value: String? = nil, body: String = "") -> Request {
    let ph = g.placeholder(for: "OPENAI")!
    return Request(method: method, host: host, path: path, headers: [(header, value ?? "Bearer \(ph)"), ("Accept", "*/*")], body: Data(body.utf8))
}

@Test func swapsOnlyInBoundHeaderForBoundHost() throws {
    let g = try gate()
    guard case .forward(let h, let name) = g.decide(req(g)) else { Issue.record("refused"); return }
    #expect(h["Authorization"] == "Bearer \(secret)")
    #expect(name == "OPENAI")
}

@Test(arguments: ["API.OPENAI.COM", "api.openai.com.", "api.openai.com..."])
func normalisedHostsStillMatch(host: String) throws {
    let g = try gate()
    if case .refuse = g.decide(req(g, host: host)) { Issue.record("refused \(host)") }
}

// Stand-in 7.4: a port is another origin, even the default one.
@Test func aHostWithAPortIsRefused() throws {
    let g = try gate()
    for h in ["api.openai.com:443", "Api.OpenAi.Com.:443", "api.openai.com:8443"] {
        guard case .refuse(403, _, "host-not-bound", _) = g.decide(req(g, host: h)) else { Issue.record("\(h) was not refused as host-not-bound"); continue }
    }
}

@Test(arguments: ["evil.com", "api.openai.com.evil.com", "api.openai.com@evil.com", "evil.com#api.openai.com", "api.openai.com%2eevil.com", "аpi.openai.com"])
func otherHostsRefused(host: String) throws {
    let g = try gate()
    guard case .refuse = g.decide(req(g, host: host)) else { Issue.record("forwarded to \(host)"); return }
}

@Test func placeholderInBodyRefused() throws {
    let g = try gate()
    let ph = g.placeholder(for: "OPENAI")!
    guard case .refuse(403, _, _, _) = g.decide(req(g, method: "POST", body: "{\"content\":\"\(ph)\"}")) else { Issue.record("forwarded"); return }
}

@Test func placeholderInUrlOrOtherHeaderRefused() throws {
    let g = try gate()
    let ph = g.placeholder(for: "OPENAI")!
    guard case .refuse = g.decide(req(g, path: "/v1/x?key=\(ph)")) else { Issue.record("url"); return }
    guard case .refuse = g.decide(req(g, header: "X-Echo")) else { Issue.record("other header"); return }
    guard case .refuse = g.decide(req(g, value: "Bearer \(ph) \(ph)")) else { Issue.record("two copies"); return }
    guard case .refuse = g.decide(req(g, value: "Basic \(ph)")) else { Issue.record("other shape"); return }
}

@Test func unknownPlaceholderRefused() throws {
    let g = try gate()
    guard case .refuse = g.decide(req(g, value: "Bearer hp_OPENAI_AAAAAAAAAAAAAAAAAAAAAAAA")) else { Issue.record("forwarded"); return }
}

@Test func noPlaceholderPassesUnchangedToBoundHostOnly() throws {
    let g = try gate()
    guard case .forward(let h, nil) = g.decide(req(g, value: "Bearer user-supplied")) else { Issue.record("refused"); return }
    #expect(h["Authorization"] == "Bearer user-supplied")
}

@Test func scopesMethodPathRateExpiry() throws {
    let g = try gate { $0.methods = ["get"]; $0.pathPrefixes = ["/v1/models"]; $0.perMinute = 2 }
    guard case .refuse = g.decide(req(g, method: "POST")) else { Issue.record("method"); return }
    guard case .refuse = g.decide(req(g, path: "/v1/files")) else { Issue.record("path"); return }
    let t = Date()
    if case .refuse = g.decide(req(g), now: t) { Issue.record("1st") }
    if case .refuse = g.decide(req(g), now: t) { Issue.record("2nd") }
    guard case .refuse(429, _, _, _) = g.decide(req(g), now: t) else { Issue.record("rate"); return }
    if case .refuse = g.decide(req(g), now: t.addingTimeInterval(61)) { Issue.record("window") }
    let e = try gate { $0.expiresAt = Date(timeIntervalSinceNow: -1) }
    guard case .refuse = e.decide(req(e)) else { Issue.record("expiry"); return }
}

@Test(arguments: ["/v1/models/../files", "/v1/models/%2e%2e/files", "/v1/models/%2E%2E/files", "/v1/models%2f..%2ffiles",
                  "/v1/models//files", "/v1/models/./x", "/v1/models\\..\\files"])
func scopedPathMustBePlain(path: String) throws {
    let g = try gate { $0.pathPrefixes = ["/v1/models"] }
    guard case .refuse(403, _, _, _) = g.decide(req(g, path: path)) else { Issue.record("passed: \(path)"); return }
}

@Test func methodOverrideCannotWalkPastScope() throws {
    let g = try gate { $0.methods = ["get"] }
    let ph = g.placeholder(for: "OPENAI")!
    let viaHeader = Request(method: "GET", host: "api.openai.com", path: "/v1/models",
                            headers: [("Authorization", "Bearer \(ph)"), ("X-HTTP-Method-Override", "DELETE")], body: Data())
    guard case .refuse(403, _, _, _) = g.decide(viaHeader) else { Issue.record("header override"); return }
    guard case .refuse(403, _, _, _) = g.decide(req(g, path: "/v1/models?_method=DELETE")) else { Issue.record("query override"); return }
    if case .refuse = g.decide(req(g, path: "/v1/models/a.b/c-d?limit=2")) { Issue.record("plain request refused") }
    // Stand-in 7.4 step 7: on every request that carries a handle, a key with no scope too (it used to pass here).
    let open = try gate()
    guard case .refuse(403, _, "method-override", _) = open.decide(req(open, path: "/v1/models?_method=DELETE")) else { Issue.record("an override went through on a key with no scope"); return }
}

@Test func auditLineCannotBeForged() {
    let line = Audit.line(Date(timeIntervalSince1970: 0), "GET", "api.example.test", "/x\n2026-01-01T00:00:00Z GET evil key=X status=200 forwarded",
                          "K", 200, "forwarded\r")
    #expect(line.filter { $0 == "\n" }.count == 1 && line.hasSuffix("\n"))
    #expect(!line.contains("\r"))
}

@Test func intakeFailsClosed() throws {
    #expect(throws: (any Error).self) { try Gate(grants: Intake.parse("{\"name\":\"X\",\"value\":\"\(secret)\",\"hosts\":[]}")) }
    #expect(throws: (any Error).self) { try Intake.parse("not json") }
    #expect(throws: (any Error).self) { try Gate(grants: [Grant(name: "X", value: "short", hosts: ["a.com"])]) }
    #expect(throws: (any Error).self) { try Gate(grants: [Grant(name: "X", value: secret, hosts: ["évil.com"])]) }
}

@Test func responseScrubAndEnvFileHoldNoValue() throws {
    let g = try gate { $0.env = "OPENAI_API_KEY"; $0.baseEnv = "OPENAI_BASE_URL"; $0.basePath = "/v1" }
    let s = g.scrubber()
    var out = s.feed(Data("echo: \(secret) b64: \(Data(secret.utf8).base64EncodedString())".utf8))
    out.append(s.finish())
    let text = String(decoding: out, as: UTF8.self)
    #expect(!text.contains(secret))
    #expect(text.contains("[secret OPENAI]"))
    let env = g.envFile(port: 8899)
    #expect(!env.contains(secret))
    #expect(env.contains("OPENAI_BASE_URL=http://127.0.0.1:8899/api.openai.com/v1"))
}

@Test func positiveControlTheMatcherCanFail() throws {
    // Proves the refusal tests above are not vacuous: a gate that forwards everything would be caught.
    let g = try gate()
    let d = g.decide(req(g))
    #expect(d != .refuse(status: 403, reason: "x"))
    if case .forward(let h, _) = d { #expect(h["Authorization"]!.contains(secret)) }
}

@Test func hoursWindowsIncludingAcrossMidnight() throws {
    var cal = Calendar(identifier: .gregorian); cal.timeZone = TimeZone(identifier: "UTC")!
    func at(_ h: Int) -> Date { cal.date(from: DateComponents(year: 2026, month: 10, day: 28, hour: h, minute: 30))! }
    #expect(Gate.within(hours: "09-18", at: at(9), calendar: cal))
    #expect(Gate.within(hours: "09-18", at: at(17), calendar: cal))
    #expect(!Gate.within(hours: "09-18", at: at(18), calendar: cal))
    #expect(!Gate.within(hours: "09-18", at: at(3), calendar: cal))
    #expect(Gate.within(hours: "22-06", at: at(23), calendar: cal) && Gate.within(hours: "22-06", at: at(5), calendar: cal))
    #expect(!Gate.within(hours: "22-06", at: at(12), calendar: cal))
    for bad in ["9", "09-09", "25-03", "a-b", ""] { #expect(!Gate.within(hours: bad, at: at(12), calendar: cal), "\(bad)") }
}

@Test func outsideItsHoursTheKeyIsRefused() throws {
    let h = Calendar.current.component(.hour, from: Date())
    let open = try gate { $0.hours = String(format: "%02d-%02d", h, (h + 1) % 24) }
    if case .refuse = open.decide(req(open)) { Issue.record("refused inside its hours") }
    let shut = try gate { $0.hours = String(format: "%02d-%02d", (h + 1) % 24, (h + 2) % 24) }
    guard case .refuse(403, let why, _, _) = shut.decide(req(shut)) else { Issue.record("allowed outside its hours"); return }
    #expect(why.contains("local time"))
}

@Test func aQuotaCountsThisGateRun() throws {
    let g = try gate { $0.quota = 2 }
    if case .refuse = g.decide(req(g)) { Issue.record("1st") }
    if case .refuse = g.decide(req(g)) { Issue.record("2nd") }
    guard case .refuse(429, let why, _, _) = g.decide(req(g)) else { Issue.record("3rd allowed"); return }
    #expect(why.contains("2 requests for this gate run"))
    // A refused request (wrong host) does not use up the quota.
    let q = try gate { $0.quota = 1 }
    _ = q.decide(req(q, host: "evil.com"))
    if case .refuse = q.decide(req(q)) { Issue.record("quota spent by a refused request") }
}

@Test func aPrefixedPlaceholderPassesShapeChecksAndStillSwaps() throws {
    let g = try gate { $0.placeholderPrefix = "sk-proj-" }
    let ph = g.placeholder(for: "OPENAI")!
    #expect(ph.hasPrefix("sk-proj-sti1_OPENAI_"))
    let r = Request(method: "GET", host: "api.openai.com", path: "/v1/models", headers: [("Authorization", "Bearer \(ph)")], body: Data())
    guard case .forward(let h, _) = g.decide(r) else { Issue.record("refused"); return }
    #expect(h["Authorization"] == "Bearer \(secret)")
    // Without the prefix the header no longer has the expected shape.
    let bare = String(ph.dropFirst("sk-proj-".count))
    guard case .refuse = g.decide(Request(method: "GET", host: "api.openai.com", path: "/v1/models", headers: [("Authorization", "Bearer \(bare)")], body: Data())) else { Issue.record("bare accepted"); return }
    #expect(throws: (any Error).self) { try Gate(grants: [{ var x = Grant(name: "X", value: secret, hosts: ["a.com"]); x.placeholderPrefix = "bad prefix!"; return x }()]) }
}

/// 1.0.3: a prefix that ends in a letter or digit glues onto the handle, which is then not found (its pattern wants no
/// letter or digit before `sti1_`), so it would go upstream unswapped. Such a prefix is refused when the gate starts.
@Test func aPrefixThatGluesOntoTheHandleIsRefused() throws {
    for bad in ["abc", "sk-proj", "AKIA", "x1"] {
        // A prefix an older version took stops the gate, so the message says which key and what to run.
        let why = #expect(throws: GateError.self, "\(bad)") { try Gate(grants: [{ var x = Grant(name: "X", value: secret, hosts: ["a.com"]); x.placeholderPrefix = bad; return x }()]) }
        #expect(why.map { "\($0)".contains("hushporter rule X placeholder-prefix") } == true, "\(why.map { "\($0)" } ?? "none")")
    }
    for good in ["", "sk-ant-", "ghp_", "x-", "_"] {
        let g = try Gate(grants: [{ var x = Grant(name: "X", value: secret, hosts: ["a.com"]); x.placeholderPrefix = good; return x }()])
        let ph = g.placeholder(for: "X")!
        let r = Request(method: "GET", host: "a.com", path: "/", headers: [("Authorization", "Bearer \(ph)")], body: Data())
        guard case .forward(let h, _) = g.decide(r) else { Issue.record("\(good) refused"); continue }
        #expect(h["Authorization"] == "Bearer \(secret)", "\(good)")
    }
}

/// L8: placeholders draw every character evenly (rejection sampling); 24 random characters after the name.
@Test func placeholdersAreUniform() {
    var counts: [Character: Int] = [:]
    for _ in 0..<4000 { for ch in Gate.makePlaceholder("k").dropFirst("hp_k_".count) { counts[ch, default: 0] += 1 } }
    #expect(counts.count == 62)
    // 96,000 draws: 1548 each when even. byte % 62 gave the first 8 about 1875 and the rest 1500.
    let first8 = "ABCDEFGH".map { counts[$0] ?? 0 }.reduce(0, +) / 8
    #expect(first8 < 1610, "\(first8)")
    #expect(Gate.makePlaceholder("openai").count == "hp_openai_".count + 24)
    #expect(Gate.makePlaceholder("OPENAI").count == "sti1_OPENAI_".count + 30)
}
