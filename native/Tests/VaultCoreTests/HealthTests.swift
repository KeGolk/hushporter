import Foundation
import Testing
@testable import VaultCore

func login(_ id: String, _ uri: String, _ pw: String, user: String = "a@example.com", totp: Bool = false, changed: String? = nil) -> Login {
    Login(id: id, name: id, username: user, uris: [uri], password: pw, hasTOTP: totp, passwordChanged: changed.flatMap(Login.date))
}

@Test func registrableDomains() {
    #expect(Domain.registrable("https://www.accounts.example.co.uk/login") == "example.co.uk")
    #expect(Domain.registrable("http://login.dropbox.com") == "dropbox.com")
    #expect(Domain.registrable("dropbox.com") == "dropbox.com")
    #expect(Domain.registrable("http://192.168.1.1/admin") == nil)
    #expect(Domain.registrable("androidapp://com.example") == nil)
    #expect(Domain.isUnsecure("HTTP://old.example.org"))
    #expect(!Domain.isUnsecure("https://old.example.org"))
}

@Test func parsesBitwardenItems() {
    let json = """
    [{"id":"1","name":"Dropbox","type":1,"creationDate":"2020-01-02T03:04:05.000Z",
      "login":{"username":"a@example.com","password":"pw","totp":null,"uris":[{"match":null,"uri":"https://www.dropbox.com"}],"passwordRevisionDate":null}},
     {"id":"2","name":"Note","type":2,"secureNote":{"type":0}},
     {"id":"3","name":"Empty","login":{"username":"x","password":"","uris":[]}},
     {"id":"4","name":"GH","login":{"username":"me","password":"p2","totp":"otpauth://x","uris":[]},"passwordRevisionDate":null}]
    """
    let l = Login.parse(Data(json.utf8))
    #expect(l.map(\.id) == ["1", "4"])
    #expect(l[0].domain == "dropbox.com")
    #expect(l[0].passwordChanged != nil)
    #expect(l[1].hasTOTP)
}

@Test func pwnedCountReadsTheRange() {
    let h = Health.sha1("password")
    #expect(h == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")
    let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n"
    #expect(Health.pwnedCount(range: body, hash: h) == 9_659_365)
    #expect(Health.pwnedCount(range: body, hash: Health.sha1("not in this range")) == 0)
}

@Test func reuseCountsSitesNotItems() {
    let shared = Datasets.parseShared(Data(#"[{"shared":["google.com","youtube.com"]},{"from":["a2hosting.com"],"to":["hosting.com"]}]"#.utf8))
    let logins = [
        login("g", "https://accounts.google.com", "same"), login("y", "https://youtube.com", "same"),
        login("d", "https://dropbox.com", "dup"), login("d2", "https://www.dropbox.com", "dup"), login("l", "https://linkedin.com", "dup"),
        login("u", "https://unique.example", "only-once"),
    ]
    let r = Health.reused(logins, shared: shared)
    #expect(r["g"] == nil && r["y"] == nil)              // one login shared by Google and YouTube
    #expect(r["d"] == 1 && r["d2"] == 1 && r["l"] == 1)  // two sites, not three items
    #expect(r["u"] == nil)
    #expect(shared["hosting.com"] == shared["a2hosting.com"])
}

@Test func datasetsParseTheRealShapes() {
    let tfa = Datasets.parseTwoFactor(Data(#"[["Dropbox",{"domain":"dropbox.com","tfa":["totp","u2f"],"documentation":"https://help.dropbox.com/2fa"}],["NoTFA",{"domain":"x.example"}]]"#.utf8))
    #expect(tfa["dropbox.com"]?.methods == ["totp", "u2f"])
    #expect(tfa["x.example"] == nil)
    let del = Datasets.parseDeletion(Data(#"[{"name":"E","url":"https://doc.e.foundation/x","difficulty":"easy","domains":["murena.io"]},{"name":"Adobe","url":"https://account.adobe.com/privacy","difficulty":"easy"}]"#.utf8))
    #expect(del["murena.io"]?.difficulty == "easy")
    #expect(del["e.foundation"] == nil)                   // the help page's own domain is not the service
    #expect(del["adobe.com"] != nil)
    var d = Datasets()
    d.changePassword = Datasets.parseChangePassword(Data(#"{"dropbox.com":"https://www.dropbox.com/account/security"}"#.utf8))
    #expect(d.changeURL("dropbox.com") == "https://www.dropbox.com/account/security")
    #expect(d.changeURL("linkedin.com") == "https://linkedin.com/.well-known/change-password")
    let b = Datasets.parseBreaches(Data(#"[{"Name":"LinkedIn","Title":"LinkedIn","Domain":"linkedin.com"},{"Name":"Combo","Title":"Combo","Domain":""}]"#.utf8))
    #expect(b["LinkedIn"] == "linkedin.com" && b["Combo"] == nil)
}

@Test func evaluateFlagsAndOrdersFindings() {
    var d = Datasets()
    d.twoFactor = ["linkedin.com": .init(methods: ["totp", "sms"], guide: nil), "github.com": .init(methods: ["totp"], guide: nil)]
    d.breachDomain = ["LinkedIn": "linkedin.com"]
    let logins = [
        login("li", "https://www.linkedin.com", "old", changed: "2011-01-01T00:00:00.000Z"),
        login("gh", "https://github.com", "Str0ng-and-long-pass", totp: true),
        login("fo", "http://oldforum.example", "dup"), login("db", "https://dropbox.com", "dup"),
        login("li2", "https://linkedin.com", "newer", user: "b@example.com", changed: "2020-01-01T00:00:00.000Z"),
    ]
    let breaches = [Breach(email: "a@example.com", name: "LinkedIn", date: Login.date("2012-05-05T00:00:00Z"), passwords: true),
                    Breach(email: "b@example.com", name: "LinkedIn", date: Login.date("2012-05-05T00:00:00Z"), passwords: true)]
    let r = Health.evaluate(logins, data: d, breaches: breaches, exposed: ["db": 1204], strength: ["li": 0, "gh": 4, "fo": 1, "db": 1, "li2": 3],
                            source: "test", skipped: [])
    let by = Dictionary(uniqueKeysWithValues: r.findings.map { ($0.id, $0) })
    #expect(r.findings.first?.id == "db")                         // exposed first
    #expect(Set(by["li"]!.reports) == [.weak, .twoFactor, .breach])
    #expect(by["li2"]?.reports == [.twoFactor])                   // changed after the breach, strong enough
    #expect(by["gh"] == nil)                                      // has a code, strong, unique
    #expect(Set(by["fo"]!.reports) == [.reused, .weak, .unsecure])
    #expect(by["fo"]?.unsecureURI == "http://oldforum.example")
    #expect(by["li"]?.changeURL == "https://linkedin.com/.well-known/change-password")
    #expect(r.counts["exposed"] == 1 && r.counts["reused"] == 2 && r.counts["twoFactor"] == 2 && r.counts["breachedAddresses"] == 2)
}

@Test func policyFrom02StillDecodes() throws {
    let old = #"{"keys":{"CF":{"mode":"automatic","programs":[],"hosts":[],"source":{"keychain":{}},"note":"","added":"2026-10-20T10:00:00Z"}},"settings":{"unlockHours":8,"touchIDForSudo":true}}"#
    let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601
    let p = try d.decode(Policy.self, from: Data(old.utf8))
    #expect(p.keys["CF"] != nil)
    #expect(p.settings.source == nil && p.settings.passwordSource == "bitwarden")
}

@Test func backupRoundTripsAndRefusesAWrongPassphrase() throws {
    var p = Policy(); var r = KeyRule(mode: .ask); r.added = Date(timeIntervalSince1970: 1_790_000_000); p.keys["CF"] = r
    let c = Sealing.Contents(keys: ["CF": "planted-value-123"], policy: p)
    let sealed = try Sealing.seal(c, passphrase: "correct horse battery")
    #expect(!String(decoding: sealed, as: UTF8.self).contains("planted-value-123"))
    #expect(try Sealing.open(sealed, passphrase: "correct horse battery") == c)
    #expect(throws: (any Error).self) { try Sealing.open(sealed, passphrase: "wrong horse battery") }
}

@Test func legacyStateMergesWithoutOverwriting() throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent("hp-move-\(UUID().uuidString)")
    let old = root.appendingPathComponent("askpass"), new = root.appendingPathComponent("hushporter")
    try fm.createDirectory(at: old.appendingPathComponent("accounts"), withIntermediateDirectories: true)
    try fm.createDirectory(at: old.appendingPathComponent("data"), withIntermediateDirectories: true)
    try Data("old log".utf8).write(to: old.appendingPathComponent("audit.jsonl"))
    try fm.createDirectory(at: new.appendingPathComponent("data"), withIntermediateDirectories: true)
    Audit.moveLegacy(from: old, to: new)
    #expect(fm.fileExists(atPath: new.appendingPathComponent("accounts").path))
    #expect(try String(contentsOf: new.appendingPathComponent("audit.jsonl"), encoding: .utf8) == "old log")
    #expect(fm.fileExists(atPath: old.appendingPathComponent("data").path))   // same name here already: left in place
    try? fm.removeItem(at: root)
}

@Test func brokerEnvDropsSteeringVariables() {
    let caller = ["HTTPS_PROXY": "http://evil:8080", "DYLD_INSERT_LIBRARIES": "/tmp/x.dylib", "NODE_OPTIONS": "--require /tmp/x.js",
                  "OPENAI_BASE_URL": "https://evil", "GIT_CONFIG_KEY_0": "http.proxy", "https_proxy": "http://evil",
                  "HOME": "/Users/someone", "LANG": "en_US.UTF-8", "TERM": "xterm", "TMPDIR": "/tmp/", "PATH": "/tmp/evil:/usr/bin"]
    var (env, stripped) = SafeEnv.clean(caller, dirs: ["/opt/homebrew/bin", "/opt/homebrew/lib/node_modules/x/bin"])
    env["X_ENDPOINT"] = "key"   // the broker adds keys after the strip: a key with a steering-shaped name still arrives
    for k in ["HTTPS_PROXY", "https_proxy", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "OPENAI_BASE_URL", "GIT_CONFIG_KEY_0"] { #expect(env[k] == nil) }
    for k in ["HOME", "LANG", "TERM", "TMPDIR", "X_ENDPOINT"] { #expect(env[k] != nil) }
    #expect(env["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/opt/homebrew/lib/node_modules/x/bin")
    #expect(stripped.count == 6)
    // An allow list lets a real need through, never code loaders.
    let allowed = SafeEnv.clean(caller, dirs: [], allow: ["OPENAI_BASE_URL", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS"]).env
    #expect(allowed["OPENAI_BASE_URL"] == "https://evil" && allowed["DYLD_INSERT_LIBRARIES"] == nil && allowed["NODE_OPTIONS"] == nil)
    // Positive control: the unfiltered environment does carry the proxy, so this test can fail.
    #expect(caller["HTTPS_PROXY"] != nil && SafeEnv.isSteering("HTTPS_PROXY") && !SafeEnv.isSteering("HOME"))
}

/// L9: a backup's rounds come from its unauthenticated header: too few is refused, too many is refused (2^33 crashed).
@Test(arguments: [1000, 599_999, 10_000_001, 8_589_934_592, -1])
func backupWithOddRoundsIsRefused(rounds: Int) throws {
    let sealed = try Sealing.seal(.init(keys: ["K": "fixture-value-1234"], policy: Policy()), passphrase: "pw")
    var j = try JSONSerialization.jsonObject(with: sealed) as! [String: Any]
    j["rounds"] = rounds
    let bad = try JSONSerialization.data(withJSONObject: j)
    #expect(throws: Sealing.Refused.self) { try Sealing.open(bad, passphrase: "pw") }
}
