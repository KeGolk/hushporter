import Darwin
import Foundation
import Testing
@testable import VaultCore

// The Find core: the catalog, the rules, the parsers, the fingerprint rules, and the walker on hostile files. Every value
// is made at run time from random characters; nothing here is a real key, and no assertion message holds one.

private func random(_ n: Int, _ alphabet: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") -> String {
    let a = Array(alphabet)
    return String((0..<n).map { _ in a[Int.random(in: 0..<a.count)] })
}
private func ghToken() -> String { "gh" + "p_" + random(36) }
private func bytes(_ s: String) -> Data { Data(s.utf8) }

private func detect(_ path: String, _ text: String, key: Data? = nil) -> [SecretFinding] { Finder.detect(path: path, data: bytes(text), key: key) }

/// The text a finding's range holds in `text`.
private func slice(_ f: SecretFinding, _ text: String) -> String { String(decoding: Array(text.utf8)[f.start..<f.end], as: UTF8.self) }

// MARK: catalog

@Test func catalogMatchesTheShapesAndNamesTable() {
    let cat = FindCatalog.shared
    #expect(cat.providers.map(\.kind) == Shapes.table.map(\.name), "providers.json lists the Shapes.table kinds in order")
    #expect(cat.sources.count > 50 && cat.homeWalk.id == "home-walk")
    #expect(cat.rules.minLength == KeyShape.minLength)
    for p in cat.providers { #expect(KeyName.isValid(p.name), "\(p.kind)") ; for v in p.variants ?? [] { #expect(KeyName.isValid(v.name), "\(v.prefix)") } }
    for s in cat.sources { for f in s.secretFields { if let n = f.name { #expect(KeyName.isValid(n), "\(s.id)") } } }
    // Every parser the walker reads has a case in the finder.
    #expect(FindWalker.readable.isSubset(of: Set(cat.sources.map(\.parser)).union(["pem"])))
}

@Test func sourcesAreFoundByPlaceAndTheLastMatchWins() {
    let cat = FindCatalog.shared
    #expect(cat.source(forPath: ".aws/credentials").id == "aws-credentials")
    #expect(cat.source(forPath: ".ssh/id_ed25519").id == "ssh-keys")
    #expect(cat.source(forPath: ".secrets/openai.env").id == "hushporter-secrets")
    #expect(cat.source(forPath: ".config/fish/conf.d/a.fish").id == "fish-config")
    #expect(cat.source(forPath: "Projects/x/.env").id == "home-walk")
    #expect(cat.source(forPath: ".secrets/deep/er.env").id == "home-walk", "a star stops at a slash")
    #expect(FindCatalog.fieldMatches("*:_authToken", ["//registry.npmjs.org/:_authToken"]))
    #expect(FindCatalog.fieldMatches("auths.*.auth", ["auths", "ghcr.io", "auth"]))
    #expect(!FindCatalog.fieldMatches("auths.*.auth", ["auths", "auth"]))
}

// MARK: rules

@Test func nameRuleKeepsAgentDoctorsAnswersAndAddsOnlyItsOwnExclusions() {
    let cat = FindCatalog.shared
    let names = ["OPENAI_API_KEY", "GH_TOKEN", "GITHUB_PERSONAL_ACCESS_TOKEN", "Authorization", "DB_PASSWORD", "X-API-KEY", "SLACK_BOT_TOKEN", "ACCESSTOKEN",
                 "PGPASSWORD", "CLIENTSECRET", "PATH", "NODE_REPL_TRUSTED_CODE_PATHS", "STRIPE_ACCOUNT_ID", "OPENAI_BASE_URL", "KEY_FILE", "LOG_LEVEL",
                 "PATTERN", "KEYBOARD", "SECRETARY", "PASSWORD_FILE"]
    for n in names { #expect(cat.secretName(n) == AgentDoctor.secretName(n), "\(n)") }
    // What the scanner adds: camelCase, and last parts that are never secrets.
    #expect(cat.secretName("apiToken") && cat.secretName("clientSecret"))
    #expect(!cat.secretName("SECRET_ENDPOINT") && !cat.secretName("TOKEN_TTL") && !cat.secretName("API_KEY_PREFIX"))
    #expect(cat.isPasswordName("DB_PASSWORD") && cat.isPasswordName("PGPASSWORD") && !cat.isPasswordName("API_TOKEN"))
}

@Test func referencesPlaceholdersAndMarksAreNotValues() {
    let cat = FindCatalog.shared
    let handle = "sti1_GITHUB_TOKEN_" + random(30)
    let hp = "hp_GITHUB_TOKEN_" + random(24)
    for v in ["${GITHUB_TOKEN}", "$GITHUB_TOKEN", "${env:GITHUB_TOKEN}", "op://vault/item/field", "keychain:service", "bw://item", handle, hp,
              "[secret OPENAI_API_KEY]", "[secret shape: github token]", "[credential]", "sk-proj-" + handle, "{{ secrets.TOKEN }}", "<your token>"] {
        #expect(cat.isReference(v) || cat.isExample(v), "\(v.prefix(6))")
    }
    #expect(!cat.isReference(ghToken()))
    for text in ["TOKEN_A=${GITHUB_TOKEN}", "TOKEN_B=\(handle)", "TOKEN_C=[secret NAME]", "TOKEN_D=op://vault/item/field", "TOKEN_E=keychain:svc-name",
                 "TOKEN_F=sk-proj-\(handle)", "TOKEN_G=$(pass show x/y)"] {
        #expect(detect(".zshrc", text + "\n").isEmpty, "\(text.prefix(8))")
    }
}

@Test func namesWithoutSecretsGiveNothing() {
    let text = "PATH=/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin:/Users/someone/.cargo/bin\nTRUSTED_CODE_PATHS=/Users/someone/code/one:/Users/someone/code/two\n"
        + "OPENAI_BASE_URL=https://api.example.test/v1/chat/completions?x=1\nSTRIPE_ACCOUNT_ID=acct_" + random(24) + "\nDEBUG_KEY_FILE=" + random(30) + "\n"
    #expect(detect("Projects/a/.env", text).isEmpty)
}

@Test func nameLayerAcceptsShortPasswordsButNotShortTokens() {
    let eight = random(8), twenty = random(24)
    let r = detect("Projects/a/.env", "DB_PASSWORD=\(eight)\nAPI_TOKEN=\(eight)\nOTHER_TOKEN=\(twenty)\nLOW_TOKEN=\(String(repeating: "a", count: 30))\n")
    #expect(r.map(\.name) == ["DB_PASSWORD", "OTHER_TOKEN"])
    #expect(r.allSatisfy { $0.confidence == .name && !$0.offered })
    #expect(r[0].kind == "password" && r[1].kind == "secret by name")
}

@Test func notSecretValuesApplyToTheNameLayerOnly() {
    let r = detect("Projects/a/.env", "A_PASSWORD=true\nB_PASSWORD=12345678\nC_PASSWORD=https://host.test/path\nD_PASSWORD=/var/run/secret.sock\nE_TOKEN_ID=" + UUID().uuidString + "\n")
    #expect(r.isEmpty)
    // A structured field is a secret whatever it looks like.
    let n = detect(".npmrc", "//registry.npmjs.org/:_authToken=12345678\n")
    #expect(n.count == 1 && n[0].confidence == .structured && n[0].name == "NPM_TOKEN")
}

@Test func testKeysAndShortLivedTokensAreListedNotOffered() {
    let live = "sk_" + "live_" + random(24), test = "sk_" + "test_" + random(24)
    let r = detect(".zshrc", "export STRIPE_KEY=\(live)\nexport STRIPE_TEST=\(test)\nexport GOOGLE=ya29.\(random(60))\n")
    #expect(r.count == 3)
    let stripe = r.filter { $0.kind == "stripe key" }
    #expect(stripe.map(\.status).sorted { $0.rawValue < $1.rawValue } == [.new, .testKey])
    #expect(stripe.first { $0.status == .testKey }?.offered == false && stripe.first { $0.status == .new }?.offered == true)
    #expect(r.first { $0.kind == "google oauth token" }?.status == .shortLived)
}

@Test func theRangeSlicesBackToTheValueInEveryTextFormat() {
    let v = ghToken(), pw = random(14)
    let cases: [(path: String, text: String, expect: String)] = [
        (".zshrc", "export GITHUB_TOKEN=\"\(v)\" # work\n", v),
        (".zshrc", "# comment\nexport GITHUB_TOKEN='\(v)'\n", v),
        (".config/fish/config.fish", "set -gx GITHUB_TOKEN \(v)\n", v),
        (".secrets/a.env", "A=1\nGITHUB_TOKEN = \(v)\r\nB=2\r\n", v),
        (".aws/credentials", "[work]\naws_secret_access_key = \(random(40, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"))\n", ""),
        (".netrc", "machine example.test login me password \(pw)\n", pw),
        (".npmrc", "//registry.npmjs.org/:_authToken=\(v)\n", v),
        (".claude/settings.json", "{\"env\":{\"GITHUB_TOKEN\":\"\(v)\"}}", v),
        (".codex/config.toml", "[mcp_servers.x]\nenv = { GITHUB_TOKEN = \"\(v)\" }\n", v),
        (".cargo/credentials.toml", "[registry]\ntoken = \"\(v)\"\n", v),
        (".yarnrc.yml", "npmAuthToken: \(v)\n", v),
        (".m2/settings.xml", "<settings>\n <servers>\n  <server>\n   <password>\(pw)</password>\n  </server>\n </servers>\n</settings>\n", pw),
        (".git-credentials", "https://me:\(pw)@git.example.test\n", pw),
    ]
    for c in cases {
        let r = detect(c.path, c.text)
        #expect(r.count == 1, "\(c.path): \(r.count) findings")
        guard let f = r.first, !c.expect.isEmpty else { continue }
        #expect(slice(f, c.text) == c.expect, "\(c.path): the range does not give the value back")
    }
}

@Test func linesAndKindsAreRight() {
    let v = ghToken()
    let text = "# one\n\nexport A=1\nGITHUB_TOKEN=\(v)\n"
    let r = detect("Projects/a/.env", text)
    #expect(r.count == 1 && r[0].line == 4 && r[0].kind == "github token" && r[0].provider == "GitHub" && r[0].name == "GITHUB_TOKEN")
    #expect(r[0].confidence == .shape && r[0].status == .new)
}

@Test func aSecretInsideAStructuredFieldTakesTheShapeKindAndStructuredConfidence() {
    let v = ghToken()
    let r = detect(".claude/settings.json", "{\"env\":{\"WORK_TOKEN\":\"\(v)\",\"OTHER_TOKEN\":\"${OTHER}\",\"LOG_LEVEL\":\"debug\"}}")
    #expect(r.count == 1 && r[0].kind == "github token" && r[0].confidence == .structured && r[0].name == "WORK_TOKEN")
}

@Test func aPasswordInAUrlIsTheSecretNotTheUrl() {
    let pw = random(18)
    let text = "[global]\nindex-url = https://me:\(pw)@pypi.example.test/simple\nextra = https://pypi.example.test/simple\n"
    let r = detect(".config/pip/pip.conf", text)
    #expect(r.count == 1 && r[0].kind == "password in URL" && slice(r[0], text) == pw)
}

@Test func privateKeysAreFoundAndEncryptedOnesAreProtected() {
    let begin = String(repeating: "-", count: 5) + "BEGIN "
    let end = String(repeating: "-", count: 5) + "END "
    func block(_ label: String, body: String? = nil) -> String {
        begin + label + String(repeating: "-", count: 5) + "\n" + (body ?? Data((0..<300).map { _ in UInt8.random(in: 0...255) }).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])) + "\n" + end + label + String(repeating: "-", count: 5) + "\n"
    }
    let plain = block("PRIVATE KEY"), enc = block("ENCRYPTED PRIVATE KEY")
    let a = detect(".ssh/id_a", plain), b = detect(".ssh/id_b", enc)
    #expect(a.count == 1 && a[0].status == .new && a[0].name == "SSH_KEY_ID_A" && a[0].kind == "private key")
    #expect(b.count == 1 && b[0].status == .protected)
    // A public key next to them is not a secret.
    #expect(detect(".ssh/id_a.pub", "ssh-ed25519 \(random(68)) me@host\n").isEmpty)
}

@Test func decoysAreSkippedSilently() {
    let planted = ghToken(), real = ghToken()
    let text = "A_TOKEN=\(planted)\nB_TOKEN=\(real)\n"
    let r = Finder.detect(path: "Projects/a/.env", data: bytes(text), decoys: [Honey.hash(planted)])
    #expect(r.count == 1 && slice(r[0], text) == real)
    #expect(Finder.detect(path: "Projects/a/.env", data: bytes(text)).count == 2)
}

@Test func suggestedNamesFollowTheVariableOrTheProvider() {
    let v = ghToken(), k = "sk-" + "ant-api03-" + random(80, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
    let r = detect(".zshrc", "export X=\(v)\nexport MY_CLAUDE_KEY=\(k)\nexport SOMETHING=\(k)\n")
    #expect(r.map(\.name) == ["GITHUB_TOKEN", "MY_CLAUDE_KEY", "ANTHROPIC_API_KEY"])
    #expect(r.map(\.provider) == ["GitHub", "Anthropic", "Anthropic"])
    // The parent key in front when the name alone is generic.
    let s = detect("Projects/a/config.yaml", "stripe:\n  secret_key: \(random(30))\n")
    #expect(s.map(\.name) == ["STRIPE_SECRET_KEY"])
}

// MARK: fingerprints and groups (spec rule 7, lesson L5)

@Test func fingerprintsAreKeyedAndStable() {
    let v = ghToken()
    let text = "GITHUB_TOKEN=\(v)\n"
    let k1 = Data(repeating: 1, count: 32), k2 = Data(repeating: 2, count: 32)
    let a = detect("Projects/a/.env", text, key: k1), b = detect("Projects/b/.env", text, key: k1), c = detect("Projects/a/.env", text, key: k2)
    #expect(a[0].fingerprint != nil && a[0].fingerprint == b[0].fingerprint, "the same value under one key")
    #expect(a[0].fingerprint != c[0].fingerprint, "another install's key gives another fingerprint")
    #expect(a[0].id != b[0].id && a[0].id != nil, "ids differ by place")
    #expect(a[0].shortFingerprint?.count == 8 && !a[0].fingerprint!.contains(v))
    #expect(detect("Projects/a/.env", text)[0].fingerprint == nil, "no key, no fingerprint")
}

@Test func aGuessableValueIsNeverGroupedOrFingerprinted() {
    let key = Data(repeating: 9, count: 32)
    let short = random(9), long = ghToken()
    let one = detect("Projects/a/.env", "DB_PASSWORD=\(short)\nGITHUB_TOKEN=\(long)\n", key: key)
    let two = detect("Projects/b/.env", "DB_PASSWORD=\(short)\nGITHUB_TOKEN=\(long)\n", key: key)
    let pw = (one + two).filter { $0.name == "DB_PASSWORD" }
    #expect(pw.count == 2 && pw.allSatisfy { $0.fingerprint == nil && $0.id != nil })
    let groups = FindGroup.group(one + two)
    #expect(groups.count == 3, "the token in two places is one row; each short password is its own")
    #expect(groups.first { $0.name == "GITHUB_TOKEN" }?.places == 2)
    #expect(groups.filter { $0.name == "DB_PASSWORD" }.allSatisfy { $0.places == 1 && $0.fingerprint == nil })
}

// MARK: hostile input

@Test func hostileTextDoesNotBreakTheFinder() {
    let v = ghToken()
    // deep JSON, a long run of brackets, invalid UTF-8, NULs in the middle, a lone quote
    let deep = String(repeating: "[", count: 100_000)
    #expect(detect(".claude/settings.json", deep).isEmpty)
    #expect(detect(".claude/settings.json", String(repeating: "{\"a\":", count: 500)).isEmpty)
    var bad = bytes("A=1\nGITHUB_TOKEN=\(v)\n")
    bad.insert(contentsOf: [0xFF, 0xFE, 0xC0, 0x80], at: 2)
    #expect(Finder.detect(path: "Projects/a/.env", data: bad).count == 1)
    #expect(detect(".claude/settings.json", "{\"env\":{\"GITHUB_TOKEN\":\"\(v)").count == 1, "a cut-off JSON string still holds a token the shape layer sees")
    #expect(detect(".zshrc", "'").isEmpty && detect(".zshrc", "").isEmpty && detect(".aws/credentials", "[").isEmpty)
    #expect(detect(".yarnrc.yml", "npmAuthToken: |\n  \(v)\n- - - :\n").count == 1, "a block scalar gives no span, the shape layer still finds the token")
    // a line over the limit is left to nobody, the line after it still is read
    let long = "X=" + String(repeating: "a", count: Finder.maxLine + 10)
    let r = detect("Projects/a/.env", long + "\nGITHUB_TOKEN=\(v)\n")
    #expect(r.count == 1 && r[0].line == 2)
    // the shape layer skips that line too
    #expect(detect("Projects/a/notes.txt", "x " + v + String(repeating: " ", count: Finder.maxLine) + "\n").isEmpty)
}

@Test func theLinearKeyBlockScanAgreesWithTheShapePattern() {
    let d = String(repeating: "-", count: 5)
    func b(_ l: String) -> String { d + "BEGIN " + l + d }
    func e(_ l: String) -> String { d + "END " + l + d }
    let cases = [
        b("PRIVATE KEY") + "\nAAAA\n" + e("PRIVATE KEY"),
        "x " + b("RSA PRIVATE KEY") + "\nAAAA\n" + e("RSA PRIVATE KEY") + " y " + b("EC PRIVATE KEY") + "\nB\n" + e("EC PRIVATE KEY") + "\n",
        b("OPENSSH PRIVATE KEY") + "\n" + e("OPENSSH PRIVATE KEY"),
        b("PRIVATE KEY BLOCK") + "\nQ\n" + e("PRIVATE KEY BLOCK"),
        b("PRIVATE KEY") + "\nno end here\n",
        e("PRIVATE KEY") + "\n" + b("PRIVATE KEY") + "\nstill no end\n",
        b("PRIVATE KEY") + "\n" + b("PRIVATE KEY") + "\nA\n" + e("PRIVATE KEY") + "\n",
        b("CERTIFICATE") + "\nAAAA\n" + e("CERTIFICATE"),
        b("private key") + "\nAAAA\n" + e("private key"),
        "-" + b("PRIVATE KEY") + "\nAAAA\n" + e("PRIVATE KEY"),
        b("ENCRYPTED PRIVATE KEY") + "\nAAAA\n" + e("PRIVATE KEY") + e("PRIVATE KEY"),
        b("PRIVATE KEY") + "\nAAAA\n" + e("CERTIFICATE") + "\n" + e("PRIVATE KEY"),
        "",
    ]
    for (n, text) in cases.enumerated() {
        let str = String(data: Data(text.utf8), encoding: .isoLatin1)!
        let want = Shapes.compiled[0].1.matches(in: str, range: NSRange(location: 0, length: str.utf16.count)).map { [$0.range.location, $0.range.location + $0.range.length] }
        let got = Finder.privateKeyBlocks(Array(text.utf8)).map { [$0.0, $0.1] }
        #expect(got == want, "case \(n)")
    }
}

@Test func manyKeyBlockStartsWithNoEndDoNotStallTheFinder() {
    let dashes = String(repeating: "-", count: 5)
    let begin = dashes + "BEGIN PRIVATE KEY" + dashes + "\n"
    let text = String(repeating: begin, count: Finder.maxFile / begin.utf8.count)
    let started = Date()
    let done = within(40) { Finder.detect(path: "Projects/a/notes.txt", data: Data(text.utf8)).count }
    #expect(done == 0, "no finding, and an answer in time")
    #expect(Date().timeIntervalSince(started) < 20, "took \(Date().timeIntervalSince(started)) s")
}

@Test func longRunsOfTokenCharactersDoNotStallTheFinder() {
    // 32 lines of 63 KB: "eyJ" over and over is a JWT start at every third byte, each with a run to the end of the line.
    let line = String(repeating: "eyJ", count: 21_000) + "\n"
    let text = String(repeating: line, count: Finder.maxFile / line.utf8.count)
    let started = Date()
    let done = within(60) { Finder.detect(path: "Projects/a/notes.txt", data: Data(text.utf8)).count }
    #expect(done == 0, "no finding, and an answer in time")
    #expect(Date().timeIntervalSince(started) < 30, "took \(Date().timeIntervalSince(started)) s")
}

@Test func theHelperRequestRefusesAnOversizedBatchAndLeavesBinaryAndLargeFilesOut() throws {
    let many = (0..<(FindCore.maxBatchFiles + 1)).map { FindFileWire(id: $0, path: "a", bytes: Data("x".utf8)) }
    #expect(throws: ImportError.self) { try FindCore.run(files: many, key: nil) }
    let v = ghToken()
    let files = [FindFileWire(id: 1, path: "Projects/a/.env", bytes: bytes("GITHUB_TOKEN=\(v)\n")),
                 FindFileWire(id: 2, path: "Projects/b/.env", bytes: bytes("\0GITHUB_TOKEN=\(v)\n")),
                 FindFileWire(id: 3, path: "Projects/c/.env", bytes: Data(count: Finder.maxFile + 1)),
                 FindFileWire(id: 4, path: "Projects/d/.env", bytes: bytes("nothing\n"))]
    let r = try FindCore.run(files: files, key: nil)
    #expect(r.map(\.id) == [1, 2, 3])
    #expect(r[0].findings.count == 1 && r[1].skipped == .binary && r[2].skipped == .tooLarge)
}

@Test func theHelperAnswersFindRequestsAndRefusesAnOversizedBatch() throws {
    guard let helper = findHelperURL else { Issue.record("build the helper first: swift build"); return }
    let v = ghToken()
    let reply = try ImportHelper.run(.find(files: [FindFileWire(id: 7, path: "Projects/a/.env", bytes: bytes("GITHUB_TOKEN=\(v)\n"))], key: findTestKey, decoys: []), helper: helper)
    guard case .found(let results) = reply else { Issue.record("no found reply"); return }
    #expect(results.count == 1 && results[0].id == 7 && results[0].findings.first?.name == "GITHUB_TOKEN" && results[0].findings.first?.fingerprint != nil)
    let many = (0..<(FindCore.maxBatchFiles + 1)).map { FindFileWire(id: $0, path: "a", bytes: Data("x".utf8)) }
    #expect(throws: ImportError.self) { try ImportHelper.run(.find(files: many, key: nil, decoys: []), helper: helper) }
}

// MARK: the walker

private func tempHome() throws -> URL {
    let d = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("hp-find-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    return d
}

private func write(_ home: URL, _ rel: String, _ text: String) throws {
    let u = home.appendingPathComponent(rel)
    try FileManager.default.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true)
    try bytes(text).write(to: u)
}

private func scan(_ home: URL, _ scope: FindScope = .everything, budget: FindBudget? = nil) throws -> FindScan.Result {
    try FindScan.run(home: home.path, scope: scope, budget: budget, key: findTestKey) { try FindCore.run(files: $0, key: findTestKey) }
}

/// Runs `body` on another thread and fails the test if it has not finished in `seconds`: a FIFO must never hold a scan.
private func within<T: Sendable>(_ seconds: Double, _ body: @escaping @Sendable () throws -> T) -> T? {
    let box = Box<T>()
    let done = DispatchSemaphore(value: 0)
    Thread.detachNewThread { box.value = try? body(); done.signal() }
    return done.wait(timeout: .now() + seconds) == .success ? box.value : nil
}
private final class Box<T>: @unchecked Sendable { var value: T? }

@Test func theWalkerNeverFollowsSymlinksOrBlocksOnAPipe() throws {
    let home = try tempHome(), outside = try tempHome()
    defer { try? FileManager.default.removeItem(at: home); try? FileManager.default.removeItem(at: outside) }
    let v = ghToken(), w = ghToken()
    try write(home, "Projects/real/.env", "GITHUB_TOKEN=\(v)\n")
    try write(outside, "secret/.env", "OTHER_TOKEN=\(w)\n")
    try write(outside, "file.env", "THIRD_TOKEN=\(ghToken())\n")
    let fm = FileManager.default
    // a symlink to a folder outside, a symlink to a file, a loop, a link to the home folder itself
    try fm.createSymbolicLink(atPath: home.appendingPathComponent("Projects/out").path, withDestinationPath: outside.path)
    try fm.createSymbolicLink(atPath: home.appendingPathComponent("Projects/real/link.env").path, withDestinationPath: outside.appendingPathComponent("file.env").path)
    try fm.createSymbolicLink(atPath: home.appendingPathComponent("Projects/loop1").path, withDestinationPath: home.appendingPathComponent("Projects/loop2").path)
    try fm.createSymbolicLink(atPath: home.appendingPathComponent("Projects/loop2").path, withDestinationPath: home.appendingPathComponent("Projects/loop1").path)
    try fm.createSymbolicLink(atPath: home.appendingPathComponent("Projects/home").path, withDestinationPath: home.path)
    // a symlinked known place
    try fm.createDirectory(at: outside.appendingPathComponent("aws"), withIntermediateDirectories: true)
    try write(outside, "aws/credentials", "[default]\naws_secret_access_key = \(random(40))\n")
    try fm.createSymbolicLink(atPath: home.appendingPathComponent(".aws").path, withDestinationPath: outside.appendingPathComponent("aws").path)
    // a FIFO named like a dotenv file
    #expect(mkfifo(home.appendingPathComponent("Projects/real/pipe.env").path, 0o600) == 0)
    let homePath = home.path
    let r = within(30) { try scan(URL(fileURLWithPath: homePath)) }
    guard let r else { Issue.record("the scan did not finish: a pipe held it"); return }
    #expect(r.findings.map(\.path) == ["Projects/real/.env"])
    #expect(r.stats.skipped >= 4, "symlinks and the pipe are counted, never opened: \(r.stats.skipped)")
}

@Test func theWalkerSkipsDevicesBigFilesBinariesAndSparseFiles() throws {
    let home = try tempHome()
    defer { try? FileManager.default.removeItem(at: home) }
    let v = ghToken()
    try write(home, "a/.env", "GITHUB_TOKEN=\(v)\n")
    // a 10 GB sparse file: skipped by size, never read
    let sparse = home.appendingPathComponent("a/huge.env").path
    let fd = open(sparse, O_WRONLY | O_CREAT, 0o600)
    #expect(fd >= 0 && ftruncate(fd, 10 << 30) == 0)
    close(fd)
    // a 5 MB single line, and a binary file that holds a token
    try write(home, "a/line.txt", String(repeating: "x", count: 5 << 20))
    try bytes("\0\u{1}\u{2}GITHUB_TOKEN=\(ghToken())\n").write(to: home.appendingPathComponent("a/blob.dat"))
    try bytes("PNG GITHUB_TOKEN=\(ghToken())").write(to: home.appendingPathComponent("a/pic.png"))
    let r = try scan(home)
    #expect(r.findings.map(\.path) == ["a/.env"])
    #expect(r.stats.tooLarge == 2 && r.stats.binary == 1, "tooLarge \(r.stats.tooLarge), binary \(r.stats.binary)")
    // a device file is skipped and the scan ends
    let dev = try scan(home, .folders(["/dev/null"]))
    #expect(dev.findings.isEmpty && dev.stats.skipped == 1 && dev.stats.files == 0)
}

@Test func theWalkerSkipsTheFoldersTheSpecNamesAndReadsGitConfig() throws {
    let home = try tempHome()
    defer { try? FileManager.default.removeItem(at: home) }
    for dir in ["node_modules/x", ".build/x", "DerivedData/x", "Pods/x", ".venv/x", "venv/x", "dist/x", "target/x", "vendor/x", ".cache/x", ".npm/x", "Library/x", ".Trash/x",
                ".claude/projects/p", ".gradle/caches/x", "Projects/app/.git/objects"] {
        try write(home, "\(dir)/.env", "GITHUB_TOKEN=\(ghToken())\n")
    }
    try write(home, "Projects/app/.git/config", "[remote \"origin\"]\n\turl = https://me:\(random(20))@git.example.test/a/b.git\n")
    try write(home, "Projects/app/.git/HEAD", "GITHUB_TOKEN=\(ghToken())\n")
    try write(home, "Projects/app/.env", "GITHUB_TOKEN=\(ghToken())\n")
    let r = try scan(home)
    #expect(r.findings.map(\.path) == ["Projects/app/.env", "Projects/app/.git/config"], "\(r.findings.map(\.path))")
    #expect(r.findings.last?.kind == "password in URL")
}

@Test func theWalkerStopsAtItsBudgetAndSaysSo() throws {
    let home = try tempHome()
    defer { try? FileManager.default.removeItem(at: home) }
    for i in 0..<30 { try write(home, "p/f\(i).env", "GITHUB_TOKEN=\(ghToken())\n") }
    let r = try scan(home, budget: FindBudget(maxFiles: 10, maxBytes: 1 << 20))
    #expect(r.stats.budgetReached && r.stats.files == 10 && r.findings.count == 10)
    let b = try scan(home, budget: FindBudget(maxFiles: 1000, maxBytes: 100))
    #expect(b.stats.budgetReached && b.stats.files < 30)
    #expect(try !scan(home).stats.budgetReached)
}

@Test func aKnownPlaceAndTheWalkDoNotReportTheSameFileTwice() throws {
    let home = try tempHome()
    defer { try? FileManager.default.removeItem(at: home) }
    try write(home, ".npmrc", "//registry.npmjs.org/:_authToken=\(ghToken())\n")
    try write(home, ".zshrc", "export GITHUB_TOKEN=\(ghToken())\n")
    let r = try scan(home)
    #expect(r.findings.count == 2 && r.stats.files == 2)
}
