import Testing
@testable import VaultCore

// Fixtures are built from repeated characters so no scanner reads them as real keys.
let ghClassic = "ghp_" + String(repeating: "a", count: 36)
let openai = "sk-proj-" + String(repeating: "b", count: 40)
let anthropic = "sk-ant-api03-" + String(repeating: "c", count: 40)

@Test func shortValuesAreRefused() {
    #expect(KeyShape.tooShort("1234567"))
    #expect(!KeyShape.tooShort("12345678"))
}

@Test func rightShapePasses() {
    #expect(KeyShape.warning(name: "GITHUB_TOKEN", value: ghClassic) == nil)
    #expect(KeyShape.warning(name: "GH_TOKEN", value: "github_pat_" + String(repeating: "d", count: 82)) == nil)
    #expect(KeyShape.warning(name: "OPENAI_API_KEY", value: openai) == nil)
    #expect(KeyShape.warning(name: "ANTHROPIC_API_KEY", value: anthropic) == nil)
    #expect(KeyShape.warning(name: "AWS_ACCESS_KEY_ID", value: "AKIA" + String(repeating: "E", count: 16)) == nil)
    #expect(KeyShape.warning(name: "STRIPE_SECRET_KEY", value: "sk_test_" + String(repeating: "f", count: 24)) == nil)
    // GitHub's installation token since 2026-10 holds an app id and a JWT, with dots.
    #expect(KeyShape.warning(name: "GITHUB_TOKEN", value: ghsNew) == nil)
    // Stand-in 1.0.3: the user token (ghu_) takes the same form.
    #expect(KeyShape.warning(name: "GITHUB_TOKEN", value: "ghu_" + ghsNew.dropFirst(4)) == nil)
    // Cloudflare: the scannable forms and the older 40-character token.
    #expect(KeyShape.warning(name: "CLOUDFLARE_API_TOKEN", value: "cfut_" + String(repeating: "g", count: 40) + "0a1b2c3d") == nil)
    #expect(KeyShape.warning(name: "CLOUDFLARE_API_TOKEN", value: String(repeating: "h", count: 40)) == nil)
}

@Test func cloudflareNamesAreChecked() {
    let w = KeyShape.warning(name: "CLOUDFLARE_API_TOKEN", value: String(repeating: "x", count: 20))
    #expect(w?.contains("Cloudflare") == true)
    // R2 and Access secrets under the same word are not API tokens, and 40 random characters are not named as one.
    #expect(KeyShape.warning(name: "CLOUDFLARE_R2_SECRET_ACCESS_KEY", value: String(repeating: "f", count: 64)) == nil)
    #expect(KeyShape.warning(name: "OPENAI_API_KEY", value: String(repeating: "q", count: 40))?.contains("Cloudflare") == false)
}

@Test func wrongShapeWarnsWithoutTheValue() {
    // The live failure: a 20-character clipboard saved as GITHUB_TOKEN.
    let clip = String(repeating: "x", count: 20)
    let w = KeyShape.warning(name: "GITHUB_TOKEN", value: clip)
    #expect(w?.contains("GitHub token") == true)
    #expect(w?.contains("20 characters") == true)
    #expect(w?.contains(clip) == false)
    // An Anthropic key is not an OpenAI key, though both start with sk-.
    #expect(KeyShape.warning(name: "OPENAI_API_KEY", value: anthropic)?.contains("looks like an Anthropic key") == true)
    #expect(KeyShape.warning(name: "GITHUB_TOKEN", value: openai)?.contains("looks like an OpenAI key") == true)
}

@Test func unknownNamesAndNonSecretsAreLeftAlone() {
    #expect(KeyShape.warning(name: "MY_SERVICE_TOKEN", value: "anything-at-all") == nil)
    #expect(KeyShape.warning(name: "OPENAI_BASE_URL", value: "https://example.test/v1") == nil)
    #expect(KeyShape.warning(name: "HIGH_SCORE_KEY", value: "whatever123") == nil)
}

@Test func whitespaceAlwaysWarns() {
    #expect(KeyShape.warning(name: "MY_SERVICE_TOKEN", value: "abc def ghi") != nil)
    #expect(KeyShape.warning(name: "GITHUB_TOKEN", value: ghClassic + "\n") != nil)
}

@Test func statusVerdicts() {
    #expect(KeyProbe.verdict(200) == .alive)
    #expect(KeyProbe.verdict(204) == .alive)
    #expect(KeyProbe.verdict(401) == .rejected)
    #expect(KeyProbe.verdict(403) == .rejected)
    #expect(KeyProbe.verdict(404) == .unclear)
    #expect(KeyProbe.verdict(500) == .unclear)
}

@Test func probesKnownHostsOnly() {
    #expect(KeyProbe.probe(host: "API.GitHub.com").path == "/user")
    #expect(KeyProbe.probe(host: "api.anthropic.com").headers["anthropic-version"] != nil)
    #expect(KeyProbe.probe(host: "example.test").known == false)
    #expect(KeyProbe.rejection(key: "GITHUB_TOKEN", host: "api.github.com", status: 401).contains("hushporter check GITHUB_TOKEN"))
}

/// L5: short or low-scoring values are warned about; long random ones are not.
@Test func guessableValuesAreFlagged() {
    #expect(KeyShape.guessable("hunter2hunter2", score: 4))          // 14 characters
    #expect(KeyShape.guessable("correcthorsebatterystaple", score: 2))
    #expect(!KeyShape.guessable("sk-proj-" + String(repeating: "aZ9", count: 16), score: 4))
    #expect(!KeyShape.guessable(String(repeating: "q", count: 20), score: nil))   // no zxcvbn: the length alone
}
