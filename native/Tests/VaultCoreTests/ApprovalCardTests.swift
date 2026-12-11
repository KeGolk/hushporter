import Foundation
import Testing
@testable import VaultCore

/// SPEC 8: the card's digest and the agent's reason as the card shows it.
struct ApprovalCardTests {
    @Test func digestIsSHA256OfTheJSONArray() {
        // Expected values from Python's json.dumps(separators=(",", ":"), ensure_ascii=False), which writes these
        // strings the way JSON.stringify does.
        let c = ApprovalCard(name: "GITHUB_TOKEN", consumer: "grant:ci-runner-7:6f0c2a9e41b7d3c5", method: "post",
                             origin: "https://api.github.com", path: "/repos/kegolk/hushporter/issues",
                             bodySHA256: "3f9ac21e0b77d4e1a6c95f0e2d81b4c7e3a90f12d6b85c4e7a1f03b9d2e6c8a4", bodyBytes: 412, agentSays: nil)
        #expect(c.digest == "3634356978c2d2650909f44d45f9155e59cd39246f1f210a45fcb7df5bb65fe5")
        let odd = ApprovalCard(name: "K", consumer: "local", method: "GET", origin: "https://x.example",
                               path: "/a?q=\u{e9}\"\\\n\u{01}", bodySHA256: String(repeating: "0", count: 64), bodyBytes: 0, agentSays: nil)
        #expect(odd.digest == "137003b4c032da840929302b01aa00b4280d520bf394deb9d7b7c5eeb900fc02")
    }

    @Test func aDifferentQueryIsADifferentRequest() {
        func card(_ p: String) -> ApprovalCard {
            ApprovalCard(name: "K", consumer: "local", method: "GET", origin: "https://x.example", path: p,
                         bodySHA256: String(repeating: "0", count: 64), bodyBytes: 0, agentSays: nil)
        }
        #expect(card("/v1/refunds?amount=5").digest != card("/v1/refunds?amount=999999").digest)
    }

    @Test func grantConsumerSplitsAtTheLastColon() {
        let c = ApprovalCard(name: "K", consumer: "grant:team:bot:abc123", method: "GET", origin: "https://x.example", path: "/",
                             bodySHA256: "", bodyBytes: 0, agentSays: nil)
        #expect(c.grant?.sub == "team:bot")
        #expect(c.grant?.jti == "abc123")
        #expect(ApprovalCard(name: "K", consumer: "local", method: "GET", origin: "", path: "/", bodySHA256: "", bodyBytes: 0,
                             agentSays: nil).agentName == nil)
    }

    @Test func readsOnlyCanBeRemembered() {
        // OPTIONS is a write, as the gate's Gate.isWrite and the pass have it: approved once, never remembered.
        for (m, read) in [("GET", true), ("head", true), ("OPTIONS", false), ("options", false), ("POST", false), ("DELETE", false), ("PATCH", false)] {
            let c = ApprovalCard(name: "K", consumer: "local", method: m, origin: "", path: "/", bodySHA256: "", bodyBytes: 0, agentSays: nil)
            #expect(c.isRead == read, "\(m)")
            #expect(ApprovalCard.offersRemember(method: c.method, alwaysAsk: false) == read, "\(m)")
        }
    }

    @Test func reasonLosesControlZeroWidthAndBidiRunsAsOneSpace() {
        #expect(AgentSays.decode("Refund%20%E2%80%AE00.5%24%E2%80%AC%20to%20the%E2%80%8B%20customer%0Aas")
                == "Refund  00.5$  to the  customer as")
        #expect(AgentSays.clean("a\u{0}\u{1F}\u{7F}\u{9F}b") == "a b")
        #expect(AgentSays.clean("a\u{200B}\u{200F}\u{2028}\u{202E}\u{2060}\u{2069}\u{FEFF}b") == "a b")
        #expect(AgentSays.clean("\u{0}") == " ")
        #expect(AgentSays.decode("Zdravo%2C%20%D0%BF%D1%80%D0%BE%D0%B2%D0%B5%D1%80%D0%B0") == "Zdravo, \u{43F}\u{440}\u{43E}\u{432}\u{435}\u{440}\u{430}")
    }

    @Test func aReasonThatDoesNotDecodeIsNone() {
        #expect(AgentSays.decode(nil) == nil)
        #expect(AgentSays.decode("%FF%FE") == nil)
        #expect(AgentSays.decode("50%") == nil)
    }

    @Test func reasonIsCutAt500CodePointsNeverInsideOne() {
        let long = String(repeating: "\u{1F600}", count: 600)
        let out = AgentSays.clean(long)
        #expect(out.unicodeScalars.count == 500)
        #expect(out.unicodeScalars.allSatisfy { $0 == "\u{1F600}" })
        // A space from a run counts toward the 500.
        #expect(AgentSays.clean("\u{0}" + String(repeating: "x", count: 600)).unicodeScalars.count == 500)
    }

    @Test func cleaningCountsWhatItTookOut() {
        let r = AgentSays.decodeCounting("Refund%20%E2%80%AE00.5%24%E2%80%AC%20to%20the%E2%80%8B%20customer%0Aas")
        #expect(r?.text == "Refund  00.5$  to the  customer as")
        #expect(r?.removed == 4)
        #expect(AgentSays.cleanCounting("plain words").removed == 0)
        // A cut at 500 is not hidden text.
        #expect(AgentSays.cleanCounting(String(repeating: "x", count: 600)).removed == 0)
        let z = AgentSays.cleanCounting("a\u{200B}\u{200B}\u{200B}b")
        #expect(z.text == "a b")
        #expect(z.removed == 3)
    }
}

@Test func theLocalTitleTakesAnBeforeAVowel() {
    func title(_ m: String, _ lang: LocLanguage) -> String {
        let c = ApprovalCard(name: "K", consumer: "local", method: m, origin: "", path: "/", bodySHA256: "", bodyBytes: 0, agentSays: nil)
        return Loc.text(c.localTitleKey, [c.method, c.name], in: lang)
    }
    #expect(title("OPTIONS", .english) == "Allow an OPTIONS with K?")
    #expect(title("POST", .english) == "Allow a POST with K?" && title("get", .english) == "Allow a GET with K?")
    #expect(title("HEAD", .english) == "Allow a HEAD with K?" && title("DELETE", .english) == "Allow a DELETE with K?")
    #expect(title("OPTIONS", .serbianCyrillic) == "Дозволити OPTIONS захтев са кључем K?")
    #expect(title("OPTIONS", .serbianLatin) == "Dozvoliti OPTIONS zahtev sa ključem K?")
    #expect(title("POST", .serbianCyrillic) == "Дозволити POST захтев са кључем K?")
}
