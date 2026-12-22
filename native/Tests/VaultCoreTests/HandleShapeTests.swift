import Foundation
import Testing
@testable import VaultCore

/// 1.0.3, with Stand-in's final list: the broad rows (`gh[su]_` with dots, `tskey-`, `xapp-`, no upper length) still
/// leave a handle the gate gave out, with or without its prefix, and ordinary text alone. Only a whole, well-formed
/// handle is left: a real token that holds `sti1_`, or one with more token characters after a handle, is cut.
@Suite struct HandleShapeTests {
    static let tail = "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0" // 30 letters and digits, as a handle ends
    static func h(_ name: String) -> String { "sti1_\(name)_\(tail)" }

    /// Handles as the gate gives them, prefixed so the agent's tool takes them for the vendor's own.
    static let handles: [String] = [
        h("OPENAI_API_KEY"), "sk-proj-" + h("OPENAI_API_KEY"), "sk-" + h("OPENAI"), "ghs_" + h("GITHUB_TOKEN"), "ghu_" + h("GH"),
        "ghp_" + h("GH"), "tskey-api-" + h("TAILSCALE"), "tskey-" + h("TS"), "xapp-" + h("SLACK_APP"), "xoxb-" + h("SLACK"),
        "glpat-" + h("GITLAB"), "sb_secret_" + h("SUPABASE"), "cfut_" + h("CLOUDFLARE_API_TOKEN"), "cfat_" + h("CF"),
        "sk_live_" + h("STRIPE"), "sk_org_" + h("STRIPE"), "dckr_oat_" + h("DOCKER"), "glrtr-" + h("GL"), "whsec_" + h("HOOK"),
        "hf_" + h("HF"), "AKIA" + "_" + h("AWS"),
    ]

    /// Real-looking tokens that hold a handle's text but are not a handle: each must still be cut.
    static let notHandles: [String] = [
        "ghs_abcdef" + h("GITHUB_TOKEN"),                    // the prefix does not end in - or _
        "sk-proj-" + h("OPENAI") + "MORE123",                 // more token characters after the handle
        "sk-proj-" + h("OPENAI") + "-and-more",
        "ghs_" + h("GH") + ".eyJhbGciOiJSUzI1NiJ9.payload",   // a handle's text, then the rest of a token
        "tskey-" + "sti1_lower_\(tail)",                      // a handle's name is capitals
        "tskey-api-" + "sti1_TS_\(tail.dropLast())",          // 29 after the name
        "tskey-" + h("TS") + "x",                             // xapp- holds no _, so it is no shape at all
        "sk-proj-" + String(repeating: "a", count: 16) + "-" + h("OPENAI"), // a prefix longer than 16
        "sk-proj-sti1_" + String(repeating: "A", count: 60),
    ]

    static let ordinary: [String] = [
        "Set TS_AUTHKEY to a tskey-auth- key from the admin console, or a tskey-client- one.",
        "Slack app tokens start with xapp- and bot tokens with xoxb-; neither is here.",
        "GitHub's ghs_ and ghu_ tokens can hold dots now. See gh_s for the short name.",
        "Google keys: AIza..., and the newer AQ.Ab form. AQ.Absolutely fine text.",
        "Stripe: sk_org_, sk_live_, rk_test_. Supabase: sb_secret_ and sbp_. Cloudflare: cfut_, cfat_, cfk_.",
        "path /v1/projects/my-project-name/keys/list?page=2&per_page=100 and a sha256 9f86d081884c7d659a2feaa0c55ad015",
        "The handle form is sti1_NAME_ followed by thirty letters and digits.",
    ]

    static func stream(_ text: String, chunk: Int) -> String {
        let body = Data(text.utf8)
        let s = Scrubber(secrets: [("K", "short-value-1")], shapes: true, standIn: true)
        var out = Data(), at = 0
        while at < body.count { out += s.feed(body[at..<min(body.count, at + chunk)]); at += chunk }
        out += s.finish()
        return String(decoding: out, as: UTF8.self)
    }

    @Test func handlesAreLeft() {
        for x in Self.handles {
            for text in [x, "{\"token\":\"\(x)\"}", "Authorization: Bearer \(x)\r\n", "/bot\(x)?chat=1", "\(x) \(x)"] {
                let d = Data(text.utf8)
                for standIn in [false, true] { #expect(Shapes.redact(d, standIn: standIn) == d, "\(text)") }
                #expect(!Shapes.holdsAny(d), "\(text)")
            }
        }
    }

    @Test func tokensHoldingAHandleAreCut() {
        for x in Self.notHandles {
            let text = "{\"token\":\"\(x)\"}"
            let out = String(decoding: Shapes.redact(Data(text.utf8), standIn: true), as: UTF8.self)
            #expect(out == "{\"token\":\"[credential]\"}", "\(x): \(out)")
            #expect(Shapes.holdsAny(Data(text.utf8)), "\(x)")
        }
        // A handle next to a real token: the token goes, the handle stays.
        let both = "\(Self.handles[1]) ghs_" + String(repeating: "z", count: 40)
        #expect(String(decoding: Shapes.redact(Data(both.utf8), standIn: true), as: UTF8.self) == "\(Self.handles[1]) [credential]")
    }

    @Test func ordinaryTextIsLeft() {
        for text in Self.ordinary {
            let d = Data(text.utf8)
            #expect(Shapes.redact(d, standIn: true) == d, "\(text)")
            #expect(!Shapes.holdsAny(d), "\(text)")
        }
    }

    @Test(arguments: [1, 2, 7, 64, 4096]) func inAStream(chunk: Int) {
        for x in Self.handles {
            let text = "{\"token\":\"\(x)\", \"n\":1}\n"
            #expect(Self.stream(text, chunk: chunk) == text, "\(x) in chunks of \(chunk)")
        }
        for x in Self.notHandles {
            let out = Self.stream("{\"token\":\"\(x)\", \"n\":1}\n", chunk: chunk)
            #expect(out == "{\"token\":\"[credential]\", \"n\":1}\n", "\(x) in chunks of \(chunk): \(out)")
        }
        for text in Self.ordinary { #expect(Self.stream(text + "\n", chunk: chunk) == text + "\n", "\(text) in chunks of \(chunk)") }
    }
}

/// Stand-in's final rows for 1.0.3, one made-up sample each, cut whole in a body and in a stream.
@Suite struct FinalPatternTests {
    static let samples: [String] = [
        "ghu_1234567_eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiIxMjM0NTY3In0.c2lnbmF0dXJlc2lnbmF0dXJlc2ln",
        "ghs_7654321_eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiI3NjU0MzIxIn0.c2lnbmF0dXJlc2lnbmF0dXJlc2ln",
        "AQ.Ab8RN6Kq_w3Zx-9YtPq2LmNo4RsTuVwXyZ01",
        "sb_secret_N7UND0UgjKTVK-Uodkm0Hg_xSvEMPvz",
        "sk_org_live_51HxYzA2bC3dE4fG5hI6jK7lM8",
        "dckr_oat_7awgM4jG5SQvxcvmNzhKj8PQjxo",
        "glrtr-AbCdEfGhIjKlMnOpQrSt12",
        "glwt-AbCdEfGhIjKlMnOpQrSt12", "glffct-AbCdEfGhIjKlMnOpQrSt12", "glhcat-AbCdEfGhIjKlMnOpQrSt12", "gljsrt-AbCdEfGhIjKlMnOpQrSt12",
        "cfut_" + String(repeating: "Q", count: 40) + "a1b2c3d4", "cfk_" + String(repeating: "q", count: 48),
        "tskey-auth-kABCDEF1CNTRL-" + String(repeating: "x", count: 30),
        "ghs_" + String(repeating: "a", count: 2500), "tskey-" + String(repeating: "b", count: 3000),
        "xapp-1-A0123456789-" + String(repeating: "7", count: 2200),
    ]

    @Test(arguments: [1, 5, 256, 4096]) func cutWhole(chunk: Int) {
        for x in Self.samples where chunk > 1 || x.count < 400 {
            let text = "{\"key\":\"\(x)\", \"more\":\"words here\"}"
            #expect(String(decoding: Shapes.redact(Data(text.utf8), standIn: true), as: UTF8.self) == "{\"key\":\"[credential]\", \"more\":\"words here\"}", "\(x.prefix(20))")
            #expect(HandleShapeTests.stream(text, chunk: chunk) == "{\"key\":\"[credential]\", \"more\":\"words here\"}", "\(x.prefix(20)) in chunks of \(chunk)")
        }
    }

    /// A very long run of token characters: no upper length in the rows, so it is one match, found in time and held
    /// only up to the stream's 1 MiB.
    @Test(arguments: [64, 1024, 65536]) func aLongRunStaysQuick(chunk: Int) {
        let run = "ghs_" + String(repeating: "a", count: 200_000)
        let start = ContinuousClock.now
        let out = HandleShapeTests.stream("x \(run) y\n", chunk: chunk)
        let took = ContinuousClock.now - start
        #expect(out == "x [credential] y\n", "\(out.prefix(40))")
        #expect(took < .seconds(20), "\(took) in chunks of \(chunk)")
        let start2 = ContinuousClock.now
        #expect(Shapes.redact(Data(run.utf8), standIn: true) == Shapes.credential)
        #expect(ContinuousClock.now - start2 < .seconds(5))
    }
}
