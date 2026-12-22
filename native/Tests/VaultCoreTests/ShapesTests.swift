import Foundation
import Testing
@testable import VaultCore

// Built at run time from repeated characters, so no secret scanner reads the fixtures as real keys.
let pem = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + String(repeating: "MIIEow", count: 20) + "\n" + String(repeating: "AbC+/9", count: 20) + "\n-----END " + "RSA PRIVATE KEY-----"
let jwt = "eyJ" + String(repeating: "h", count: 20) + ".eyJ" + String(repeating: "p", count: 40) + "." + String(repeating: "s", count: 43)
let shaped: [(String, String)] = [
    (pem, "private key"), (jwt, "jwt"),
    ("ghp_" + String(repeating: "a", count: 36), "github token"),
    ("github_pat_" + String(repeating: "b", count: 82), "github token"),
    ("sk-proj-" + String(repeating: "c", count: 40), "api key"),
    ("sk-ant-api03-" + String(repeating: "d", count: 40), "api key"),
    ("sk_live_" + String(repeating: "e", count: 24), "stripe key"),
    ("AKIA" + String(repeating: "F", count: 16), "aws access key id"),
    ("xoxb-" + String(repeating: "1", count: 24), "slack token"),
    ("hf_" + String(repeating: "g", count: 34), "hugging face token"),
    ("AIza" + String(repeating: "h", count: 35), "google api key"),
    ("tskey-auth-" + String(repeating: "k", count: 12) + "CNTRL-" + String(repeating: "Q", count: 30), "tailscale key"),
    ("tskey-" + String(repeating: "x", count: 20), "tailscale key"),
    // GitHub's installation tokens since 2026-10: ghs_, the app id, then a JWT, about 520 characters with dots.
    (ghsNew, "github token"),
    // Cloudflare's scannable tokens (2026): a prefix, 40 characters, a checksum; cfoat_ is Wrangler's OAuth token.
    ("cfut_" + String(repeating: "U", count: 40) + "0a1b2c3d", "cloudflare token"),
    ("cfat_" + String(repeating: "A", count: 40) + "0a1b2c3d", "cloudflare token"),
    ("cfk_" + String(repeating: "K", count: 40) + "0a1b2c3d", "cloudflare token"),
    ("cfoat_" + String(repeating: "O", count: 40) + "0a1b2c3d", "cloudflare token"),
]
let ghsNew = "ghs_4812345_eyJ" + String(repeating: "h", count: 30) + ".eyJ" + String(repeating: "p", count: 400) + "." + String(repeating: "s", count: 43)

func redacted(_ s: String) -> String { String(decoding: Shapes.redact(Data(s.utf8)), as: UTF8.self) }

@Test func everyShapeIsRemovedInContext() {
    for (v, kind) in shaped {
        let body = #"{"note":"see","token":""# + v + #"","n":1}"#
        let out = redacted(body)
        #expect(!out.contains(v), "\(kind) survived")
        #expect(out == #"{"note":"see","token":"[secret shape: "# + kind + #"]","n":1}"#)
    }
    // A key block inside JSON has its newlines escaped.
    let escaped = pem.replacingOccurrences(of: "\n", with: "\\n")
    #expect(redacted(#"{"key":""# + escaped + #""}"#) == #"{"key":"[secret shape: private key]"}"#)
}

@Test func ordinaryTextIsLeftAlone() {
    let texts = ["task-management-system-for-small-teams", "risk-assessment-and-mitigation-framework", "the AKIA prefix",
                 "ghp_short", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", "eyJhbGciOiJIUzI1NiJ9",
                 "commit 3f2a9c1e7b0d4f5a6b7c8d9e0f1a2b3c4d5e6f7a", "desk-0123456789abcdefghij",
                 // Tailscale near misses: 19 characters after the prefix, a doc example, the bare prefix.
                 "tskey-" + String(repeating: "x", count: 19), "tskey-auth-k1", "the tskey- prefix",
                 // Cloudflare near misses: 39 characters after the prefix, the bare prefix.
                 "cfut_" + String(repeating: "x", count: 39), "the cfat_ prefix"]
    for t in texts { #expect(redacted(t) == t) }
}

@Test func shapesAreCaughtAcrossChunkCuts() {
    // Every cut point of a stream holding each shape: the shape never comes out, whole or in part.
    for (v, kind) in shaped {
        let body = Data(("A response with " + v + " in the middle.\n").utf8)
        // The end of a key block is cut everywhere: its dashes also start a header.
        for cut in 1..<body.count where cut % 7 == 1 || cut > 16 + v.utf8.count - 40 {
            let s = Scrubber(secrets: [], shapes: true)
            var out = s.feed(body.prefix(cut))
            out += s.feed(body.suffix(from: cut))
            out += s.finish()
            let text = String(decoding: out, as: UTF8.self)
            #expect(text == "A response with [secret shape: \(kind)] in the middle.\n", "\(kind) at cut \(cut)")
        }
    }
}

/// The last line end is often trimmed from what a tool prints.
@Test func aShapeThatEndsTheTextIsMarked() {
    for (v, kind) in shaped {
        let s = Scrubber(secrets: [], shapes: true)
        #expect(String(decoding: s.feed(Data(("$ cat it\n" + v).utf8)) + s.finish(), as: UTF8.self) == "$ cat it\n[secret shape: \(kind)]")
    }
}

@Test func vaultScrubberWithoutShapesIsUnchanged() {
    let s = Scrubber(secrets: [])
    #expect(s.feed(Data(jwt.utf8)) + s.finish() == Data(jwt.utf8))
}

/// M1: one chunk, no newline, a long vault value so the hold is large, and a token that straddles where the hold
/// starts. The cut must back off from the token at the cut, not from the end of the whole buffer.
@Test func shapeInsideTheHoldWindowIsNotSplit() {
    let vault = String(repeating: "v", count: 300)
    let token = "ghp_" + String(repeating: "b", count: 36)
    // The hold is the longest form of the value less one (its hex, 599 bytes), so these lengths put the cut at
    // every byte of the token and on both sides of it.
    for tail in stride(from: 500, through: 700, by: 3) {
        let json = #"{"note":"x","token":""# + token + #"","pad":""# + String(repeating: "p", count: tail) + #""}"#
        let s = Scrubber(secrets: [(name: "LONG", value: vault)], shapes: true)
        let first = s.feed(Data(json.utf8))
        let all = String(decoding: first + s.finish(), as: UTF8.self)
        #expect(!all.contains("ghp_") && all.contains("[secret shape: github token]"), "tail \(tail): \(all.prefix(80))")
    }
}

/// P3: the literal prefilter never hides a shape: one anchor list per pattern, and every sample has its anchor.
@Test func everyShapeHasItsAnchor() {
    #expect(Shapes.anchors.count == Shapes.kinds.count)
    for (v, kind) in shaped {
        let i = Shapes.kinds.firstIndex { $0.name == kind }!
        #expect(Shapes.anchors[i].contains { Data(v.utf8).range(of: $0) != nil }, "\(kind)")
    }
}

/// A value in a response header name, in any letter case, is found (the gate drops such a header).
@Test func headerNameHoldingAValueIsFound() {
    let s = Scrubber(secrets: [(name: "K", value: "hpplant0123abcdef")])
    #expect(s.holdsSecretIgnoringCase("X-Hpplant0123abcdef"))
    #expect(s.holdsSecretIgnoringCase("X-HPPLANT0123ABCDEF-Id"))
    #expect(!s.holdsSecretIgnoringCase("Content-Type"))
}

/// C32 (2026-12-01): a private key inside base64 (Google's privateKeyData, a Kubernetes tls.key), standard or URL-safe,
/// at any alignment, found buffered and when the header is split across two stream chunks; base64 of other text is not.
@Test func aPrivateKeyInsideBase64IsFound() {
    #expect(Set(Shapes.privateKeyB64.map { String(decoding: $0, as: UTF8.self) }) ==
            ["UFJJVkFURSBLRVktLS0tL", "BSSVZBVEUgS0VZLS0tLS", "QUklWQVRFIEtFWS0tLS0t"])
    let b64 = { (s: String, url: Bool) -> String in
        let e = Data(s.utf8).base64EncodedString()
        return url ? e.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") : e
    }
    for prefix in ["", "x", "xy", #"{"type":"service_account","private_key":""#] {
        for url in [false, true] {
            let wrapped = b64(prefix + pem, url)
            #expect(Shapes.holdsPrivateKeyHeader(Data(wrapped.utf8)), "prefix \(prefix.count), url \(url)")
            // Streamed, the header's base64 split across two chunks.
            let body = #"{"privateKeyData":""# + wrapped + #""}"#
            let cut = body.utf8.count / 2
            let sc = Scrubber(secrets: [("K", "sk-test-" + String(repeating: "z", count: 24))], shapes: true, standIn: true)
            var out = sc.feed(Data(body.utf8.prefix(cut)))
            out += sc.feed(Data(body.utf8.dropFirst(cut)))
            out += sc.finish()
            #expect(sc.isCut, "streamed, prefix \(prefix.count), url \(url)")
            #expect(!Shapes.privateKeyB64.contains { out.range(of: $0) != nil })
        }
    }
    // Near misses: base64 of other text, a public key's header, and the plain words without the dashes.
    for other in ["-----BEGIN PUBLIC KEY-----\nMIIBIjAN", "no key here, just text", "PRIVATE KEY and more", String(repeating: "AbC+/9", count: 30)] {
        for url in [false, true] {
            #expect(!Shapes.holdsPrivateKeyHeader(Data(b64(other, url).utf8)), "\(other.prefix(20)) url \(url)")
            let sc = Scrubber(secrets: [("K", "sk-test-" + String(repeating: "z", count: 24))], shapes: true, standIn: true)
            _ = sc.feed(Data(b64(other, url).utf8)); _ = sc.finish()
            #expect(!sc.isCut, "\(other.prefix(20)) url \(url)")
        }
    }
}

/// C32 (SPEC 7.5, 2026-12-08): a shape written with an escape inside it, which the agent's parser undoes, is withheld
/// however the stream is cut, and escaped text with no shape in it goes out whole and byte for byte.
@Test func anEscapedShapeIsWithheldAtEveryChunkSize() {
    func escapes(_ s: String) -> [String] {
        let b = Array(s.utf8), k = 3, c = b[k], hex = String(format: "%02X", c)
        let head = String(decoding: b[..<k], as: UTF8.self), tail = String(decoding: b[(k + 1)...], as: UTF8.self)
        return ["\\u00" + hex, "%" + hex, "%25" + hex, "&#\(c);", "&#x" + hex + ";"].map { head + $0 + tail }
    }
    for (raw, name) in shaped where name != "private key" {
        for form in escapes(raw) {
            let input = Data(("{\"t\":\"" + form + "\"} then %20 and \\n").utf8)
            for chunk in [1, 2, 3, 5, 16, 4096] {
                let s = Scrubber(secrets: [], shapes: true, standIn: true)
                var out = Data(), i = 0
                while i < input.count { let j = min(i + chunk, input.count); out += s.feed(input[i..<j]); i = j }
                out += s.finish()
                let view = ScrubNeedles.decodedView([UInt8](out), maps: false)?.bytes ?? [UInt8](out)
                #expect(Data(view).range(of: Data(raw.utf8)) == nil, "\(name) as \(form) came back in \(chunk)-byte chunks")
            }
        }
    }
}

@Test func escapedTextWithNoShapeGoesOutWhole() {
    for text in [String(repeating: "%20", count: 40_000), String(repeating: "a\\nb\\/c&amp;", count: 9_000), "path%2Fto%2Ffile.txt"] {
        let input = Data(text.utf8), s = Scrubber(secrets: [], shapes: true, standIn: true)
        var out = Data(), i = 0
        while i < input.count { let j = min(i + 16384, input.count); out += s.feed(input[i..<j]); i = j }
        out += s.finish()
        #expect(out == input)
    }
    // The run is measured in the decoded view: `%20` ends it, `%2F` is part of it.
    #expect(Shapes.safeCut(Data("ab%20%20%20".utf8)) == 11)
    #expect(Shapes.safeCut(Data("x token%2Fpart".utf8)) == 2)
    #expect(Shapes.safeCut(Data("x ghp\\".utf8)) == 2)
}

/// F sweep: the header-name check folds every needle once, when the table is built, not per header. The folded set has
/// no capital letter and no duplicate, and the check finds what the per-call folding found: every byte form of each
/// value, in any case, at any place in a name; never an ordinary name.
@Test func headerNameCheckUsesNeedlesFoldedOnce() {
    let secrets = [(name: "A", value: "hpplant0123abcdef"), (name: "B", value: "Zq9/x+Y=w&k"), (name: "C", value: "MiXeD-CaSe_42")]
    let t = ScrubNeedles(secrets: secrets)
    #expect(!t.folded.isEmpty)
    #expect(t.folded.allSatisfy { n in !n.contains { $0 >= 0x41 && $0 <= 0x5A } })
    #expect(Set(t.folded).count == t.folded.count)
    #expect(t.folded.count <= t.needles.count)
    // The reference: fold each needle at call time, as the check did before.
    func reference(_ text: String) -> Bool {
        let fold = { (b: UInt8) -> UInt8 in b >= 0x41 && b <= 0x5A ? b | 0x20 : b }
        let hay = text.utf8.map(fold)
        return t.needles.contains { n in
            let low = n.0.map(fold)
            guard low.count <= hay.count else { return false }
            return (0...(hay.count - low.count)).contains { i in hay[i..<(i + low.count)].elementsEqual(low) }
        }
    }
    let s = Scrubber(needles: t)
    var names = ["Content-Type", "Date", "X-Request-Id", "", "x", "Strict-Transport-Security"]
    for n in t.needles.map(\.0) {
        let form = String(decoding: n, as: UTF8.self)
        names += ["X-" + form, form.uppercased() + "-Id", "a" + form.lowercased()]
    }
    for n in names { #expect(s.holdsSecretIgnoringCase(n) == reference(n), "\(n.count) bytes") }
    #expect(names.filter { s.holdsSecretIgnoringCase($0) }.count == names.count - 6)
}
