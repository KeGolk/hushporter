import Foundation
import Testing
@testable import VaultCore

/// 1.0.3: a private key that is the last thing in a text, with the vault locked (no values to hold back for), and its
/// close relatives. Nothing of the key's body may come out, in any chunking.
@Suite struct PrivateKeyEndTests {
    static let body = ["MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7fakefakefakeA",
                       "q1w2e3r4t5y6u7i8o9p0asdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM12",
                       "ZmFrZWtleWJvZHlmb3J0ZXN0c29ubHlub3RyZWFsZmFrZWtleWJvZHlmb3J0ZXN0"]

    static func key(_ nl: String) -> String {
        "-----BEGIN PRIVATE KEY-----" + nl + body.joined(separator: nl) + nl + "-----END PRIVATE KEY-----"
    }

    static func run(_ text: String, chunk: Int, gate: Bool) -> String {
        let d = Data(text.utf8)
        let s = gate ? Scrubber(secrets: [("K", "short-value-1")], shapes: true, standIn: true) : Scrubber(secrets: [], shapes: true)
        var out = Data(), at = 0
        while at < d.count { out += s.feed(d[at..<min(d.count, at + chunk)]); at += chunk }
        out += s.finish()
        return String(decoding: out, as: UTF8.self)
    }

    static var cases: [(String, String)] {
        [("no line end", "$ cat it\n" + key("\n")),
         ("CRLF, none after", "$ cat it\r\n" + key("\r\n")),
         ("CRLF after", "$ cat it\r\n" + key("\r\n") + "\r\n"),
         ("spaces after", "$ cat it\n" + key("\n") + "   "),
         ("tab and spaces after", "$ cat it\n" + key("\n") + " \t "),
         ("line end after", "$ cat it\n" + key("\n") + "\n"),
         ("cut before END", "$ cat it\n" + "-----BEGIN PRIVATE KEY-----\n" + body.joined(separator: "\n")),
         ("cut inside END", "$ cat it\n" + key("\n").dropLast(9)),
         ("RSA, no line end", "$ cat it\n" + key("\n").replacingOccurrences(of: "PRIVATE KEY", with: "RSA PRIVATE KEY")),
         ("two keys, the last ends it", "$ cat a b\n" + key("\n") + "\n" + key("\n"))]
    }

    @Test(arguments: [1, 7, 64, 100_000]) func nothingOfTheKeyComesOut(chunk: Int) {
        for (what, text) in Self.cases {
            for gate in [false, true] {
                let out = Self.run(text, chunk: chunk, gate: gate)
                for line in Self.body { #expect(!out.contains(line.prefix(24)), "\(what), gate \(gate), chunks of \(chunk): \(out.prefix(80))") }
                #expect(!out.contains("BEGIN PRIVATE KEY") && !out.contains("BEGIN RSA PRIVATE KEY"), "\(what), gate \(gate), chunks of \(chunk)")
            }
        }
    }

    /// The command line before the key still comes out where nothing is withheld (the CLI marks the key in place).
    @Test func theTextBeforeItStays() {
        for (what, text) in Self.cases where !what.hasPrefix("cut") {
            let out = Self.run(text, chunk: 64, gate: false)
            #expect(out.hasPrefix("$ cat "), "\(what): \(out.prefix(40))")
            #expect(out.contains("[secret shape: private key]"), "\(what): \(out.prefix(80))")
        }
    }
}
