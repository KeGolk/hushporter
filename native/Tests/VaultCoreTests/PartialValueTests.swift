import Foundation
import Testing
@testable import VaultCore

// What the scrubber does must never tell whether a text holds a PART of a value: not by a cut, a refusal, a length, a
// notice or the moment a byte goes out. Only a whole value may change anything, since a mark says that anyway.
// Values are made up per run; a failure names the case, never the value.

private let letters = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
private func madeUp(_ n: Int = 40) -> String { "pv_" + String((0..<n).map { _ in letters.randomElement()! }) }
/// The same text with every letter another one: the same length and the same kinds of characters, nothing in common.
private func other(_ s: String) -> String {
    String(s.map { c in letters.firstIndex(of: c).map { letters[$0 < 26 ? ($0 + 7) % 26 : 26 + ($0 - 26 + 7) % 26] } ?? c })
}

private let modes: [(shapes: Bool, standIn: Bool)] = [(false, false), (true, false), (true, true)]

private func pass(_ s: Scrubber, _ body: Data, chunk: Int) -> Data {
    var out = Data(), at = 0
    while at < body.count { out += s.feed(body[at..<min(body.count, at + chunk)]); at += chunk }
    return out + s.finish()
}

@Suite struct PartialValueTests {
    let value = madeUp()

    // MARK: NULs after text

    @Test(arguments: [1 << 16, 3 << 20]) func rawNULsAfterTextStayWholeWhateverTheTextIs(chunk: Int) {
        let right = String(value.prefix(20).suffix(12))
        for m in modes {
            for text in [right, other(right), String(value.dropLast()), other(String(value.dropLast()))] {
                let body = Data("a \(text) b".utf8) + Data(count: 1_300_000) + Data("end".utf8) + Data(count: 1_300_000)
                let s = Scrubber(secrets: [("K", value)], shapes: m.shapes, standIn: m.standIn)
                let out = pass(s, body, chunk: chunk)
                #expect(!s.isCut && out == body, "\(m) \(text == right || value.hasPrefix(text) ? "part of the value" : "other text"): \(out.count) of \(body.count) bytes")
            }
        }
    }

    @Test(arguments: ["%00", "%2500", "&#0;", "\\u0000", "\\x00", "\\\0"]) func escapedNULsAfterTextAreCutWhateverTheTextIs(nul: String) {
        let right = String(value.prefix(20).suffix(12))
        for m in modes {
            for (over, count) in [(true, 1_300_000), (false, 300_000)] {
                let results = [right, other(right), "z"].map { text -> (Bool, Int) in
                    let head = "a \(text) b"
                    let body = Data((head + String(repeating: nul, count: count / nul.utf8.count) + "end").utf8)
                    let s = Scrubber(secrets: [("K", value)], shapes: m.shapes, standIn: m.standIn)
                    let out = pass(s, body, chunk: 1 << 16)
                    if !over { #expect(out == body, "\(nul.debugDescription) \(m): short padding changed") }
                    return (s.isCut, s.isCut ? out.count : out.count - head.utf8.count)
                }
                #expect(results.allSatisfy { $0.0 == over }, "\(nul.debugDescription) \(m) over \(over): \(results)")
                #expect(Set(results.map(\.1)).count == 1, "\(nul.debugDescription) \(m) over \(over): \(results)")
            }
        }
    }

    /// Looks like an entity that has not ended, and is none: no entity is that long.
    @Test func lettersAfterAnAmpersandAreNoPadding() {
        for m in modes {
            let body = Data(("a &" + String(repeating: "x", count: 1_300_000) + " end").utf8)
            let s = Scrubber(secrets: [("K", value)], shapes: m.shapes, standIn: m.standIn)
            let out = pass(s, body, chunk: 1 << 16)
            #expect(!s.isCut && out == body, "\(m): \(out.count) of \(body.count) bytes")
        }
    }

    /// A long value needs a long tail, and text full of escapes makes it longer still: that is no padding either.
    @Test func escapedTextIsNotCutForALongValue() {
        let long = madeUp(90_000)
        let body = Data(String(repeating: "caf%C3%A9%20au%20lait%2C%20", count: 60_000).utf8)
        let s = Scrubber(secrets: [("K", long)], shapes: true, standIn: true)
        let out = pass(s, body, chunk: 1 << 18)
        #expect(!s.isCut && out == body, "\(out.count) of \(body.count) bytes")
    }

    /// The gate stops on one, as the reference does (C62); a program's output and the others go on with the mark.
    @Test(arguments: [100, 5_000, 1_200_000]) func aValueSpreadByRawNULsIsFoundAtAnyWidth(gap: Int) {
        let v = String(value.prefix(12))
        for m in modes {
            var body = Data("you sent ".utf8)
            for c in v.utf8 { body.append(c); body.append(Data(count: gap)) }
            body.append(Data("ok".utf8))
            let s = Scrubber(secrets: [("K", v)], shapes: m.shapes, standIn: m.standIn)
            let out = pass(s, body, chunk: 1 << 16)
            if m.standIn {
                #expect(s.isCut && s.markedValue && !out.contains(value.utf8.first!) && out.count <= 9, "\(m) \(gap): \(out.count) bytes")
                continue
            }
            #expect(!s.isCut)
            #expect(out == Data("you sent [secret K]".utf8) + Data(count: gap) + Data("ok".utf8), "\(m) \(gap): \(out.count) bytes")
        }
    }

    // MARK: NULs kept exactly

    /// Files are full of NUL runs of every length: every one comes out as long as it went in, wherever the chunks end.
    @Test func everyRunOfNULsKeepsItsLengthAndPlace() {
        var g = SystemRandomNumberGenerator()
        let v16 = Data(value.utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] })
        for m in modes {
            for round in 0..<12 {
                // A value in UTF-16 is whole for a reader before its last NUL is there, so in pieces the mark can leave that
                // one NUL behind: those rounds are fed in one piece.
                let wide = round % 2 == 1
                var body = Data(), want = Data()
                for _ in 0..<12 {
                    let n = [0, 1, 2, 15, 16, 17, 31, 40, 300, 1_200].randomElement(using: &g)!
                    body.append(Data(count: n)); want.append(Data(count: n))
                    switch Int.random(in: 0..<5, using: &g) {
                    case 0: body.append(Data(value.utf8)); want.append(Data("[secret K]".utf8))
                    // Behind a NUL the same bytes read as UTF-16 the other way round too, so a letter stands before it.
                    case 1 where wide: body.append(Data("x".utf8) + v16); want.append(Data("x[secret K]".utf8))
                    case 2: let t = Data("some words, 100% & \\ more".utf8); body.append(t); want.append(t)
                    default: let t = Data([0x7F, 0x45, 0x4C, 0x46, 0xFF]); body.append(t); want.append(t)
                    }
                }
                for chunk in wide ? [body.count] : [1, 7, 64, 1_000, body.count] {
                    let s = Scrubber(secrets: [("K", value)], shapes: m.shapes, standIn: m.standIn)
                    let out = pass(s, body, chunk: chunk)
                    #expect(!s.isCut && out == want, "\(m) round \(round) in chunks of \(chunk): \(out.count) bytes, expected \(want.count), first difference at \(zip(out, want).enumerated().first { $0.element.0 != $0.element.1 }.map { "\($0.offset): \(Array(out.dropFirst(max(0, $0.offset - 12)).prefix(30))) for \(Array(want.dropFirst(max(0, $0.offset - 12)).prefix(30)))" } ?? "the end")")
                }
            }
        }
    }

    /// A key block with NULs inside goes with its NULs; the runs around it stay.
    @Test func aMarkTakesTheNULsInsideItAndNoOthers() {
        let token = "ghp_" + String(repeating: "a", count: 36)
        let block = Data("-----BEGIN PRIVATE KEY-----\n".utf8) + Data(count: 900) + Data("QUJD\n-----END PRIVATE KEY-----".utf8)
        let z = Data(count: 700)
        let body = z + Data("x ".utf8) + z + block + z + Data(token.utf8) + z + Data(" y".utf8)
        let s = Scrubber(secrets: [("K", value)], shapes: true)
        let want = z + Data("x ".utf8) + z + Data("[secret shape: private key]".utf8) + z + Data("[secret shape: github token]".utf8) + z + Data(" y".utf8)
        #expect(pass(s, body, chunk: 100) == want)
    }

    // MARK: when a program's output appears

    /// Values of the three kinds: a key, one with other characters, a phrase.
    static let kinds = [madeUp(), "p@ss$" + madeUp(20) + "!~x", "pv " + madeUp(8) + " " + madeUp(8) + " horse"]

    /// The moments and sizes at which a program's output appears, for a text with the start of the value in it and for
    /// the same text with other letters.
    @Test(arguments: PartialValueTests.kinds) func whenOutputAppearsTellsNothingAboutTheText(value: String) {
        func steps(_ pieces: [String]) -> [Int] {
            let s = Scrubber(secrets: [("K", value)])
            s.withholdDecoded = true
            var out: [Int] = []
            for p in pieces {
                out.append(s.feed(Data(p.utf8)).count)
                for _ in 0..<12 { out.append(s.flushIdle().count) }
            }
            out.append(s.finish().count)
            return out
        }
        let b64 = Data(value.utf8).base64EncodedString()
        for n in 1..<value.count {
            let part = String(value.prefix(n)), wrong = other(part)
            #expect(steps(["log \(part)\n", "next\n"]) == steps(["log \(wrong)\n", "next\n"]), "a line, \(n) characters")
            #expect(steps(["\(part)\n"]) == steps(["\(wrong)\n"]), "a line of its own, \(n) characters")
            #expect(steps(["> \(part)"]) == steps(["> \(wrong)"]), "an unfinished line, \(n) characters")
        }
        for n in [4, 8, 20, 40] {
            let part = String(b64.prefix(n)), wrong = other(part)
            #expect(steps(["\(part)\n"]) == steps(["\(wrong)\n"]), "base64, \(n) characters")
        }
    }

    @Test func quietOutputAppearsSoon() {
        func scrubber() -> Scrubber { Scrubber(secrets: [("K", value)]) }
        for prompt in ["ready> ", "Password:", "Continue? [y/N] "] {
            let s = scrubber(); let now = s.feed(Data(prompt.utf8)) + s.flushIdle()
            #expect(now == Data(prompt.utf8), "\(prompt)")
        }
        let s = scrubber()
        #expect(s.feed(Data("Listening on port 3000\n".utf8)).count == 23)
        for text in ["done\n", "successfully\n", "a\nb\nc\n"] {
            let s = scrubber(); var out = s.feed(Data(text.utf8))
            for _ in 0..<Scrubber.quietTicks { out += s.flushIdle() }
            #expect(out == Data(text.utf8), "\(text)")
        }
    }

    /// A program prints a value in two halves and pauses between them, for as long as it likes: neither half shows. Nor
    /// does the start of an encoding wrapped over lines, at any width an encoder uses.
    @Test(arguments: PartialValueTests.kinds) func aValueInTwoHalvesStaysHidden(value: String) {
        let b64 = Data(value.utf8).base64EncodedString()
        func wrapped(_ n: Int) -> [String] {
            stride(from: 0, to: b64.count, by: n).map { String(b64.dropFirst($0).prefix(n)) + "\n" }
        }
        for lead in ["", "say ", "KEY=", "a line\nkey: "] {
            var cases: [(String, [String], String)] = [("wrapped at 16", wrapped(16), b64), ("wrapped at 64", wrapped(64), b64)]
            for n in [1, 5, value.count / 2, value.count - 1] {
                cases.append(("halves at \(n)", [String(value.prefix(n)), String(value.dropFirst(n)) + "\n"], value))
                cases.append(("base64 halves at \(n)", [String(b64.prefix(n)), String(b64.dropFirst(n)) + "\n"], b64))
            }
            for (name, pieces, whole) in cases {
                let s = Scrubber(secrets: [("K", value)])
                var out = Data()
                for (i, p) in pieces.enumerated() {
                    out += s.feed(Data(((i == 0 ? lead : "") + p).utf8))
                    for _ in 0..<40 { out += s.flushIdle() }
                    if i < pieces.count - 1 {
                        let seen = String(decoding: out, as: UTF8.self)
                        #expect(lead.hasPrefix(seen), "\(name) after \(lead.debugDescription): \(seen.count) characters are out, piece \(i)")
                    }
                }
                out += s.finish()
                let text = String(decoding: out, as: UTF8.self)
                #expect(s.isCut || text.contains("[secret K]"), "\(name) after \(lead.debugDescription)")
                #expect(!text.contains(whole.prefix(6)), "\(name) after \(lead.debugDescription)")
            }
        }
    }

    /// What is left: an encoding wrapped at under 16 characters a line, printed with pauses, shows fewer than 16 of its
    /// characters. The output stops when it is whole.
    @Test func aNarrowEncodingWithPausesShowsUnderSixteenCharacters() {
        let b64 = Data(value.utf8).base64EncodedString()
        for n in [1, 4, 8, 15] {
            let s = Scrubber(secrets: [("K", value)])
            var out = s.feed(Data("key:\n".utf8))
            for k in stride(from: 0, to: b64.count, by: n) {
                out += s.feed(Data((b64.dropFirst(k).prefix(n) + "\n").utf8))
                for _ in 0..<40 { out += s.flushIdle() }
            }
            out += s.finish()
            let shown = String(decoding: out, as: UTF8.self).dropFirst(5).filter { $0 != "\n" }
            #expect(s.isCut && shown.count < 16, "\(n) a line: \(shown.count) characters")
        }
    }

    /// A value with line breaks: finished lines go after 2 s of quiet, or a server that was given one would show nothing.
    @Test func aValueWithLineBreaksDoesNotSilenceTheProgram() {
        let pem = "-----BEGIN MADE UP-----\n" + (0..<5).map { _ in madeUp(60) }.joined(separator: "\n") + "\n-----END MADE UP-----\n"
        let s = Scrubber(secrets: [("K", pem)])
        var out = s.feed(Data("Listening on 3000\n".utf8))
        for _ in 0..<Scrubber.quietTicks { out += s.flushIdle() }
        #expect(out == Data("Listening on 3000\n".utf8))
        out += s.feed(Data(pem.utf8)) + s.finish()
        #expect(String(decoding: out, as: UTF8.self) == "Listening on 3000\n[secret K]")
    }

    // MARK: a shape that would end in the value

    /// Text shaped like the start of a token, written with an escape, right before a value that arrives in two pieces:
    /// the first characters of the value must not decide whether the stream is cut.
    @Test func anEscapedShapeIsNotFinishedWithTheValuesFirstCharacters() {
        let lead = "AIza" + String(repeating: "b", count: 33) + "\\u0041"
        for v in [madeUp(), "/+" + madeUp()] {
            let s = Scrubber(secrets: [("K", v)], shapes: true, standIn: true)
            var out = s.feed(Data(("x " + lead + v.prefix(5)).utf8))
            out += s.feed(Data((v.dropFirst(5) + " y").utf8))
            out += s.finish()
            #expect(!s.isCut && !s.markedShape && s.markedValue)
            #expect(out == Data("x \(lead)[secret K] y".utf8))
        }
    }
}
