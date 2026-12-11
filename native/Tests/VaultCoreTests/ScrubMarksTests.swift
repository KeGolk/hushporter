import Foundation
import Testing
@testable import VaultCore

/// Stand-in 9 notices: the scrubber says whether it marked a value form or a key shape, so the swap point can write a
/// notice line after the response.
struct ScrubMarksTests {
    let v = "sk-test-" + String(repeating: "m", count: 24)

    func run(_ s: Scrubber, _ chunks: [String]) -> String {
        var out = Data()
        for c in chunks { out.append(s.feed(Data(c.utf8))) }
        out.append(s.finish())
        return String(decoding: out, as: UTF8.self)
    }

    @Test func cleanTextMarksNothing() {
        let s = Scrubber(secrets: [(name: "K", value: v)], shapes: true)
        #expect(run(s, ["a clean line\n", "and another\n"]) == "a clean line\nand another\n")
        #expect(!s.markedValue && !s.markedShape && !s.isCut)
    }

    @Test func aValueOrItsFormIsMarked() {
        for form in [v, Data(v.utf8).base64EncodedString(), v.map { "&#\($0.asciiValue!);" }.joined()] {
            let s = Scrubber(secrets: [(name: "K", value: v)], shapes: true)
            let out = run(s, ["you sent ", form, ".\n"])
            #expect(s.markedValue && !out.contains(v), "\(form.prefix(12))")
        }
        // At the end of the stream too (held back, replaced in finish).
        let s = Scrubber(secrets: [(name: "K", value: v)])
        _ = run(s, ["x", v])
        #expect(s.markedValue)
    }

    @Test func aKeyShapeIsMarkedOnlyWithShapesOn() {
        let token = "ghp_" + String(repeating: "A1b2", count: 9)
        let on = Scrubber(secrets: [(name: "K", value: v)], shapes: true)
        let out = run(on, ["minted: \(token)\n"])
        #expect(on.markedShape && !on.markedValue && !out.contains(token))
        let off = Scrubber(secrets: [(name: "K", value: v)])
        _ = run(off, ["minted: \(token)\n"])
        #expect(!off.markedShape)
    }
}
