import Foundation
import Testing
@testable import VaultCore

// RT-08 (CLI): `hushporter run` and `hushporter scrub` scrubbers (not Stand-in) used to release every whole line at
// once, so a value base64-encoded and wrapped across lines (MIME at 76 columns, or any width) went out line by line
// before the composed check ever saw it whole.

private func wrapped(_ s: String, every n: Int, nl: String) -> [String] {
    var out: [String] = [], cur = ""
    for c in s { cur.append(c); if cur.count == n { out.append(cur + nl); cur = "" } }
    if !cur.isEmpty { out.append(cur + nl) }
    return out
}

@Suite struct CLIScrubWrapTests {
    let value = "rt08-cli-" + String(repeating: "Zq7Lp2", count: 8)
    var b64: String { Data(value.utf8).base64EncodedString() }

    func streamed(_ lines: [String], prefix: String = "header line\n") -> (out: String, cut: Bool) {
        let s = Scrubber(secrets: [(name: "RT_KEY", value: value)])
        var out = s.feed(Data(prefix.utf8))
        for l in lines { out += s.feed(Data(l.utf8)) }
        out += s.finish()
        return (String(decoding: out, as: UTF8.self), s.isCut)
    }

    @Test(arguments: [(76, "\r\n"), (16, "\n"), (8, "\r\n"), (3, "\n"), (1, "\r\n")])
    func wrappedBase64FedLineByLineDoesNotLeak(width: Int, nl: String) {
        let r = streamed(wrapped(b64, every: width, nl: nl))
        let flat = r.out.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")
        // Not the whole encoding, and not a run long enough to rebuild a third of it.
        #expect(!flat.contains(b64))
        #expect(!flat.contains(String(b64.prefix(b64.count / 3))))
        // Cut, or (when the whole encoding sat on one line) replaced in place.
        #expect(r.cut || r.out.contains("[secret RT_KEY]"))
    }

    @Test func quietOutputGoesOutOnTheIdleTimerButAnEncodingStartDoesNot() {
        let s = Scrubber(secrets: [(name: "RT_KEY", value: value)])
        _ = s.feed(Data("ready> ".utf8))
        #expect(String(decoding: s.flushIdle(), as: UTF8.self) == "ready> ")
        // The first line of a wrapped encoding stays held while the program is quiet...
        let lines = wrapped(b64, every: 8, nl: "\n")
        // (a finished line of words goes out from feed at once; the timer adds nothing of the encoding)
        let now = s.feed(Data(("a note\nof it:\n" + lines[0]).utf8)) + s.flushIdle()
        #expect(String(decoding: now, as: UTF8.self) == "a note\nof it:\n")
        // ...and the rest arriving later is cut, with none of the encoding out.
        var rest = Data()
        for l in lines.dropFirst() { rest += s.feed(Data(l.utf8)); rest += s.flushIdle() }
        rest += s.finish()
        #expect(s.isCut)
        #expect(!String(decoding: rest, as: UTF8.self).contains(String(b64.prefix(6))))
    }

    @Test func ordinaryLinesStillGoOutWhole() {
        let s = Scrubber(secrets: [(name: "RT_KEY", value: value)])
        var out = Data()
        for i in 0..<50 { out += s.feed(Data("line \(i) of ordinary output\n".utf8)) }
        out += s.finish()
        #expect(String(decoding: out, as: UTF8.self).components(separatedBy: "\n").count == 51)
        #expect(!s.isCut)
    }
}

/// Leak check seam: with HUSHPORTER_PLANT_FILE set, the value in that file (never printed) goes through the CLI scrubber
/// base64-wrapped at several widths, fed line by line with idle flushes, and the output lands in HUSHPORTER_PLANT_OUT.
@Suite struct PlantedScrubRun {
    @Test func plantedValueThroughTheScrubber() throws {
        let env = ProcessInfo.processInfo.environment
        guard let pf = env["HUSHPORTER_PLANT_FILE"], let outPath = env["HUSHPORTER_PLANT_OUT"] else { return }
        let plant = try String(contentsOfFile: pf, encoding: .utf8).split(separator: "\n").first.map(String.init) ?? ""
        #expect(plant.count >= 24)
        var out = Data()
        for width in [76, 16, 3, 1] {
            let s = Scrubber(secrets: [(name: "PLANT", value: plant)], shapes: false, standIn: false)
            let b64 = Data(plant.utf8).base64EncodedString()
            var i = b64.startIndex
            while i < b64.endIndex {
                let j = b64.index(i, offsetBy: width, limitedBy: b64.endIndex) ?? b64.endIndex
                out += s.feed(Data((b64[i..<j] + "\r\n").utf8))
                out += s.flushIdle()
                i = j
            }
            out += s.feed(Data("plain \(plant) end\n".utf8)) + s.finish()
        }
        try out.write(to: URL(fileURLWithPath: outPath))
    }
}
