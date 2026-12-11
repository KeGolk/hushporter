import Foundation
import Testing
@testable import VaultCore

/// Stand-in 7.8 step 9: in a run, a value the scrub finds only by decoding stops the stream; plain forms are marked.
struct WithholdDecodedTests {
    let v = "ghp_" + String(repeating: "Ab3", count: 12)

    func run(_ chunks: [Data], withhold: Bool) -> (out: Data, scrubber: Scrubber) {
        let s = Scrubber(secrets: [(name: "GH_TOKEN", value: v)])
        s.withholdDecoded = withhold
        var out = Data()
        for c in chunks { out += s.feed(c) }
        out += s.finish()
        return (out, s)
    }

    @Test func aNULSpreadValueStopsTheStreamInARun() {
        let spread = Data(Array(v.utf8).flatMap { [$0, 0] }.dropLast())
        let r = run([Data("ok ".utf8) + spread + Data(" more\n".utf8)], withhold: true)
        #expect(r.scrubber.isCut)
        #expect(Data(r.out.filter { $0 != 0 }).range(of: Data(v.utf8)) == nil)
        #expect(!String(decoding: r.out, as: UTF8.self).contains("more"))   // nothing after the stop goes out
        // Without withholding (the gate's stream scrub), the same is marked and the rest goes on.
        let g = run([Data("ok ".utf8) + spread + Data(" more\n".utf8)], withhold: false)
        #expect(!g.scrubber.isCut && String(decoding: g.out, as: UTF8.self).contains("[secret GH_TOKEN] more"))
    }

    @Test func anEntityEncodedValueStopsTooAndAPlainOneIsOnlyMarked() {
        let ent = v.unicodeScalars.map { "&#\($0.value);" }.joined()
        let e = run([Data("x \(ent) y\n".utf8)], withhold: true)
        #expect(e.scrubber.isCut && !String(decoding: e.out, as: UTF8.self).contains(v))
        let p = run([Data("a \(v) b\n".utf8)], withhold: true)
        #expect(!p.scrubber.isCut && String(decoding: p.out, as: UTF8.self) == "a [secret GH_TOKEN] b\n")
    }

    @Test func aDecodedValueAtTheVeryEndIsWithheldByFinish() {
        let spread = Data(Array(v.utf8).flatMap { [$0, 0] }.dropLast())
        let r = run([spread], withhold: true)
        #expect(r.scrubber.isCut && Data(r.out.filter { $0 != 0 }).range(of: Data(v.utf8)) == nil)
    }
}
