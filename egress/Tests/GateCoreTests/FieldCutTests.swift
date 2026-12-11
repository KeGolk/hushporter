import Foundation
import Testing
@testable import GateCore

/// Stand-in 7.5 (C36): a key's withhold_fields cut from its responses, buffered or streamed, the quotes kept.
struct FieldCutTests {
    func cut(_ body: String, _ names: [String] = ["value", "secret"], pieces: Int? = nil) -> (String, Bool) {
        let c = FieldCut(names: names)
        var out = Data()
        let b = Array(body.utf8)
        let step = pieces ?? max(1, b.count)
        var i = 0
        while i < b.count { out.append(c.feed(Data(b[i..<min(b.count, i + step)]))); i += step }
        out.append(c.finish())
        return (String(decoding: out, as: UTF8.self), c.cut)
    }

    @Test func theNamedStringsAreCutAndNothingElse() {
        let body = #"{"result":{"id":"tok1","value":"cf-abc\"def","Secret" : "s3"},"valued":"keep","x":"value","n":{"value":7}}"#
        let want = #"{"result":{"id":"tok1","value":"[credential]","Secret" : "[credential]"},"valued":"keep","x":"value","n":{"value":7}}"#
        for p in [nil, 1, 2, 5, 7] {
            let (out, hit) = cut(body, pieces: p)
            #expect(out == want && hit, "pieces \(String(describing: p)): \(out)")
        }
    }

    @Test func escapedNamesMatchAndOtherEscapesDoNot() {
        #expect(cut(#"{"value":"x","VALUE":"y"}"#).0 == #"{"value":"[credential]","VALUE":"[credential]"}"#)
        #expect(cut(#"{"val\nue":"x"}"#).0 == #"{"val\nue":"x"}"#)
    }

    @Test func spacingAndBoundsAndAnUnclosedValue() {
        #expect(cut("{\"value\"\n\t : \r\n\"x\"}").0 == "{\"value\"\n\t : \r\n\"[credential]\"}")
        #expect(cut(#"{"value":"no end"#).0 == #"{"value":"[credential]"#)
        let far = "{\"value\"" + String(repeating: " ", count: 257) + ":\"x\"}"
        #expect(cut(far).0 == far)
        let (clean, hit) = cut(#"{"a":"b"}"#)
        #expect(clean == #"{"a":"b"}"# && !hit)
        // Event-stream text is cut too: the body is never parsed.
        #expect(cut("data: {\"value\":\"t\"}\n\n", pieces: 3).0 == "data: {\"value\":\"[credential]\"}\n\n")
    }
}
