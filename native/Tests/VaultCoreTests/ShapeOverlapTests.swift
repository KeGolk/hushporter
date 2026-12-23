import Foundation
import Testing
@testable import VaultCore

/// 1.0.3: a long token that holds, by chance, the start of another listed kind is one token, marked whole. Marking one kind
/// after the other cut the inner one out first and let the rest of the outer one go (found by the suite's C32).
@Suite struct ShapeOverlapTests {
    static let run = String(repeating: "Ab3", count: 20)
    static let tokens = [
        "sntrys_" + run + "r8_" + String(run.prefix(30)) + "-tail_" + run,
        "glpat-" + run + ".hf_" + String(run.prefix(34)) + "_tail" + run,
        "whsec_" + String(run.prefix(10)) + "npm_" + String(run.prefix(36)) + "/tail/" + run,
        "ghs_" + run + "AIza" + String(run.prefix(35)) + ".tail." + run,
    ]

    @Test(arguments: tokens) func aTokenThatHoldsAnotherKindIsMarkedWhole(_ t: String) {
        let text = Data("{\"a\":\"\(t)\",\"b\":\"kept\"}".utf8)
        #expect(String(decoding: Shapes.redact(text, standIn: true), as: UTF8.self) == "{\"a\":\"[credential]\",\"b\":\"kept\"}")
        let cli = String(decoding: Shapes.redact(text), as: UTF8.self)
        #expect(cli.hasPrefix("{\"a\":\"[secret shape: ") && cli.hasSuffix("]\",\"b\":\"kept\"}") && !cli.contains("tail"))
    }

    @Test func tokensBesideEachOtherKeepTheirOwnMarks() {
        let text = Data("r8_\(Self.run.prefix(30)) hf_\(Self.run.prefix(34)),\(Self.tokens[0])".utf8)
        #expect(String(decoding: Shapes.redact(text), as: UTF8.self)
            == "[secret shape: replicate token] [secret shape: hugging face token],[secret shape: sentry token]")
    }
}
