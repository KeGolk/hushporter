import Foundation
import Testing
@testable import VaultCore

/// 2026-10-29: the app's keychain reads were refused (CSSMERR_CSP_OPERATION_AUTH_DENIED) and read as an empty vault:
/// the window showed no keys, and any setting saved then would have written an empty policy over the real rules.
struct PolicyReadTests {
    let dec = JSONDecoder()
    func stored() throws -> Data {
        var p = Policy(); p.keys["GITHUB_TOKEN"] = KeyRule(mode: .automatic, programs: ["/usr/bin/curl"])
        return try JSONEncoder().encode(p)
    }

    @Test func aRefusedReadIsUnreadableNotEmpty() {
        let p = Policy.load(.refused(-2147416032)) { try dec.decode(Policy.self, from: $0) }
        #expect(p.unreadable)
        #expect(!Policy.maySave(p, now: .refused(-2147416032)))
    }

    @Test func aSaveAfterARefusedReadIsRefusedEvenOnceTheReadWorksAgain() throws {
        var p = Policy.load(.refused(-2147416032)) { try dec.decode(Policy.self, from: $0) }
        p.settings.checkOnOpen = false   // a toggle in the window
        let data = try stored()
        #expect(!Policy.maySave(p, now: .value(data)))
    }

    @Test func aPolicyThatDoesNotDecodeIsUnreadable() {
        let p = Policy.load(.value(Data("{not json".utf8))) { try dec.decode(Policy.self, from: $0) }
        #expect(p.unreadable && !Policy.maySave(p, now: .value(Data())))
    }

    /// Controls: a clean read keeps its keys and saves; a missing one is a fresh vault and saves; the flag is never stored.
    @Test func cleanAndMissingReadsSave() throws {
        let data = try stored()
        let p = Policy.load(.value(data)) { try dec.decode(Policy.self, from: $0) }
        #expect(!p.unreadable && p.keys["GITHUB_TOKEN"] != nil && Policy.maySave(p, now: .value(data)))
        let fresh = Policy.load(.missing) { try dec.decode(Policy.self, from: $0) }
        #expect(!fresh.unreadable && fresh.keys.isEmpty && Policy.maySave(fresh, now: .missing))
        var flagged = Policy(); flagged.unreadable = true
        let encoded = String(decoding: try JSONEncoder().encode(flagged), as: UTF8.self)
        #expect(!encoded.contains("unreadable"))
        // A refusal now stops even a clean policy: the item is not this build's to replace.
        #expect(!Policy.maySave(p, now: .refused(-25293)))
    }
}
