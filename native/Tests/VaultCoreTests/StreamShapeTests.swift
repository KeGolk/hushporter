import Foundation
import Testing
@testable import VaultCore

/// Stand-in 7.5: a stream gives what the whole body would give, however it is cut into chunks. Every credential shape at
/// its greatest length: a hold that is shorter than the longest match lets the end of it out (found 2026-12-21 in the
/// reference, where `sk-svcacct-` and 248 characters are 259 and the hold was 255).
@Suite struct StreamShapeTests {
    static let longest: [(String, Character, Int)] = [
        ("ghp_", "a", 252), ("github_pat_", "a", 245), ("glpat-", "a", 250), ("xoxb-", "a", 251), ("sk-proj-", "a", 248),
        ("sk-svcacct-", "a", 248), ("sk-admin-", "a", 248), ("sk-ant-", "a", 248), ("sk-None-", "a", 248), ("sk_live_", "a", 248),
        ("rk_test_", "a", 248), ("whsec_", "a", 250), ("ya29.", "a", 251), ("xapp-", "a", 251), ("glagent-", "a", 245),
        ("pypi-AgEIcHlwaS5vcmc", "a", 230), ("ATATT3", "a", 250), ("dp.audit.", "a", 240), ("sntrys_", "a", 245),
        ("sk.eyJ", "a", 250), ("hvs.", "a", 250), ("tskey-", "a", 245),
        ("ghs_", "a", 2044), ("ghs_1_eyJ.", "b", 2034), ("cfut_", "a", 250), ("cfoat_", "a", 250),
        ("ghu_1_eyJ.", "c", 2500), ("tskey-", "d", 2400), ("xapp-", "e", 3000), ("AQ.Ab", "f", 2100), ("sb_secret_", "g", 2200),
        ("dckr_oat_", "h", 2050), ("glrtr-", "i", 2000), ("sk_org_", "j", 2600), ("sk-proj-", "k", 5000),
    ]

    @Test(arguments: [1, 3, 255, 256, 4096]) func greatestLength(chunk: Int) {
        for (prefix, c, n) in Self.longest {
            let body = Data("{\"key\":\"\(prefix)\(String(repeating: c, count: n))\", \"more\":\"\(String(repeating: "word ", count: 80))\"}".utf8)
            let s = Scrubber(secrets: [("K", "short-value-1")], shapes: true, standIn: true)
            var out = Data(), at = 0
            while at < body.count { out += s.feed(body[at..<min(body.count, at + chunk)]); at += chunk }
            out += s.finish()
            let text = String(decoding: out, as: UTF8.self)
            #expect(text.hasPrefix("{\"key\":\"[credential]\", \"more\""), "\(prefix) in chunks of \(chunk): \(text.prefix(60))")
        }
    }
}
