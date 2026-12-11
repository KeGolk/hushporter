import Foundation
import Testing
@testable import VaultCore

/// Recovery spec 6.5 at the format level: a random vault value V, the passphrase P and the kit code S never appear in
/// a sealed backup in any form the scrubber knows (plain, base64, hex, URL-encoded; S grouped and ungrouped), while
/// the plaintext the file opens to holds V (the positive control: the search would have found it).
struct BackupLeakTests {
    typealias Fx = RecoveryFixture

    static func forms(_ s: String) -> [Data] {
        let d = Data(s.utf8)
        var out = [d, Data(d.base64EncodedString().utf8), Data(d.map { String(format: "%02x", $0) }.joined().utf8),
                   Data(d.map { String(format: "%02X", $0) }.joined().utf8)]
        if let u = s.addingPercentEncoding(withAllowedCharacters: .alphanumerics) { out.append(Data(u.utf8)) }
        return out
    }

    @Test func aSealedBackupHoldsNoValuePassphraseOrKitCode() throws {
        let v = "hp-planted-" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let p = "hp-pass-" + UUID().uuidString + " čćžšđ"
        let st = try Fx.state(phrase: p)
        let s = Fx.code(st)
        var c = try Fx.full(recovery: st)
        c.keys["PLANTED_KEY"] = Data(v.utf8)
        let file = try Backup2.seal(c, writer: BackupWriter(st), appVersion: "0.4.61", now: Fx.when)
        var needles = Self.forms(v) + Self.forms(p) + Self.forms(s)
        needles += Self.forms(s.replacingOccurrences(of: "-", with: ""))
        for n in needles { #expect(file.range(of: n) == nil, "a sealed backup holds a planted string in some form") }
        // Positive control: the same search finds V in what the file opens to.
        let o = try Backup2.open(file, passphrase: p, kitCode: s, bounds: Fx.cheap)
        let plain = try Backup2.plistEncoder.encode(o.contents)
        #expect(plain.range(of: Data(v.utf8)) != nil, "the control did not find the planted value in the plaintext")
        #expect(o.contents.keys["PLANTED_KEY"] == Data(v.utf8))
    }
}
