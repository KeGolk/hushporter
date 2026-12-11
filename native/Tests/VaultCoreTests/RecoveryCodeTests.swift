import Foundation
import Testing
@testable import VaultCore

/// Recovery spec section 6.1, "Code". All secrets here are fixed or random test values.
struct RecoveryCodeTests {
    static func secret(_ seed: UInt8) -> RecoveryCode.Secret {
        RecoveryCode.Secret(bytes: Data((0..<16).map { seed &+ UInt8($0) &* 7 }))!
    }

    @Test func roundTripOfRandomAndFixedSecrets() throws {
        for s in (0..<20).map({ _ in RecoveryCode.generate() }) + [Self.secret(0), Self.secret(255)] {
            let text = RecoveryCode.format(s)
            #expect(text.range(of: "^H1(-[0-9A-HJKMNP-TV-Z]{5}){6}$", options: .regularExpression) != nil)
            #expect(try RecoveryCode.parse(text) == s)
        }
    }

    @Test func thePrintedShapeIsSixGroupsOfFive() {
        let s = Self.secret(3)
        #expect(RecoveryCode.groups(s).count == 6)
        #expect(RecoveryCode.groups(s).allSatisfy { $0.count == 5 })
        #expect(RecoveryCode.format(s) == "H1-" + RecoveryCode.groups(s).joined(separator: "-"))
    }

    @Test func everySingleCharacterChangeIsCaught() {
        for seed in [UInt8(0), 41, 200] {
            let payload = RecoveryCode.payload(Self.secret(seed))
            for i in 0..<payload.count {
                for c in RecoveryCode.alphabet where c != payload[i] {
                    var p = payload
                    p[i] = c
                    #expect(throws: RecoveryCode.Failure.self, "seed \(seed) position \(i)") { try RecoveryCode.parse("H1-" + String(p)) }
                }
            }
        }
    }

    @Test func everyAdjacentSwapIsCaught() {
        for seed in [UInt8(0), 41, 200] {
            let payload = RecoveryCode.payload(Self.secret(seed))
            for i in 0..<payload.count - 1 where payload[i] != payload[i + 1] {
                var p = payload
                p.swapAt(i, i + 1)
                #expect(throws: RecoveryCode.Failure.self, "seed \(seed) swap \(i)") { try RecoveryCode.parse("H1-" + String(p)) }
            }
        }
    }

    @Test func aTypoSaysTypoBeforeAnyKeyWork() {
        var p = RecoveryCode.payload(Self.secret(9))
        p[3] = p[3] == "A" ? "B" : "A"
        #expect(throws: RecoveryCode.Failure.typo) { try RecoveryCode.parse("H1-" + String(p)) }
        #expect(RecoveryCode.Failure.typo.description == "the kit code has a typo in it")
    }

    @Test func forgivingReading() throws {
        // A secret whose code has both a 0 and a 1 in it, so the aliases have something to read.
        let s = (0...255).map { Self.secret(UInt8($0)) }.first { s in
            let g = RecoveryCode.groups(s).joined()
            return g.contains("0") && g.contains("1")
        }!
        let canonical = RecoveryCode.format(s)
        let alias = canonical.replacingOccurrences(of: "1", with: "l").replacingOccurrences(of: "0", with: "o")
        #expect(try RecoveryCode.parse(alias) == s)
        #expect(try RecoveryCode.parse(alias.lowercased()) == s)
        #expect(try RecoveryCode.parse(canonical.replacingOccurrences(of: "1", with: "I").replacingOccurrences(of: "0", with: "O")) == s)
        #expect(try RecoveryCode.parse(canonical.replacingOccurrences(of: "-", with: " ")) == s)
        #expect(try RecoveryCode.parse(canonical.replacingOccurrences(of: "-", with: "")) == s)
        #expect(try RecoveryCode.parse("  " + canonical.replacingOccurrences(of: "-", with: " - ").lowercased() + "\n") == s)
        #expect(try RecoveryCode.parse(canonical.replacingOccurrences(of: "-", with: "\u{2013}")) == s)
    }

    @Test func wrongVersionLengthAndCharactersAreRefused() {
        let good = RecoveryCode.format(Self.secret(5))
        #expect(throws: RecoveryCode.Failure.wrongVersion) { try RecoveryCode.parse("H2" + good.dropFirst(2)) }
        #expect(throws: RecoveryCode.Failure.wrongVersion) { try RecoveryCode.parse("G1" + good.dropFirst(2)) }
        #expect(throws: RecoveryCode.Failure.wrongVersion) { try RecoveryCode.parse(String(good.dropFirst(3))) }
        #expect(throws: RecoveryCode.Failure.wrongLength(29)) { try RecoveryCode.parse(String(good.dropLast())) }
        #expect(throws: RecoveryCode.Failure.wrongLength(31)) { try RecoveryCode.parse(good + "A") }
        #expect(throws: RecoveryCode.Failure.wrongLength(0)) { try RecoveryCode.parse("") }
        var chars = Array(good)
        chars[5] = "U"
        #expect(throws: RecoveryCode.Failure.badCharacter(position: 3)) { try RecoveryCode.parse(String(chars)) }
        chars[5] = "!"
        #expect(throws: RecoveryCode.Failure.self) { try RecoveryCode.parse(String(chars)) }
    }

    @Test func aMessageNeverEchoesTheTypedCode() {
        let good = RecoveryCode.format(Self.secret(5))
        for text in [good + "A", String(good.dropLast()), "H1-" + String(good.dropFirst(3)).replacingOccurrences(of: "A", with: "U")] {
            do { _ = try RecoveryCode.parse(text) } catch {
                let msg = "\(error)"
                #expect(!msg.contains(RecoveryCode.groups(Self.secret(5))[0]))
            }
        }
    }

    @Test func theSecretNeverPrintsItself() {
        let s = Self.secret(77)
        let hex = s.bytes.map { String(format: "%02x", $0) }.joined()
        #expect(!"\(s)".contains(hex) && !String(reflecting: s).contains(RecoveryCode.groups(s)[0]))
    }

    @Test func confirmingGroupsFromThePaper() {
        let s = Self.secret(12)
        let g = RecoveryCode.groups(s)
        #expect(RecoveryCode.groupMatches(g[1], index: 2, of: s))
        #expect(RecoveryCode.groupMatches(g[4].lowercased(), index: 5, of: s))
        #expect(!RecoveryCode.groupMatches(g[1], index: 5, of: s))
        #expect(!RecoveryCode.groupMatches(g[1], index: 0, of: s) && !RecoveryCode.groupMatches(g[1], index: 7, of: s))
    }

    @Test func vaultIDIsFourGroupsOfFourHex() {
        let id = VaultID.generate()
        #expect(id.hex.count == 16 && id.display.count == 19 && id.short.count == 4)
        #expect(id.display.range(of: "^[0-9A-F]{4}(-[0-9A-F]{4}){3}$", options: .regularExpression) != nil)
        #expect(VaultID(hex: id.hex) == id && VaultID(hex: id.hex.uppercased()) == id)
        #expect(VaultID(hex: "xyz") == nil && VaultID(hex: String(id.hex.dropLast())) == nil)
        // Fullwidth hex digits pass Character.isHexDigit; a backup header carrying them must be refused, not crash.
        #expect(VaultID(hex: String(repeating: "\u{FF21}", count: 16)) == nil)
        #expect(VaultID(hex: String(repeating: "\u{FF10}", count: 16)) == nil)
        #expect(BackupName.parse("hushporter-\u{0662}0261208-120000-ABCD.hpbackup") == nil, "an Arabic-Indic digit is not a name of ours")
        #expect(Set((0..<50).map { _ in VaultID.generate() }).count == 50)
        let fixed = VaultID(bytes: Data(0xa0..<0xa8))!
        #expect(fixed.display == "A0A1-A2A3-A4A5-A6A7" && fixed.short == "A0A1")
    }

    @Test func vaultIDRoundTripsAsAString() throws {
        let id = VaultID.generate()
        let data = try JSONEncoder().encode([id])
        #expect(String(decoding: data, as: UTF8.self) == "[\"\(id.hex)\"]")
        #expect(try JSONDecoder().decode([VaultID].self, from: data) == [id])
    }
}
