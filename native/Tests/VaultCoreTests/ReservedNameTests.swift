import Foundation
import Testing
@testable import VaultCore

/// The vault's own items (`_session`, `_policy`, `_audit`, `_pass`, the full pass journal) share the keychain service
/// with keys. A key name never starts with `_`, so no command (add, forget, rule, run, import, rename) can reach them.
@Suite struct ReservedNameTests {
    @Test(arguments: ["_session", "_policy", "_audit", "_receipts", "_store_root", "_pass", "_team", "_", "_A"])
    func internalNamesAreNotKeyNames(name: String) { #expect(!KeyName.isValid(name)) }

    @Test(arguments: ["GITHUB_TOKEN", "a", "A_", "A__B", "X1"])
    func ordinaryNamesStillAre(name: String) { #expect(KeyName.isValid(name)) }

    @Test func everyClassifiedAccountIsReserved() {
        for a in VaultItems.classified { #expect(!KeyName.isValid(a.name), "\(a.name)") }
    }

    @Test func dotEnvSkipsReservedNames() {
        #expect(DotEnv.parse("_policy=x\nGOOD=y\n") == ["GOOD": "y"])
    }

    /// `has NAME`: a vault item or a name that is not a key is "missing", and the keychain is never read for it.
    @Test func hasNeverReadsAVaultItemOrABadName() {
        var read: [String] = []
        let vault = ["GOOD": Data("v".utf8), "_pass.journal": Data("j".utf8), "_session": Data("s".utf8)]
        let look = { (n: String) -> Data? in read.append(n); return vault[n] }
        #expect(KeyName.has("GOOD", read: look))
        #expect(!KeyName.has("NOPE", read: look))
        for bad in ["_pass.journal", "_session", "_policy", "a b", "", "$(x)", "GOOD\n"] { #expect(!KeyName.has(bad, read: look), "\(bad)") }
        #expect(read == ["GOOD", "NOPE"])
    }
}
