import Foundation
import Testing
@testable import VaultCore

/// RT-13 (2): an unlocked value held by the app sits in pages that are locked out of swap and are zeroed with
/// memset_s when the value is let go, not left for the allocator to hand out again with the value still in them.
@Suite struct LockedSecretTests {
    @Test func holdsTheValueInLockedPagesAndZeroesThemOnWipe() {
        let s = LockedSecret(Data("PLANT-rt13-locked-value".utf8))
        #expect(s.count == 23)
        #expect(s.isLocked, "mlock refused a one-page buffer")
        #expect(s.string() == "PLANT-rt13-locked-value")
        #expect(!s.storageIsZero)

        s.wipe()
        #expect(s.storageIsZero, "the pages still hold the value after wipe")
        #expect(s.count == 0)
        #expect(s.string() == "")
        #expect(!s.isLocked)
        s.wipe()   // twice is harmless
        #expect(s.storageIsZero)
    }

    @Test func aStringValueIsCopiedInAndReadBackWhole() {
        let long = String(repeating: "x9", count: 5000)   // spans more than one page
        let s = LockedSecret(long)
        #expect(s.isLocked)
        #expect(s.string() == long)
        s.withBytes { #expect($0.count == 10000) }
        s.wipe()
        #expect(s.storageIsZero)
    }

    @Test func zeroHelpersClearBuffersInPlace() {
        var d = Data("PLANT-rt13-data".utf8)
        LockedSecret.zero(&d)
        #expect(d.count == 15 && d.allSatisfy { $0 == 0 })
        var b = Array("PLANT-rt13-bytes".utf8)
        LockedSecret.zero(&b)
        #expect(b.count == 16 && b.allSatisfy { $0 == 0 })
    }
}
