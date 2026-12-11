import Foundation
import Testing
@testable import VaultCore

struct VaultMoveTests {
    final class Vault {
        var items: [String: Data] = ["GITHUB_TOKEN": Data("v1".utf8), "_policy": Data("{}".utf8)]
        var reads = 0, deletes = 0, delivered: [String: Data]?
    }

    func run(_ v: Vault, confirm: Bool, deliver: String? = nil) -> VaultMove.Outcome {
        VaultMove.send(confirm: { confirm },
                       read: { v.reads += 1; return v.items },
                       delete: { v.deletes += 1; v.items[$0] = nil },
                       deliver: { v.delivered = $0; return deliver },
                       restore: { for (k, d) in $0 { v.items[k] = d } })
    }

    @Test func cancelTouchesNothing() {
        let v = Vault()
        #expect(run(v, confirm: false) == .cancelled)
        #expect(v.reads == 0 && v.deletes == 0 && v.delivered == nil && v.items.count == 2)
    }

    @Test func approvedMovesEverything() {
        let v = Vault()
        #expect(run(v, confirm: true) == .moved(2))
        #expect(v.items.isEmpty && v.delivered?.count == 2)
    }

    @Test func refusedDeliveryRestores() {
        let v = Vault()
        #expect(run(v, confirm: true, deliver: "refused") == .failed("refused"))
        #expect(v.items.count == 2)
    }
}
