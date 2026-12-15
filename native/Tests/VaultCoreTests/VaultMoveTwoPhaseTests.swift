import Foundation
import Testing
@testable import VaultCore

/// RT-03: the vault move deletes the old build's items only after the new build staged every one and its digest of
/// what it read back matches; a receiver killed before that leaves the old vault whole.
@Suite struct VaultMoveTwoPhaseTests {
    final class Old {
        var items: [String: Data] = ["A": Data("1".utf8), "B": Data("2".utf8), "_policy": Data("{}".utf8)]
        var log: [String] = []
    }

    func move(_ o: Old, stage: @escaping ([String: Data]) -> String?, commit: @escaping () -> String? = { nil }) -> VaultMove.Outcome {
        VaultMove.sendTwoPhase(confirm: { true }, read: { o.items },
                               stage: { o.log.append("stage \(o.items.count)"); return stage($0) },
                               delete: { o.log.append("delete \($0)"); o.items[$0] = nil },
                               commit: { o.log.append("commit"); return commit() },
                               cleanupStage: { o.log.append("cleanup") },
                               restore: { for (k, d) in $0 { o.items[k] = d } })
    }

    @Test func aReceiverKilledBetweenStageAndConfirmLeavesEveryOldItem() {
        let o = Old(), before = o.items
        // The receiver staged, then died before it wrote its digest: the sender reads no confirmation.
        #expect(move(o, stage: { _ in "the new build did not confirm it holds every item" }) == .failed("the new build did not confirm it holds every item"))
        #expect(o.items == before)
        #expect(o.log == ["stage 3", "cleanup"])
    }

    @Test func theOldVaultHoldsEveryItemWhileTheReceiverStages() {
        let o = Old()
        var heldWhileReceiverRan: Int?
        #expect(move(o, stage: { _ in heldWhileReceiverRan = o.items.count; return nil }) == .moved(3))
        #expect(heldWhileReceiverRan == 3)
        #expect(o.log == ["stage 3", "delete A", "delete B", "delete _policy", "commit"] || o.log.first == "stage 3" && o.log.last == "commit")
        #expect(o.items.isEmpty)
    }

    @Test func aFailedCommitGivesTheOldBuildItsItemsBack() {
        let o = Old(), before = o.items
        #expect(move(o, stage: { _ in nil }, commit: { "the new build could not commit the items" }) == .failed("the new build could not commit the items"))
        #expect(o.items == before)
    }

    @Test func theDigestCoversEveryNameAndValueWithoutAmbiguity() {
        let a = ["ab": Data("c".utf8)], b = ["a": Data("bc".utf8)]
        #expect(VaultMove.digest(a) != VaultMove.digest(b))
        #expect(VaultMove.digest(["x": Data("1".utf8), "y": Data("2".utf8)]) == VaultMove.digest(["y": Data("2".utf8), "x": Data("1".utf8)]))
        #expect(VaultMove.digest(["x": Data("1".utf8)]) != VaultMove.digest(["x": Data("2".utf8)]))
        #expect(VaultMove.digest([:]).count == 64)
    }

    @Test func anOrphanedStageCommitsOnlyWhatTheSenderNoLongerHolds() {
        #expect(VaultMove.orphanCommit(present: ["A": true, "B": true]) == [])
        #expect(VaultMove.orphanCommit(present: ["B": false, "A": false]) == ["A", "B"])
        #expect(VaultMove.orphanCommit(present: ["A": true, "B": false]) == ["B"])
    }

    @Test func theInstalledBuildMovesTheVaultInTwoPhases() throws {
        let src = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/hushporter/Handover.swift")
        let text = try String(contentsOf: src, encoding: .utf8)
        #expect(text.contains("VaultMove.sendTwoPhase("))
        #expect(!text.contains("VaultMove.send("))
    }
}
