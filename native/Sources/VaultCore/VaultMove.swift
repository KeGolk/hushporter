import CryptoKit
import Foundation

/// H1: the order a handover keeps. Any process running as the user can sign a binary with the local identity
/// without a prompt (measured 2026-10-28), so the certificate check alone lets anything ask for the vault.
/// The person approves the move first; until they do, nothing is read or deleted.
public enum VaultMove {
    public enum Outcome: Equatable { case cancelled, moved(Int), failed(String) }

    /// `deliver` hands the items to the new build and returns nil, or why it failed; on failure they are restored.
    /// RT-03: deletes every item before the new build holds them, so a crash or SIGKILL in between loses the vault.
    @available(*, deprecated, message: "RT-03: deletes before the new build holds the items; use sendTwoPhase")
    public static func send(confirm: () -> Bool, read: () -> [String: Data], delete: (String) -> Void,
                            deliver: ([String: Data]) -> String?, restore: ([String: Data]) -> Void) -> Outcome {
        guard confirm() else { return .cancelled }
        let items = read()
        for a in items.keys { delete(a) }
        if let why = deliver(items) { restore(items); return .failed(why) }
        return .moved(items.count)
    }

    /// RT-03 crash-safe two-phase handover: stage all items into the successor's shadow store BEFORE deleting a single
    /// old item; only after stage verification succeeds are old items deleted and the staged store committed.
    /// If the process crashes during staging, 100% of original items remain intact.
    public static func sendTwoPhase(
        confirm: () -> Bool,
        read: () -> [String: Data],
        stage: ([String: Data]) -> String?,
        delete: (String) -> Void,
        commit: () -> String?,
        cleanupStage: () -> Void,
        restore: ([String: Data]) -> Void
    ) -> Outcome {
        guard confirm() else { return .cancelled }
        let items = read()
        if let why = stage(items) {
            cleanupStage()
            return .failed(why)
        }
        for a in items.keys { delete(a) }
        if let why = commit() {
            // The receiver keeps its staged copies until every real item is written and read back, so nothing is lost
            // here; the old build takes its items back as well.
            restore(items)
            cleanupStage()
            return .failed(why)
        }
        return .moved(items.count)
    }

    /// What the stage and the sender agree on: SHA-256 over every (account, value) pair in account order, each part
    /// length-prefixed. The receiver computes it from what it read back from its own keychain, the sender from what it
    /// read from its own, so a match proves the new build holds and can read every item.
    public static func digest(_ items: [String: Data]) -> String {
        var h = SHA256()
        for a in items.keys.sorted() {
            let name = Data(a.utf8), value = items[a] ?? Data()
            for part in [name, value] {
                var n = UInt64(part.count).bigEndian
                h.update(data: Data(bytes: &n, count: 8)); h.update(data: part)
            }
        }
        return h.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// The first line a two-phase sender writes, so a receiver tells it from a 1.0.x sender (which writes only JSON).
    public static let header = "HPMOVE2"

    /// What a receiver keeps when the sender's line ends without "commit" (the sender died or was killed). The sender
    /// deletes only after the stage matched. An item still there (`present`: it reads as another build's) was never
    /// deleted, so its staged copy is dropped and the sender keeps it. An item that is gone exists only as the staged
    /// copy, so that one is committed. The accounts to commit, sorted; none when the sender never deleted anything.
    public static func orphanCommit(present: [String: Bool]) -> [String] {
        present.filter { !$0.value }.keys.sorted()
    }
}
