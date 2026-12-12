import Foundation

/// H1: the order a handover keeps. Any process running as the user can sign a binary with the local identity
/// without a prompt (measured 2026-10-28), so the certificate check alone lets anything ask for the vault.
/// The person approves the move first; until they do, nothing is read or deleted.
public enum VaultMove {
    public enum Outcome: Equatable { case cancelled, moved(Int), failed(String) }

    /// `deliver` hands the items to the new build and returns nil, or why it failed; on failure they are restored.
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
            restore(items)
            cleanupStage()
            return .failed(why)
        }
        return .moved(items.count)
    }
}
