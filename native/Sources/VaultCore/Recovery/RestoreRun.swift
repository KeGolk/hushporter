import CryptoKit
import Foundation

/// What a restore did, in names and counts.
public struct RestoreReport: Equatable, Sendable {
    public var auditLines: [String]
    public var written: RestorePlan.Counts
    public var repin: [Repin.Line]
    public var startedNewReceiptLog: Bool
    /// Plain words for what this restore did not bring back and why.
    public var notRestored: [String]

    public func lines() -> [String] {
        var out = auditLines
        if out.isEmpty { out.append("nothing needed restoring: this vault already holds everything in the backup") }
        out += notRestored
        if startedNewReceiptLog { out.append("started a new receipt log (the old one is kept)") }
        out += RestoreRun.repinLines(repin)
        out.append("next: start the gate again, run hushporter agents connect, and hushporter team pull if you are in a team")
        return out
    }
}

/// Recovery spec section 5.1, steps 4 and 5, on a vault behind `RecoverySink`.
public enum RestoreRun {
    /// What restore never brings back, said once so the summary and the docs agree.
    public static let neverRestored = [
        "the audit chain key (_audit): this device starts its own chain",
        "the fingerprints cache: it is rebuilt from the programs on this device",
        "the login store's root key and counter: restore writes a new store",
    ]

    /// Re-pin: no pin is made by restore. A rule keeps the code hash it was bound to; the first use of each program on this
    /// Mac is compared with it, and a program whose hash differs asks once with Touch ID (the M7 changed path).
    public static func repinLines(_ lines: [Repin.Line]) -> [String] {
        guard !lines.isEmpty else { return [] }
        var out = ["re-pin report (nothing is pinned for you; rules stay bound to the code hash they were approved for):"]
        for l in lines {
            let what: String
            switch l.status {
            case .same: what = "same program, still approved"
            case .changed: what = "a different program is here: it asks once with Touch ID on first use"
            case .missing: what = "not installed here"
            case .unpinned: what = "no pin yet: it takes one on its next allowed run"
            }
            out.append("  \(l.key): \(l.program) \(what)")
        }
        let missing = Repin.missingNames(lines)
        if !missing.isEmpty { out.append("programs to install: " + missing.joined(separator: ", ")) }
        return out
    }

    /// Why `apply` wrote nothing, in one sentence.
    public struct Refused: Error, Equatable, Sendable, CustomStringConvertible {
        public let description: String
    }

    /// An attachment ID names immutable bytes. Validate the whole selection before returning any files to write.
    public static func missingAttachments(_ incoming: [Contents2.Attachment],
                                          existing: (AttachmentKey) throws -> Data?) throws -> [Contents2.Attachment] {
        var missing: [Contents2.Attachment] = []
        var seen: [AttachmentKey: Data] = [:]
        for file in incoming {
            let key = AttachmentKey(item: file.item, id: file.id)
            if let bytes = try seen[key] ?? existing(key) {
                guard bytes == file.data else {
                    throw Refused(description: "the backup has different bytes for the same attachment ID; nothing was restored")
                }
            } else {
                missing.append(file)
            }
            seen[key] = file.data
        }
        return missing
    }

    public static func apply(plan: RestorePlan, backup: Contents2, sink: RecoverySink, backupID: String,
                             fingerprint: (String) -> String?) throws -> RestoreReport {
        // Checked again against the vault as it is now, before the first write: a foreign backup nobody allowed, or a
        // plan made for another state of this vault, writes nothing.
        let live = try BackupCollector.snapshot(of: sink)
        let origin = BackupOrigin.of(backup.sealedBy, vault: live)
        guard !plan.refused, origin != .foreign || plan.allowsForeign else { throw Refused(description: BackupOrigin.refusal(vault: live)) }
        guard origin == plan.origin else { throw Refused(description: "this vault changed since the restore was planned, so nothing was restored; run restore again") }

        // This Mac keeps its own backup places: a disk path and volume UUID from another Mac mean nothing here.
        var policy = plan.policyAfter
        policy.fingerprints = (try sink.policy()).fingerprints
        policy.settings.backup = (try sink.policy()).settings.backup

        let items = backup.storeItems.filter { plan.itemsToWrite.contains($0.id) }
        let wanted = Set(plan.attachmentsToWrite)
        let files = try sink.attachmentsToRestore(backup.attachments.filter { wanted.contains(AttachmentKey(item: $0.item, id: $0.id)) })

        sink.audit(RestorePlan.auditStartLine(backupID: backupID))
        for n in plan.keysToWrite {
            guard let v = backup.keys[n] else { continue }
            try sink.putKey(n, v)
        }
        if !items.isEmpty || !files.isEmpty { try sink.commitStore(items: items, attachments: files) }
        if plan.accountsToWrite.contains("_honey") { try sink.saveHoney(plan.honeyAfter) }
        for a in plan.accountsToWrite {
            switch a {
            case "_team": if let d = backup.team?.owner { try sink.putAccount(a, d) }
            case "_team_local": if let d = backup.team?.local { try sink.putAccount(a, d) }
            case "_receipts": if let d = backup.receipts?.key { try sink.putAccount(a, d) }
            case "_recovery": if let r = backup.recovery { try sink.putAccount(a, try r.encoded()) }
            default: break   // _policy and _honey are written above and below; nothing else is ever in the list
            }
        }
        if plan.startsNewReceiptLog { try sink.startNewReceiptLog(oldHead: plan.oldReceiptsHead) }
        let before = try sink.policy()
        if plan.accountsToWrite.contains("_policy") || policy != before { try sink.savePolicy(policy) }
        for l in plan.auditLines(backupID: backupID) { sink.audit(l) }
        return RestoreReport(auditLines: plan.auditLines(backupID: backupID), written: plan.counts,
                             repin: Repin.report(policy, fingerprint: fingerprint), startedNewReceiptLog: plan.startsNewReceiptLog,
                             notRestored: neverRestored)
    }
}

/// Recovery spec section 3.2: open a backup and compare it with the live vault, writing nothing.
public struct DrillResult: Equatable, Sendable {
    public var backupDate: String
    public var counts: Contents2.Counts
    /// How many of each match the live vault by name and SHA-256 of the value, rule, item version and attachment hash.
    public var matching: Contents2.Counts
    public var changedKeys: Int
    public var changedLogins: Int

    /// "The backup from 9 Nov 21:04 opens. 29 keys, 41 rules, 3 relay consumers and 120 items match. 2 keys changed since then (next backup takes them)."
    public func summary() -> String {
        func n(_ v: Int, _ one: String, _ many: String) -> String { "\(v) \(v == 1 ? one : many)" }
        let m = matching
        var s = "The backup from \(backupDate) opens. \(n(m.keys, "key", "keys")), \(n(m.rules, "rule", "rules")), \(n(m.relayConsumers, "relay consumer", "relay consumers")) and \(n(m.logins, "item", "items")) match."
        var changed: [String] = []
        if changedKeys > 0 { changed.append(n(changedKeys, "key", "keys")) }
        if changedLogins > 0 { changed.append(n(changedLogins, "item", "items")) }
        if !changed.isEmpty { s += " \(changed.joined(separator: " and ")) changed since then (the next backup takes \(changed.count == 1 && changedKeys + changedLogins == 1 ? "it" : "them"))." }
        return s
    }
}

public enum RestoreDrill {
    /// A header date for people. A string that is not a date Hushporter writes is never shown as it is.
    public static func displayDate(_ created: String) -> String {
        guard let d = Backup2.parseTimestamp(created) else { return "an unknown date" }
        return displayDate(d)
    }

    public static func displayDate(_ d: Date) -> String {
        let o = DateFormatter()
        o.locale = Locale(identifier: "en_US_POSIX"); o.timeZone = .current; o.dateFormat = "d MMM HH:mm"
        return o.string(from: d)
    }

    /// Writes nothing. A backup that opened is a pass; differences only say what the next backup will take.
    public static func compare(backup: Contents2, header: Backup2Header, vault: RecoverySource) throws -> DrillResult {
        func sha(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }
        let live = try vault.keyValues()
        let livePolicy = try vault.policy()
        var matching = Contents2.Counts(keys: 0, rules: 0, relayConsumers: 0, logins: 0, attachments: 0, decoys: 0)
        var changedKeys = 0
        for (k, v) in backup.keys {
            if let l = live[k], sha(l) == sha(v) { matching.keys += 1 } else if live[k] != nil { changedKeys += 1 }
        }
        func same(_ a: KeyRule?, _ b: KeyRule?) -> Bool {
            guard var a, var b else { return false }
            a.lastUsed = nil; b.lastUsed = nil
            return a == b
        }
        for (k, r) in backup.policy.keys where same(r, livePolicy.keys[k]) { matching.rules += 1 }
        let relay = livePolicy.settings.relayConsumers ?? [:]
        for (k, r) in backup.policy.settings.relayConsumers ?? [:] where relay[k] == r { matching.relayConsumers += 1 }
        let liveItems = Dictionary(try vault.storeItems().map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var changedLogins = 0
        for i in backup.storeItems {
            if let l = liveItems[i.id], l == i { matching.logins += 1 } else if liveItems[i.id] != nil { changedLogins += 1 }
        }
        let liveFiles = Dictionary(try vault.attachments().map { ("\($0.item)/\($0.id)", sha($0.data)) }, uniquingKeysWith: { a, _ in a })
        for a in backup.attachments where liveFiles["\(a.item)/\(a.id)"] == sha(a.data) { matching.attachments += 1 }
        let liveHoney = Dictionary(try vault.honey().map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        for h in backup.honey where liveHoney[h.name] == h { matching.decoys += 1 }
        return DrillResult(backupDate: displayDate(header.created), counts: backup.counts, matching: matching,
                           changedKeys: changedKeys, changedLogins: changedLogins)
    }
}
