import Foundation
import VaultCore

/// `hushporter receipts reset`: starts a new receipt log after Touch ID. The gate will not start on a log that no longer
/// verifies (SPEC 9), since the quotas it rebuilds from the log could be given back by cutting lines; and a quota that
/// spans restarts is renewed only this way. The old log stays beside it under a new name, the head in the keychain is
/// cleared, and the receipt key is kept. Every key's quota starts over, which is why it asks. The panel says which
/// case it is from the log itself (the gate's check, `ReceiptChain`), never from what the caller says.
@MainActor
enum ReceiptReset {
    static func run() -> Never {
        let dir = Audit.dir.appendingPathComponent("gate")
        let log = dir.appendingPathComponent("receipts.jsonl")
        let data = (try? Data(contentsOf: log)) ?? Data()
        let lines = data.split(separator: 0x0A).count
        let head = ReceiptVault.head()
        // No key: nothing can show the log is whole, so it is treated as not verifying.
        let intact = ReceiptVault.storedKey().map { ReceiptChain.broken(data, key: $0, head: head) == nil } ?? false
        guard FileManager.default.fileExists(atPath: log.path) || head != nil else { print("hushporter: there is no receipt log to start over"); exit(0) }
        if gateAnswers(dir) { fail("a gate is running on this log; stop it first, then run: hushporter receipts reset", code: 75) }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyyMMdd-HHmmss"
        let kept = "receipts-\(f.string(from: Date())).jsonl"
        let ok = ConfirmFlow.present(
            symbol: "list.bullet.rectangle", title: "Start a new receipt log?",
            subtitle: intact ? "Every key's quota starts over. The current log is kept."
                : "The gate's receipt log no longer matches what the keychain recorded, so a line was changed, cut or replaced. Starting a new log lets the gate run again, and every key's quota starts over.",
            rows: [("Folder", "~/.local/state/hushporter/gate"),
                   ("Log", "receipts.jsonl, \(lines) lines" + (head.map { ", \($0.count) recorded" } ?? "")),
                   ("Kept as", kept)],
            action: "Start New Log", reason: "start a new receipt log for the gate", destructive: true)
        guard ok else { Audit.log(.init(kind: "rule", outcome: "cancelled", reason: "receipt log reset not approved")); print("hushporter: the receipt log is unchanged"); exit(1) }
        if FileManager.default.fileExists(atPath: log.path) {
            do { try FileManager.default.moveItem(at: log, to: dir.appendingPathComponent(kept)) } catch { fail("could not move the old log aside: \(error.localizedDescription)") }
        }
        ReceiptVault.clearHead()
        Audit.log(.init(kind: "rule", outcome: "allowed", reason: "new receipt log (the old one \(intact ? "verified" : "did not verify"), kept as \(kept), \(lines) lines); quotas start over"))
        print("hushporter: a new receipt log starts with the next gate; the old one is \(dir.appendingPathComponent(kept).path)")
        exit(0)
    }

    /// Whether a gate still answers on the port this state folder's manifest names.
    static func gateAnswers(_ dir: URL) -> Bool {
        guard let d = try? Data(contentsOf: dir.appendingPathComponent("manifest.json")),
              let m = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let port = m["port"] as? Int, (1...65535).contains(port) else { return false }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = in_port_t(UInt16(port).bigEndian); a.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } } == 0
    }
}
