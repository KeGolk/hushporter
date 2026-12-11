import CryptoKit
import Foundation
import VaultCore

/// S18: the audit log's chain head is signed with a key that lives in the keychain, readable only by this build (and
/// handed over to the next). `audit verify` walks the chain and checks the head.
enum AuditChain {
    static let account = "_audit"

    static func key(create: Bool) -> SymmetricKey? {
        if let d = Keychain.read(account) { return SymmetricKey(data: d) }
        guard create else { return nil }
        let k = SymmetricKey(size: .bits256)
        try? Keychain.write(account, k.withUnsafeBytes { Data($0) }, label: "hushporter: audit signing key")
        return Keychain.read(account).map { SymmetricKey(data: $0) }
    }

    /// Only the installed build signs: a development build's keychain item would belong to the wrong binary.
    static func install() {
        guard Proc.realPath(getpid()) == Handover.installed else { return }
        Audit.headSigner = { msg in key(create: true).map { Data(HMAC<SHA256>.authenticationCode(for: msg, using: $0)) } }
    }

    static func verify() -> Never {
        let dir = Audit.dir
        let data = (try? Data(contentsOf: dir.appendingPathComponent("audit.jsonl"))) ?? Data()
        let head = (try? Data(contentsOf: dir.appendingPathComponent("audit.head"))).flatMap { try? JSONDecoder().decode(Audit.Head.self, from: $0) }
        let k = key(create: false)
        let v = Audit.verify(data, head: head) { h in
            guard let k, let mac = Data(hexString: h.mac) else { return false }
            return HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: Audit.Head.message(end: h.end, hash: h.hash), using: k)
        }
        var problems: [String] = []
        if let b = v.brokenAt { problems.append("the chain breaks at line \(b): a line was changed, removed or added by hand") }
        if let p = v.headProblem { problems.append(p) }
        // The key exists only once a signed line was written: a log with no chained lines now was emptied or replaced.
        if k != nil, v.lines == v.legacy { problems.append("the log has no signed lines, but this vault has signed some: it was emptied or replaced") }
        print("\(v.lines) lines, \(v.legacy) from before the chain (0.4.15 and older)"
              + (v.signedThrough.map { ", signed through line \($0)" } ?? "")
              + (v.signedThrough.map { v.lines > $0 ? " (\(v.lines - $0) later lines not signed yet: the gate's, or written while an install moved the key; the next signed write covers them)" : "" } ?? ""))
        if problems.isEmpty { print("audit log intact"); exit(0) }
        for p in problems { print("TAMPERED: \(p)") }
        exit(1)
    }
}

extension Data {
    init?(hexString s: String) {
        guard s.count % 2 == 0 else { return nil }
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            guard let b = UInt8(s[i..<j], radix: 16) else { return nil }
            d.append(b); i = j
        }
        self = d
    }
}
