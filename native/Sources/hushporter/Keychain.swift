import AppKit
import CoreGraphics
import Foundation
import Security
import VaultCore

/// The login keychain, file-based (the data-protection keychain needs entitlements an ad-hoc binary lacks). An item
/// this binary creates trusts only this binary (its code hash), so `security find-generic-password -w` from any
/// script brings up macOS's own prompt, and a modified copy of this binary is not trusted either.
enum Keychain {
    static let service = "hushporter"
    static let policyAccount = "_policy"
    static let sessionAccount = "_session"

    enum Failure: Error, CustomStringConvertible {
        case status(OSStatus, String)
        case message(String)
        var description: String {
            switch self {
            case .status(let s, let what):
                let msg = SecCopyErrorMessageString(s, nil) as String? ?? "status \(s)"
                return "\(what): \(msg)"
            case .message(let m): return m
            }
        }
    }

    private static func base(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecUseDataProtectionKeychain as String: false]
    }

    /// Reads without ever showing a prompt: an item this binary does not own reads as missing.
    static func read(_ account: String) -> Data? {
        if case .value(let d) = stored(account) { return d }
        return nil
    }

    /// The read, told apart: not there at all, or there and refused to this build (another build's item, a denied
    /// access list). The policy must not treat a refusal as an empty vault.
    static func stored(_ account: String) -> Policy.Stored {
        #if DEBUG
        // Review samples and tests: the policy read as a refused one, without touching any keychain item.
        if account == policyAccount, ProcessInfo.processInfo.environment["HUSHPORTER_TEST_POLICY_REFUSED"] == "1" { return .refused(-2147416032) }
        #endif
        var q = base(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        let previous = interaction(false)
        defer { _ = interaction(previous) }
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s == errSecSuccess, let d = out as? Data { return .value(d) }
        return s == errSecItemNotFound ? .missing : .refused(s)
    }

    /// Replaces the item. Delete then add, so the new item's access list is this binary alone.
    static func write(_ account: String, _ data: Data, label: String? = nil) throws {
        delete(account)
        var q = base(account)
        q[kSecValueData as String] = data
        q[kSecAttrLabel as String] = label ?? "hushporter: \(account)"
        q[kSecAttrDescription as String] = "Hushporter vault"
        let s = SecItemAdd(q as CFDictionary, nil)
        guard s == errSecSuccess else { throw Failure.status(s, "store \(account)") }
    }

    /// Atomic one-use marker for one already approved release. A concurrent caller gets duplicate-item.
    static func claimPreview(_ id: UUID) -> Bool {
        let account = "_cf-window/used/" + id.uuidString.lowercased()
        var q = base(account)
        q[kSecValueData as String] = Data([1])
        q[kSecAttrLabel as String] = "Hushporter: trial release attempted"
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }

    /// Changes an existing item's data in place, keeping its access list; adds it when missing. For values written
    /// often (the store counter), where a crash between `write`'s delete and add would lose the item.
    static func update(_ account: String, _ data: Data, label: String) throws {
        let s = SecItemUpdate(base(account) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if s == errSecItemNotFound { return try write(account, data, label: label) }
        guard s == errSecSuccess else { throw Failure.status(s, "update \(account)") }
    }

    @discardableResult
    static func delete(_ account: String) -> Bool {
        SecItemDelete(base(account) as CFDictionary) == errSecSuccess
    }

    /// Account names of the vault's keys (attributes only, no secret read, no prompt); `_` items are Hushporter's own.
    static func accounts() -> [String] { allAccounts().filter { !$0.hasPrefix("_") } }

    /// Every item in the service, Hushporter's own `_` items included: what a handover must move.
    static func allAccounts() -> [String] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecUseDataProtectionKeychain as String: false,
                                kSecReturnAttributes as String: true,
                                kSecMatchLimit as String: kSecMatchLimitAll]
        q[kSecReturnData as String] = false
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let rows = out as? [[String: Any]] else { return [] }
        return rows.compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
    }

    @available(macOS, deprecated: 10.10)
    private static func setInteraction(_ on: Bool) -> Bool {
        var was: DarwinBoolean = true
        SecKeychainGetUserInteractionAllowed(&was)
        SecKeychainSetUserInteractionAllowed(on)
        return was.boolValue
    }

    private static func interaction(_ on: Bool) -> Bool { setInteraction(on) }
}

/// Policy and secrets, read and written only through this binary.
enum Store {
    /// A refused or undecodable read gives an `unreadable` policy with no keys, never a fresh one.
    static func policy() -> Policy {
        #if DEBUG
        // Tests and samples: rules from a file, so a debug build never reads the installed build's keychain items.
        if let f = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_POLICY_FILE"] {
            guard let p = (try? Data(contentsOf: URL(fileURLWithPath: f))).flatMap({ try? JSONDecoder.iso.decode(Policy.self, from: $0) }) else {
                fail("HUSHPORTER_TEST_POLICY_FILE \(f) is not a policy", code: 78)
            }
            return p
        }
        #endif
        return Policy.load(Keychain.stored(Keychain.policyAccount)) { try JSONDecoder.iso.decode(Policy.self, from: $0) }
    }

    static let unreadableMessage = "this build cannot read the vault; run ./install.sh again"

    /// Refuses to write a stand-in for a policy it could not read, or while the keychain refuses the read: either
    /// would replace the real rules with an empty set.
    static func save(_ p: Policy) throws {
        guard Policy.maySave(p, now: Keychain.stored(Keychain.policyAccount)) else { throw Keychain.Failure.message(unreadableMessage) }
        try Keychain.write(Keychain.policyAccount, JSONEncoder.iso.encode(p), label: "hushporter: rules")
    }

    static func value(_ name: String) -> String? {
        Keychain.read(name).map { String(decoding: $0, as: UTF8.self) }
    }

    static func put(_ name: String, _ value: String) throws {
        try Keychain.write(name, Data(value.utf8))
    }
}

/// The unlock window: an item only this binary can write, holding the expiry and the boot time it belongs to.
enum Session {
    /// `mono` and `up`: CLOCK_MONOTONIC (counts sleep) and CLOCK_UPTIME_RAW (does not) at the unlock, in seconds, so
    /// a sleep since then shows as the difference between them. Absent in a window an older build opened.
    struct State: Codable { var until: Date; var boot: Int; var mono: Double? = nil; var up: Double? = nil }
    static func clocks() -> (mono: Double, up: Double) {
        (Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1e9, Double(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1e9)
    }
    /// The console's screen is locked now. Unknown (no window server session, as over ssh) reads as not locked.
    static func screenLocked() -> Bool {
        #if DEBUG
        if let v = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_SCREEN_LOCKED"] { return v == "1" }
        #endif
        return (CGSessionCopyCurrentDictionary() as? [String: Any])?["CGSSessionScreenIsLocked"] as? Bool == true
    }

    static func bootTime() -> Int {
        var tv = timeval()
        var size = MemoryLayout<timeval>.size
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        return sysctl(&mib, 2, &tv, &size, nil, 0) == 0 ? tv.tv_sec : 0
    }

    static func current() -> State? {
        guard let d = Keychain.read(Keychain.sessionAccount), let s = try? JSONDecoder.iso.decode(State.self, from: d),
              s.boot == bootTime(), s.until > Date() else { return nil }
        // Item 2b: the lock does not wait for the menu bar app. A locked screen, or a sleep since the unlock, ends the
        // window for good here (the screen's unlock does not bring it back), whichever program asks first.
        let now = clocks()
        if UnlockWindow.ended(openedMono: s.mono, openedUp: s.up, mono: now.mono, up: now.up, screenLocked: screenLocked()) {
            lock()
            Audit.log(.init(kind: "lock", outcome: "allowed", reason: screenLocked() ? "screen locked" : "the Mac slept since the unlock"))
            return nil
        }
        return s
    }

    static func open(hours: Double) throws {
        let c = clocks()
        let s = State(until: Date().addingTimeInterval(hours * 3600), boot: bootTime(), mono: c.mono, up: c.up)
        try Keychain.write(Keychain.sessionAccount, JSONEncoder.iso.encode(s), label: "hushporter: unlocked until")
        announce()
    }

    /// Posted after Lock and after an unlock, so a running `hushporter gate` re-checks at once. Only a trigger: any
    /// program could post it, and the watch then reads the unlock window itself.
    static let changedNotification = "hushporter.session.changed"
    static func announce() { DistributedNotificationCenter.default().postNotificationName(.init(changedNotification), object: nil, userInfo: nil, deliverImmediately: true) }
    static func lock() { defer { announce() }; Keychain.delete(Keychain.sessionAccount) }
}

extension JSONEncoder {
    static var iso: JSONEncoder { let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; e.outputFormatting = [.sortedKeys]; return e }
}

extension JSONDecoder {
    static var iso: JSONDecoder { let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d }
}
