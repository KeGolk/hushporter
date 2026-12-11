import Darwin
import Foundation
import Security

/// H2: who may take part in a login fill. Anything running as the user could start `hushporter chrome-extension://ID/`
/// itself, take browser.sock and read the password `fill` sends after Touch ID (seen 2026-10-28). So the native host
/// runs only as a child of a real browser, and `fill` sends only to a host that is our own build under a browser.
public enum BrowserTrust {
    /// Google LLC's Developer ID team: Chrome and its Beta, Dev and Canary channels.
    public static let googleRequirement = #"anchor apple generic and certificate leaf[subject.OU] = "EQHXZ8M8AV""#

    /// The running process is validly signed by Google. The kernel's view of the running code, not the file on disk,
    /// and no resource hashing, so it takes milliseconds even for Chrome.
    public static func googleSigned(_ pid: pid_t) -> Bool { signed(pid, googleRequirement) }

    static func signed(_ pid: pid_t, _ requirement: String) -> Bool {
        var code: SecCode?
        var req: SecRequirement?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req else { return false }
        return SecCodeCheckValidity(code, [], req) == errSecSuccess
    }

    /// Chromium and Chrome for Testing, which Playwright drives in the fill check. Only debug builds accept them.
    public static func isTestBrowser(_ path: String) -> Bool {
        ["/Chromium.app/Contents/MacOS/Chromium", "/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"]
            .contains { path.hasSuffix($0) }
    }

    /// The host's own check: it was started by a browser.
    public static func hostAllowed(parent: ProcInfo?, isBrowser: (ProcInfo) -> Bool) -> Bool {
        parent.map(isBrowser) ?? false
    }

    /// `fill`'s check of the process listening on browser.sock: our own build (`host`), with a browser above it.
    /// `chain` is the listener and its ancestors, nearest first.
    public static func peerAllowed(chain: [ProcInfo], host: String, isBrowser: (ProcInfo) -> Bool) -> Bool {
        guard let peer = chain.first, peer.path == host else { return false }
        return chain.dropFirst().contains(where: isBrowser)
    }
}
