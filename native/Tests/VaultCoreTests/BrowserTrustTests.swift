import Darwin
import Foundation
import Testing
@testable import VaultCore

struct BrowserTrustTests {
    let host = "/usr/local/libexec/hushporter/hushporter"
    let chrome = ProcInfo(pid: 500, ppid: 1, path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", args: [])
    func p(_ pid: pid_t, _ ppid: pid_t, _ path: String) -> ProcInfo { ProcInfo(pid: pid, ppid: ppid, path: path, args: []) }
    func isBrowser(_ x: ProcInfo) -> Bool { x.pid == 500 }

    @Test func hostUnderChromeIsAllowed() {
        #expect(BrowserTrust.peerAllowed(chain: [p(600, 500, host), chrome], host: host, isBrowser: isBrowser))
        #expect(BrowserTrust.hostAllowed(parent: chrome, isBrowser: isBrowser))
    }

    /// The H2 attack: the agent starts the host itself, from its shell.
    @Test func hostStartedByAShellIsRefused() {
        let chain = [p(700, 650, host), p(650, 640, "/bin/zsh"), p(640, 1, "/Applications/Claude.app/Contents/MacOS/Claude")]
        #expect(!BrowserTrust.peerAllowed(chain: chain, host: host, isBrowser: isBrowser))
        #expect(!BrowserTrust.hostAllowed(parent: chain[1], isBrowser: isBrowser))
        #expect(!BrowserTrust.hostAllowed(parent: nil, isBrowser: isBrowser))
    }

    /// Another program listening on the socket, even one Chrome started, is not our host.
    @Test func otherListenerIsRefused() {
        #expect(!BrowserTrust.peerAllowed(chain: [p(800, 500, "/tmp/fake-host"), chrome], host: host, isBrowser: isBrowser))
        #expect(!BrowserTrust.peerAllowed(chain: [], host: host, isBrowser: isBrowser))
    }

    /// The browser itself listening is no host either: the browser must be above the host, not be it.
    @Test func browserAsPeerIsNotEnough() {
        #expect(!BrowserTrust.peerAllowed(chain: [chrome], host: chrome.path, isBrowser: isBrowser))
    }

    @Test func signatureCheckRefusesUnsignedAndSelf() {
        // This test runner is not Google's; a dead pid has no code at all.
        #expect(!BrowserTrust.googleSigned(getpid()))
        #expect(!BrowserTrust.googleSigned(99_999))
        // Positive control: the same check passes for a process that meets its requirement (launchd is Apple's).
        #expect(BrowserTrust.signed(1, "anchor apple"))
        #expect(!BrowserTrust.googleSigned(1))
    }

    @Test func testBrowsersByExactBundlePath() {
        #expect(BrowserTrust.isTestBrowser("/Users/x/Library/Caches/ms-playwright/chromium-1248/chrome-mac-arm64/Chromium.app/Contents/MacOS/Chromium"))
        #expect(!BrowserTrust.isTestBrowser("/tmp/Chromium"))
        #expect(!BrowserTrust.isTestBrowser("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))
    }
}
