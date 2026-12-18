import Darwin
import Foundation
import Testing
@testable import VaultCore

/// RT-02: the host runs only under a Chrome a person started, believes only the extension it paired with, and never
/// removes a browser.sock someone is listening on.
struct BrowserLaunchPairTests {
    let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

    /// A home with Chrome's own data folders, and a resolver that never touches the real disk outside it.
    func home() throws -> String {
        let h = FileManager.default.temporaryDirectory.appendingPathComponent("hp-launch-\(UUID().uuidString)").path
        for d in BrowserTrust.profileDirs {
            try FileManager.default.createDirectory(atPath: h + "/Library/Application Support/" + d, withIntermediateDirectories: true)
        }
        return BrowserTrust.realpathOf(h) ?? h
    }

    @Test func aChromeAPersonStartedPasses() throws {
        let h = try home()
        #expect(BrowserTrust.launchRefusal(args: [chrome], home: h) == nil)
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--profile-directory=Profile 1", "--flag-switches-begin", "--flag-switches-end"], home: h) == nil)
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--user-data-dir=\(h)/Library/Application Support/Google/Chrome Beta"], home: h) == nil)
        // After `--` nothing is a switch: a URL that looks like one is not refused.
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--", "--load-extension=/x"], home: h) == nil)
    }

    @Test func everyDrivingSwitchIsRefused() throws {
        let h = try home()
        for s in BrowserTrust.refusedSwitches {
            for form in ["--\(s)=/tmp/x", "-\(s)=1", "--\(s)", "--\(s.uppercased())=9222"] {
                let why = BrowserTrust.launchRefusal(args: [chrome, "--no-first-run", form], home: h)
                #expect(why == "Chrome was started with --\(s)", "\(form)")
            }
        }
    }

    @Test func aDataFolderOfItsOwnIsRefused() throws {
        let h = try home()
        let other = h + "/elsewhere"
        try FileManager.default.createDirectory(atPath: other, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: h + "/link-to-elsewhere", withDestinationPath: other)
        try FileManager.default.createSymbolicLink(atPath: h + "/link-to-chrome", withDestinationPath: h + "/Library/Application Support/Google/Chrome")
        let refused = "Chrome was started with a data folder of its own (--user-data-dir)"
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--user-data-dir=\(other)"], home: h) == refused)
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--user-data-dir=\(h)/link-to-elsewhere"], home: h) == refused)
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--user-data-dir=Library/Application Support/Google/Chrome"], home: h) == refused)
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--user-data-dir="], home: h) == refused)
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--user-data-dir=\(h)/missing"], home: h) == refused)
        // A link to Chrome's own folder is Chrome's own folder.
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--user-data-dir=\(h)/link-to-chrome"], home: h) == nil)
        // The last one wins in Chrome, so every one is checked.
        #expect(BrowserTrust.launchRefusal(args: [chrome, "--user-data-dir=\(h)/Library/Application Support/Google/Chrome", "--user-data-dir=\(other)"], home: h) == refused)
        #expect(BrowserTrust.launchRefusal(args: [], home: h) == "Chrome's command line cannot be read")
    }

    @Test func theDataFolderIsNamedForThePanel() {
        let h = "/Users/p"
        #expect(BrowserTrust.userDataDir(args: [chrome], appPath: chrome, home: h) == "/Users/p/Library/Application Support/Google/Chrome")
        #expect(BrowserTrust.userDataDir(args: ["x"], appPath: "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary", home: h)
                == "/Users/p/Library/Application Support/Google/Chrome Canary")
        #expect(BrowserTrust.userDataDir(args: [chrome, "--user-data-dir=/a", "--user-data-dir=/b"], appPath: chrome, home: h) == "/b")
    }

    @Test func onlyThePairedTokenIsBelieved() throws {
        let t = try #require(BrowserTrust.newToken())
        let u = try #require(BrowserTrust.newToken())
        #expect(t.count == 43 && t != u && t.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
        let hashes = [BrowserTrust.tokenHash(u), BrowserTrust.tokenHash(t)]
        #expect(!hashes.contains(t), "only the hash is kept")
        #expect(BrowserTrust.tokenKnown(t, hashes: hashes))
        #expect(!BrowserTrust.tokenKnown(nil, hashes: hashes))
        #expect(!BrowserTrust.tokenKnown("", hashes: hashes))
        #expect(!BrowserTrust.tokenKnown(String(t.dropLast()) + (t.last == "A" ? "B" : "A"), hashes: hashes))
        #expect(!BrowserTrust.tokenKnown(t, hashes: []))
        #expect(!BrowserTrust.tokenKnown(BrowserTrust.tokenHash(t), hashes: hashes), "the hash itself is not a token")
        #expect(BrowserTrust.pairAccount("/a") != BrowserTrust.pairAccount("/b"))
    }

    // MARK: browser.sock

    func dir() -> String {
        // Short: a socket path must fit sun_path (104 bytes).
        let d = "/tmp/hpsk-\(UInt32.random(in: 0...UInt32.max))"
        mkdir(d, 0o700)
        return d
    }

    let me = BrowserTrust.SocketOwner(pid: getpid(), start: 1, cdhash: "test")

    func claim(_ d: String) -> BrowserTrust.SocketClaim {
        BrowserTrust.claimSocket(path: d + "/browser.sock", lockPath: d + "/browser.lock", owner: me)
    }

    func answers(_ path: String) -> Bool {
        guard let c = PassLink.connect(path, timeout: 1) else { return false }
        close(c)
        return true
    }

    @Test func aSecondHostNeverTakesALiveSocket() throws {
        let d = dir()
        defer { _ = try? FileManager.default.removeItem(atPath: d) }
        guard case .claimed(let fd, let lock) = claim(d) else { Issue.record("first claim refused"); return }
        #expect(answers(d + "/browser.sock"))
        guard case .refused(let why) = claim(d) else { Issue.record("second claim taken"); return }
        #expect(why.hasPrefix("another Hushporter host holds browser.sock"))
        #expect(answers(d + "/browser.sock"), "the first host still has its socket")
        let rec = try JSONDecoder().decode(BrowserTrust.SocketOwner.self, from: Data(contentsOf: URL(fileURLWithPath: d + "/browser.lock")))
        #expect(rec == me)
        close(fd); close(lock)
    }

    @Test func aSocketSomeoneElseListensOnIsLeftInPlace() throws {
        let d = dir()
        defer { _ = try? FileManager.default.removeItem(atPath: d) }
        // Another program's listener, no lock: never unlinked.
        let other = PassLink.socketFD()
        #expect(PassLink.bind(other, d + "/browser.sock") && listen(other, 4) == 0)
        guard case .refused = claim(d) else { Issue.record("a live socket was taken"); return }
        #expect(answers(d + "/browser.sock"), "the listener still answers")
        close(other)
    }

    @Test func aStaleSocketIsReplacedOnceItsHostIsGone() throws {
        let d = dir()
        defer { _ = try? FileManager.default.removeItem(atPath: d) }
        guard case .claimed(let fd, let lock) = claim(d) else { Issue.record("first claim refused"); return }
        close(fd); close(lock)   // the host exits: the kernel drops its flock, the socket file stays
        #expect(FileManager.default.fileExists(atPath: d + "/browser.sock") && !answers(d + "/browser.sock"))
        guard case .claimed(let fd2, let lock2) = claim(d) else { Issue.record("a stale socket was not replaced"); return }
        #expect(answers(d + "/browser.sock"))
        close(fd2); close(lock2)
    }
}
