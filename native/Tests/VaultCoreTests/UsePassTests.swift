import Foundation
import Testing
@testable import VaultCore

// docs/specs/pass-design.md, build step 1: the use pass for reads. The holder (the menu bar app) keeps one PassBook in
// memory; these are its rules, with no clock, keychain or panel.
struct UsePassTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func spansAreFifteenMinutesOneHourAndFourHoursOnly() {
        #expect(UsePass.Span(argument: "15m")?.seconds == 900)
        #expect(UsePass.Span(argument: "1h")?.seconds == 3600)
        #expect(UsePass.Span(argument: "4h")?.seconds == 14400)
        for bad in ["", "2h", "1H", "60m", "1h ", "-1h", "999h", "1d", "1h;4h"] { #expect(UsePass.Span(argument: bad) == nil, "\(bad)") }
        #expect(UsePass.Span.standard == .hour)
    }

    @Test func anIdIsRandomHex() {
        let a = UsePass.newID(), b = UsePass.newID()
        #expect(a.count == 16 && a.allSatisfy(\.isHexDigit) && a != b)
    }

    @Test func aReadsPassCoversUnlockKeysAndGetOrHeadCardsOnly() throws {
        var book = PassBook()
        _ = try book.start(.hour, asker: "Claude Code (pid 42)", now: t0)
        let in10 = t0.addingTimeInterval(600)
        #expect(book.covering(.unlock, now: in10) != nil)
        #expect(book.covering(.key, now: in10) != nil)
        // An SSH signature can be a git push or a login, not a read: never covered in step 1 (coordinator, 2026-12-09).
        #expect(book.covering(.ssh, now: in10) == nil)
        #expect(book.covering(.card(method: "GET"), now: in10) != nil)
        #expect(book.covering(.card(method: "HEAD"), now: in10) != nil)
        // Writes are step 2 ("also writes"); OPTIONS counts as a write, as the gate's Gate.isWrite has it.
        for m in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "get", "", "CONNECT"] {
            #expect(book.covering(.card(method: m), now: in10) == nil, "\(m)")
        }
    }

    @Test func itEndsOnTimeAndSaysSo() throws {
        var book = PassBook()
        let p = try book.start(.quarter, asker: "a", now: t0)
        #expect(book.covering(.key, now: t0.addingTimeInterval(899)) != nil)
        #expect(book.covering(.key, now: t0.addingTimeInterval(900)) == nil)
        #expect(book.current == nil)
        #expect(book.last?.id == p.id && book.last?.ending == .time)
    }

    @Test func nothingIsCoveredBeforeAStart() {
        var book = PassBook()
        #expect(book.covering(.key, now: t0) == nil && book.current == nil && book.last == nil)
    }

    @Test func aRunningPassIsNeverExtendedOrReplaced() throws {
        var book = PassBook()
        let p = try book.start(.quarter, asker: "a", now: t0)
        #expect(throws: PassBook.Refusal.running) { _ = try book.start(.fourHours, asker: "b", now: t0.addingTimeInterval(60)) }
        #expect(book.current == p)
        #expect(book.covering(.key, now: t0.addingTimeInterval(901)) == nil)
    }

    @Test func eachEndingEndsItAndTheNextUseIsNotCovered() throws {
        for why in [PassBook.Ending.screenLocked, .slept, .userSwitched, .endPass, .vaultLocked, .gateClosed, .appQuit] {
            var book = PassBook()
            let p = try book.start(.hour, asker: "a", now: t0)
            #expect(book.end(why)?.id == p.id)
            #expect(book.covering(.key, now: t0.addingTimeInterval(1)) == nil)
            #expect(book.last?.ending == why)
            #expect(book.end(why) == nil)   // ending twice reports nothing new
            // A new pass may start after an ending; it gets a new id.
            #expect(try book.start(.hour, asker: "a", now: t0.addingTimeInterval(2)).id != p.id)
        }
    }

    @Test func untilIsStartPlusTheSpan() throws {
        var book = PassBook()
        let p = try book.start(.fourHours, asker: "a", now: t0)
        #expect(p.until == t0.addingTimeInterval(14400))
        #expect(p.left(at: t0.addingTimeInterval(3600)) == 10800)
        #expect(p.left(at: t0.addingTimeInterval(20000)) == 0)
    }

    @Test func aClockThatWentBackDoesNotStretchThePass() throws {
        var book = PassBook()
        _ = try book.start(.quarter, asker: "a", now: t0)
        // A covering asked with a time before the start (wall clock set back) is not covered.
        #expect(book.covering(.key, now: t0.addingTimeInterval(-60)) == nil)
    }
}

// Change 3: a pass that ends for any reason but a lock gives back the unlock window it found. Starting it opened the
// window for at least its span; a 4 h pass must not leave a 4 h unlock behind after End pass.
struct PassUnlockTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func startingOpensTheWindowForAtLeastTheSpan() {
        #expect(PassBook.unlockUntil(starting: .hour, now: t0, current: nil) == t0.addingTimeInterval(3600))
        #expect(PassBook.unlockUntil(starting: .hour, now: t0, current: t0.addingTimeInterval(600)) == t0.addingTimeInterval(3600))
        // A longer window already open stays as it is.
        #expect(PassBook.unlockUntil(starting: .hour, now: t0, current: t0.addingTimeInterval(8 * 3600)) == t0.addingTimeInterval(8 * 3600))
    }

    @Test func endingPutsTheWindowBackOrClosesIt() {
        let prior = t0.addingTimeInterval(1800), now = t0.addingTimeInterval(600)
        // The window before the pass still has time: it goes back to that end.
        #expect(PassBook.unlockAfter(.endPass, prior: prior, now: now) == .until(prior))
        // It had none, or its end has passed: the vault locks.
        #expect(PassBook.unlockAfter(.endPass, prior: nil, now: now) == .lock)
        #expect(PassBook.unlockAfter(.time, prior: t0.addingTimeInterval(300), now: now) == .lock)
        for why in [PassBook.Ending.time, .endPass, .gateClosed, .appQuit] {
            #expect(PassBook.unlockAfter(why, prior: prior, now: now) == .until(prior), "\(why)")
        }
        // A lock, sleep or user switch already ended the window: nothing to give back.
        for why in [PassBook.Ending.screenLocked, .slept, .userSwitched, .vaultLocked] {
            #expect(PassBook.unlockAfter(why, prior: prior, now: now) == .leave, "\(why)")
        }
    }

    @Test func theBookRemembersTheWindowItFound() throws {
        var book = PassBook()
        _ = try book.start(.fourHours, asker: "a", now: t0, priorUnlock: t0.addingTimeInterval(900))
        #expect(book.current?.priorUnlock == t0.addingTimeInterval(900))
    }
}

// Change 5: no panel spam. One start panel waits at a time; after a Deny or a timeout the same chain is refused for 60 s.
struct PassStartGateTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func oneStartPanelAtATime() {
        var g = PassStartGate()
        #expect(g.mayAsk(chain: "claude-1", now: t0) == nil)
        g.asking(chain: "claude-1")
        #expect(g.mayAsk(chain: "claude-2", now: t0) == .panelOpen)
        g.answered(chain: "claude-1", approved: true, now: t0)
        #expect(g.mayAsk(chain: "claude-2", now: t0) == nil)
    }

    @Test func aDenyOrTimeoutHoldsThatChainFor60Seconds() {
        var g = PassStartGate()
        g.asking(chain: "claude-1"); g.answered(chain: "claude-1", approved: false, now: t0)
        #expect(g.mayAsk(chain: "claude-1", now: t0.addingTimeInterval(59)) == .coolingDown)
        #expect(g.mayAsk(chain: "claude-2", now: t0.addingTimeInterval(1)) == nil)   // another chain is not held
        #expect(g.mayAsk(chain: "claude-1", now: t0.addingTimeInterval(60)) == nil)
    }

    @Test func anApprovalHoldsNothing() {
        var g = PassStartGate()
        g.asking(chain: "c"); g.answered(chain: "c", approved: true, now: t0)
        #expect(g.mayAsk(chain: "c", now: t0.addingTimeInterval(1)) == nil)
    }
}

// Which `run` and gate-start hand-overs a use pass may answer: exactly those the rules would allow if the key did not
// ask every time. A program not bound to the key, a changed program, a curl host outside the rule and every refusal
// still ask or refuse as today.
struct PassCoversPolicyTests {
    let tool = "/opt/homebrew/bin/terraform"

    func policy(mode: KeyRule.Mode, programs: [String], pins: [String: String]? = nil, hosts: [String] = []) -> Policy {
        var p = Policy()
        p.keys["K"] = KeyRule(mode: mode, programs: programs, hosts: hosts)
        p.keys["K"]!.pins = pins
        return p
    }

    @Test func anAskEveryTimeKeyForABoundUnchangedProgramIsCovered() {
        let p = policy(mode: .ask, programs: [tool], pins: [tool: "cdhash:aa"])
        #expect(p.decide(key: "K", program: tool, args: [], fingerprint: "cdhash:aa") == .ask)
        #expect(p.passCovers(key: "K", program: tool, args: [], fingerprint: "cdhash:aa"))
    }

    @Test func aProgramNotBoundToTheKeyIsNotCovered() {
        #expect(!policy(mode: .ask, programs: []).passCovers(key: "K", program: tool, args: [], fingerprint: "cdhash:aa"))
        #expect(!policy(mode: .automatic, programs: []).passCovers(key: "K", program: tool, args: [], fingerprint: "cdhash:aa"))
        #expect(!policy(mode: .ask, programs: ["/usr/bin/other"]).passCovers(key: "K", program: tool, args: [], fingerprint: "cdhash:aa"))
    }

    @Test func aChangedProgramIsNotCovered() {
        let p = policy(mode: .ask, programs: [tool], pins: [tool: "cdhash:aa"])
        #expect(!p.passCovers(key: "K", program: tool, args: [], fingerprint: "cdhash:bb"))
        #expect(!p.passCovers(key: "K", program: tool, args: [], fingerprint: nil))
    }

    @Test func curlToAHostOutsideTheRuleIsNotCovered() {
        let p = policy(mode: .ask, programs: ["/usr/bin/curl"], hosts: ["api.example.com"])
        #expect(p.passCovers(key: "K", program: "/usr/bin/curl", args: ["https://api.example.com/x"], fingerprint: nil))
        #expect(!p.passCovers(key: "K", program: "/usr/bin/curl", args: ["https://evil.example/x"], fingerprint: nil))
    }

    @Test func refusalsAndUnknownKeysAreNotCovered() {
        let p = policy(mode: .ask, programs: [tool])
        #expect(!p.passCovers(key: "NOPE", program: tool, args: [], fingerprint: nil))
        // gh without a subcommand list is refused by the rules; a pass does not change that.
        let gh = policy(mode: .ask, programs: ["/opt/homebrew/bin/gh"])
        #expect(!gh.passCovers(key: "K", program: "/opt/homebrew/bin/gh", args: [], fingerprint: nil))
    }

    @Test func anAutomaticKeyThatIsAlreadyAllowedNeedsNoPass() {
        // Nothing to cover: decide already allows it, and passCovers answers only for what would ask.
        let p = policy(mode: .automatic, programs: [tool])
        #expect(p.decide(key: "K", program: tool, args: [], fingerprint: nil) == .allow)
        #expect(!p.passCovers(key: "K", program: tool, args: [], fingerprint: nil))
    }
}
