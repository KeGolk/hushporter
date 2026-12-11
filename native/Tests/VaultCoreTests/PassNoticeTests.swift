import Foundation
import Testing
@testable import VaultCore

/// Pass step 5 notifications, worded as Ivan approved them (samples-ui-audit c955829, pass/step5/README.md).
struct PassNoticeTests {
    static let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    static func pass(_ span: UsePass.Span, writes: Bool = false, asker: String = "Terminal > zsh > claude > hushporter",
                     full: FullPass.RootID? = nil) -> UsePass {
        UsePass(id: "3f9c0a7e51d2b864", span: span, started: t0, asker: asker, priorUnlock: nil, writes: writes, full: full)
    }
    static let claudeCode = FullPass.RootID(pid: 40, start: 40_000, name: "Claude Code")

    @Test func startsAsTheReadmeSays() {
        #expect(PassNotice.text(.started(Self.pass(.hour))) == .init(title: "Pass started", body: "Reads for 1 hour, for claude. Rules still apply.", quiet: false))
        #expect(PassNotice.text(.started(Self.pass(.fourHours, writes: true))).body == "Reads for 4 hours and writes for 1 hour, for claude.")
        #expect(PassNotice.text(.started(Self.pass(.quarter, writes: true))).body == "Reads and writes for 15 min, for claude.")
        let full = PassNotice.text(.started(Self.pass(.halfHour, full: Self.claudeCode)))
        #expect(full == .init(title: "Full pass started", body: "Claude Code can add, replace and forget keys for 30 min.", quiet: false))
    }

    @Test func endsAsTheReadmeSays() {
        #expect(PassNotice.text(.ended(Self.pass(.hour, writes: true), .time, requests: 37, writes: 2, changes: 0))
                == .init(title: "Pass ended", body: "It ended because its time ran out. 37 requests, 2 writes.", quiet: false))
        #expect(PassNotice.text(.ended(Self.pass(.hour), .endPass, requests: 1, writes: 0, changes: 0)).body
                == "It ended because you ended it. 1 request.")
        #expect(PassNotice.text(.ended(Self.pass(.hour, full: Self.claudeCode), .agentExited, requests: 5, writes: 1, changes: 3))
                == .init(title: "Full pass ended", body: "It ended because the agent stopped. 3 vault changes: review them in the summary.", quiet: false))
        #expect(PassNotice.text(.ended(Self.pass(.hour, full: Self.claudeCode), .time, requests: 0, writes: 0, changes: 1)).body
                == "It ended because its time ran out. 1 vault change: review it in the summary.")
        #expect(PassNotice.text(.ended(Self.pass(.hour, full: Self.claudeCode), .time, requests: 0, writes: 0, changes: 0)).body
                == "It ended because its time ran out. No vault changes.")
    }

    @Test func everyEndingHasTheReadmesReason() {
        let want: [PassBook.Ending: String] = [
            .time: "its time ran out", .endPass: "you ended it", .screenLocked: "the screen locked", .slept: "the Mac slept",
            .userSwitched: "another user took the screen", .vaultLocked: "the vault was locked",
            .gateClosed: "the gate that used it stopped", .appQuit: "Hushporter quit",
            .threeRefusals: "three requests were refused", .agentExited: "the agent stopped",
            .fullPassesOff: "full passes were switched off"]
        #expect(want.count == PassBook.Ending.allCases.count)
        for (e, r) in want { #expect(PassNotice.reason(e) == r) }
    }

    @Test func aFirstWriteIsQuiet() {
        #expect(PassNotice.text(.firstWrite(host: "api.stripe.com", key: "STRIPE_KEY", method: "POST"))
                == .init(title: "Pass: first write to api.stripe.com", body: "STRIPE_KEY, POST. More writes there go through without a card.", quiet: true))
    }

    @Test func theAgentIsTheLastProgramThatIsNotAShellOrOurs() {
        #expect(PassNotice.agent("Terminal > zsh > claude > hushporter") == "claude")
        #expect(PassNotice.agent("Terminal > login > zsh > codex > bash > hushporter-gate > hushporter") == "codex")
        #expect(PassNotice.agent("Terminal > zsh > hushporter") == "Terminal")
        #expect(PassNotice.agent("hushporter") == "this agent")
        #expect(PassNotice.agent("Terminal > ev\u{202E}il") == Display.safe("ev\u{202E}il"))
    }

    @Test func aFirstWriteHostComesFromTheCardsOrigin() {
        #expect(PassNotice.host("https://api.stripe.com") == "api.stripe.com")
        #expect(PassNotice.host("https://api.stripe.com:8443") == "api.stripe.com")
        #expect(PassNotice.host("not a url") == nil)
    }

    @Test func onlyWritesGetTheFirstWriteNotice() {
        #expect(PassNotice.writeHost(method: "POST", origin: "https://api.stripe.com") == "api.stripe.com")
        #expect(PassNotice.writeHost(method: "DELETE", origin: "https://api.stripe.com") == "api.stripe.com")
        #expect(PassNotice.writeHost(method: "GET", origin: "https://api.stripe.com") == nil)
        #expect(PassNotice.writeHost(method: "HEAD", origin: "https://api.stripe.com") == nil)
        #expect(PassNotice.writeHost(method: "POST", origin: "not a url") == nil)
    }
}
