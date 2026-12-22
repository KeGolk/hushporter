import Foundation
import Testing
@testable import VaultCore

@Test func scopeComesFromWhatTheAgentReallyCalled() {
    let log = """
    2026-10-24T16:25:01Z GET api.github.com/user key=GH status=0 sending
    2026-10-24T16:25:02Z GET api.github.com/user key=GH status=200 forwarded
    2026-10-24T16:25:10Z GET api.github.com/repos/KeGolk/hushporter/issues key=GH status=200 forwarded
    2026-10-24T16:25:20Z POST api.github.com/repos/KeGolk/hushporter/issues key=GH status=201 forwarded
    2026-10-24T16:25:30Z GET api.github.com/repos/KeGolk/hushporter/pulls key=GH status=200 forwarded
    2026-10-24T16:26:40Z GET api.github.com/user key=GH status=401 rejected by host
    2026-10-24T16:27:00Z GET api.openai.com/v1/models key=OPENAI status=200 forwarded
    2026-10-24T16:27:05Z DELETE evil.test/x key=- status=403 host
    """
    let s = ScopeSuggest.from(gateLog: log, key: "GH")
    #expect(s.requests == 5)
    #expect(s.methods == ["GET", "POST"])
    #expect(s.hosts == ["api.github.com"])
    #expect(s.paths == ["/repos/KeGolk/hushporter/", "/user"])
    #expect(s.perMinute == 10)   // 4 in the busiest minute, doubled, at least 10
    #expect(ScopeSuggest.from(gateLog: log, key: "NONE").requests == 0)
}

@Test func busyMinutesRaiseTheRate() {
    let lines = (0..<30).map { "2026-10-24T16:25:\(String(format: "%02d", $0))Z GET api.x.test/v1/a key=K status=200 forwarded" }
    #expect(ScopeSuggest.from(gateLog: lines.joined(separator: "\n"), key: "K").perMinute == 60)
}

/// A value in an address is never printed: the gate's mark, stars over an old line, or an old line as it was typed.
@Test func aHiddenPartEndsTheSuggestedPath() {
    let token = "ghp_" + String(repeating: "q7", count: 18)
    for part in ["[secret:GH]", "[credential]", "************", token] {
        let line = { (t: String) in "2026-10-24T16:25:01Z GET \(t) key=GH status=200 forwarded" }
        let one = ScopeSuggest.from(gateLog: line("api.github.com/repos/a/\(part)/issues"), key: "GH")
        #expect(one.paths == ["/repos/a/"] && one.requests == 1 && one.hidden == 0, "\(part)")
        let two = ScopeSuggest.from(gateLog: line("api.github.com/repos/a/\(part)") + "\n" + line("api.github.com/repos/a/b"), key: "GH")
        #expect(two.paths == ["/repos/a/"], "\(part)")
        // At the start of the path or in the host nothing is left to suggest: a rule for `/` would allow everything.
        for t in ["api.github.com/\(part)/x", "\(part)/x", "\(part)"] {
            let s = ScopeSuggest.from(gateLog: line(t), key: "GH")
            #expect(s.paths.isEmpty && s.hosts.isEmpty && s.hidden == 1, "\(t)")
        }
    }
    // Control: the same path with an ordinary part is kept whole.
    #expect(ScopeSuggest.from(gateLog: "2026-10-24T16:25:01Z GET api.github.com/repos/a/b/issues key=GH status=200 forwarded", key: "GH").paths == ["/repos/a/b/issues"])
}

/// The user pastes the printed rule into a shell, and an agent chose the path.
@Test func aSuggestedPathIsOneShellWord() throws {
    #expect(ScopeSuggest.shellWord("GET,POST") == "GET,POST" && ScopeSuggest.shellWord("/repos/a-b/,/user") == "/repos/a-b/,/user")
    for bad in ["/x;echo${IFS}hi", "/$(id)", "/a'b", "/a`id`", "/a&b", "/~", "/a*", "/a#b", "", "/a\\b"] {
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/sh"); p.arguments = ["-c", "printf %s \(ScopeSuggest.shellWord(bad))"]; p.standardOutput = out
        try p.run(); p.waitUntilExit()
        #expect(String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) == bad)
    }
}
