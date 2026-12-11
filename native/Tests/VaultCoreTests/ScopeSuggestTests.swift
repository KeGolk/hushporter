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
