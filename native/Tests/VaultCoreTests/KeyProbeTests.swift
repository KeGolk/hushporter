import Testing
@testable import VaultCore

let gateLog = """
2026-10-24T16:25:01Z GET api.github.com/user key=GITHUB_TOKEN status=0 sending
2026-10-24T16:25:02Z GET api.github.com/user key=GITHUB_TOKEN status=401 rejected by host
2026-10-24T16:30:01Z GET api.github.com/repos/x key=GITHUB_DISPATCH_TOKEN status=0 sending
2026-10-24T16:30:02Z GET api.github.com/repos/x key=GITHUB_DISPATCH_TOKEN status=204 forwarded
2026-10-24T16:31:00Z GET evil.test/x key=- status=403 host
2026-10-24T16:31:05Z GET api.openai.com/v1/models key=OPENAI_API_KEY status=200forwarded
"""

@Test func onlyA2xxCountsAsAccepted() {
    // A 0 "sending" line, a 401, an unbound 403 and a malformed status are not proof the key works.
    #expect(KeyProbe.accepted(gateLog: gateLog) == ["GITHUB_DISPATCH_TOKEN"])
}

@Test func unprovenKeysAreTheBoundOnesNoHostAccepted() {
    let bound = ["OPENAI_API_KEY", "GITHUB_TOKEN", "GITHUB_DISPATCH_TOKEN", "HF_TOKEN"]
    #expect(KeyProbe.unproven(boundKeys: bound, gateLog: gateLog, checkedAlive: []) == ["GITHUB_TOKEN", "HF_TOKEN", "OPENAI_API_KEY"])
    // A passing `check NAME` is proof too.
    #expect(KeyProbe.unproven(boundKeys: bound, gateLog: gateLog, checkedAlive: ["GITHUB_TOKEN"]) == ["HF_TOKEN", "OPENAI_API_KEY"])
    #expect(KeyProbe.unproven(boundKeys: [], gateLog: gateLog, checkedAlive: []).isEmpty)
}
