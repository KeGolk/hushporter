import Foundation
import Testing
@testable import GateCore

/// Stand-in 9 through a real Server: a line for every decision, refusals too, written before the request leaves; a
/// line that cannot be written sends nothing (503 `audit-failed`); and a key's quota counts the forwards of the log it
/// restarts on.
@Suite(.serialized) struct ServerReceiptsTests {
    let secret = "sk-test-" + String(repeating: "n", count: 24)
    let key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    let path = FileManager.default.temporaryDirectory.appendingPathComponent("srv-receipts-\(UUID().uuidString).jsonl").path

    /// A gate whose GITHUB_TOKEN has a quota of 2, on the receipt log at `path`, with `head` checked.
    func start(_ up: NoticeUpstream, head: Receipts.Head? = nil) async throws -> (Server, Gate, Receipts, Int) {
        var g = Grant(name: "GITHUB_TOKEN", value: secret, hosts: ["api.example.test"])
        g.quota = 2
        let gate = try Gate(grants: [g])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        s.testUpstream = "http://127.0.0.1:\(up.port)/{host}"
        let r = try Receipts(path: path, key: key, head: head, sync: false)
        s.use(receipts: r)
        return (s, gate, r, try await s.start())
    }

    func lines() throws -> [[String: Any]] {
        try String(contentsOfFile: path, encoding: .utf8).split(separator: "\n").map { try #require(try JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any]) }
    }

    @Test func aLineForEveryDecisionAndNoValueInAny() async throws {
        let up = try NoticeUpstream()
        let (s, gate, _, port) = try await start(up)
        defer { s.stop() }
        let t = NoticeTests()
        #expect(try t.get(port, gate, "/repos/x").status.contains(" 200 "))
        #expect(try t.get(port, gate, "/repos/x", key: false).status.contains(" 200 "))   // no handle: forwarded as it is
        // A value written into the target by hand goes out as it is (no handle), and its line holds no value.
        #expect(try t.get(port, gate, "/repos/\(secret)?a=\(secret)", key: false).status.contains(" 200 "))
        let ls = try lines()
        #expect(ls.count == 3)
        #expect(ls[0]["decision"] as? String == "forward" && ls[0]["name"] as? String == "GITHUB_TOKEN" && ls[0]["consumer"] as? String == "local")
        #expect(ls[0]["path"] as? String == "/repos/x" && ls[0]["host"] as? String == "api.example.test" && ls[0]["exposure"] as? String == "E0")
        #expect(ls[0]["body_sha256"] as? String == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        #expect(ls[1]["name"] == nil && ls[1]["decision"] as? String == "forward")
        let text = try String(contentsOfFile: path, encoding: .utf8)
        #expect(!text.contains(secret) && text.contains("[secret GITHUB_TOKEN]"))
    }

    @Test func aRefusalIsWrittenWithItsCode() async throws {
        let up = try NoticeUpstream()
        let (s, gate, _, port) = try await start(up)
        defer { s.stop() }
        let t = NoticeTests()
        let fd = try t.get(port, gate, "/repos/x/./y")
        #expect(fd.headers["sti-refusal"] == "path-not-plain")
        let ls = try lines()
        #expect(ls.count == 1 && ls[0]["decision"] as? String == "refuse" && ls[0]["code"] as? String == "path-not-plain")
    }

    @Test func aReceiptThatCannotBeWrittenSendsNothing() async throws {
        let up = try NoticeUpstream()
        let (s, gate, r, port) = try await start(up)
        defer { s.stop() }
        try FileManager.default.moveItem(atPath: path, toPath: path + ".moved")
        let got = try NoticeTests().get(port, gate, "/repos/x")
        #expect(got.status.contains(" 503 ") && got.headers["sti-refusal"] == "audit-failed" && !got.body.contains("plain body"))
        #expect(r.head().count == 0)
    }

    @Test func theQuotaCountsTheForwardsOfTheLogItRestartsOn() async throws {
        let up = try NoticeUpstream()
        let t = NoticeTests()
        let (s, gate, r, port) = try await start(up)
        #expect(try t.get(port, gate, "/a").status.contains(" 200 "))
        #expect(try t.get(port, gate, "/b").status.contains(" 200 "))
        let head = r.head()
        s.stop()
        let (s2, gate2, _, port2) = try await start(up, head: head)
        defer { s2.stop() }
        let third = try t.get(port2, gate2, "/c")
        #expect(third.status.contains(" 429 ") && third.headers["sti-refusal"] == "quota")
        #expect(third.body.contains("used its 2 requests in its receipt log"))
    }

    /// A notice line after a response the scrub dealt with, naming the forward it answers; none after a clean one.
    @Test func aNoticeLineFollowsTheForwardItAnswers() async throws {
        let up = try NoticeUpstream()
        let (s, gate, _, port) = try await start(up)
        defer { s.stop() }
        let t = NoticeTests()
        let got = try t.get(port, gate, "/repos/reflect")
        #expect(got.body.contains("[secret GITHUB_TOKEN]") && !got.body.contains(secret))
        _ = try t.get(port, gate, "/repos/clean")
        _ = try t.get(port, gate, "/repos/padded", key: false)
        try await Task.sleep(for: .milliseconds(100))
        let ls = try lines()
        let kinds = ls.map { $0["decision"] as? String == "notice" ? "notice:" + (($0["notices"] as? [String]) ?? []).joined(separator: "+") : $0["decision"] as? String ?? "?" }
        try #require(kinds == ["forward", "notice:value-reflected", "forward", "forward", "notice:body-withheld"])
        #expect(ls[1]["of"] as? Int == 0 && ls[1]["name"] as? String == "GITHUB_TOKEN")
        #expect(ls[4]["of"] as? Int == 3 && ls[4]["name"] is NSNull)
        // The chain holds across the notices.
        #expect(throws: Never.self) { try Receipts(path: path, key: key, head: nil, sync: false) }
    }
}
