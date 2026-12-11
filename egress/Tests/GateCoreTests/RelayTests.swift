import Testing
@testable import GateCore

let t1 = String(repeating: "a", count: 40), t2 = String(repeating: "b", count: 40)

@Test func consumersNarrowAndExceptBeatsOnly() {
    let c = RelayConsumer(name: "ci", token: t1, only: ["GH", "NPM"], except: ["NPM"], hosts: ["api.github.com"])
    #expect(c.refusal(grant: "GH", host: "api.github.com") == nil)
    #expect(c.refusal(grant: "NPM", host: "api.github.com") == "relay ci may not use NPM")
    #expect(c.refusal(grant: "OPENAI", host: "api.github.com") == "relay ci may use only GH, NPM")
    #expect(c.refusal(grant: "GH", host: "evil.test") == "relay ci may not reach evil.test")
    #expect(RelayConsumer(name: "all", token: t1).refusal(grant: "ANY", host: "x.test") == nil)
}

@Test func tokenFilesOldAndNew() {
    #expect(RelayConsumer.load(t1 + "\n") == [RelayConsumer(name: "relay", token: t1)])
    #expect(RelayConsumer.load("short") == nil)
    let list = RelayConsumer.load(#"[{"name":"ci","token":"\#(t1)","only":["GH"]},{"name":"bot","token":"\#(t2)"}]"#)
    #expect(list?.count == 2 && list?[0].only == ["GH"])
    #expect(RelayConsumer.load(#"[{"name":"ci","token":"short"}]"#) == nil)
    #expect(RelayConsumer.match(t2, in: list!)?.name == "bot")
    #expect(RelayConsumer.match("nope", in: list!) == nil)
}
