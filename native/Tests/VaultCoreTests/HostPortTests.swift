import Foundation
import Testing
@testable import VaultCore

/// Lesson 4, fail closed: a hosts entry with a port (api.example.com:8443) was stripped to the bare host, so the key
/// went to api.example.com on 443, another origin than the one named. Ports are refused wherever hosts are read.
struct HostPortTests {
    @Test(arguments: ["api.example.com:8443", "API.example.com:443", "api.example.com:", "[::1]:443"])
    func aHostsEntryWithAPortIsRefusedWithTheReason(host: String) {
        let why = KeyRule.portRefusal([host])
        #expect(why?.contains("ports are not supported; the gate sends only to 443") == true, "\(host): \(why ?? "allowed")")
    }

    @Test func plainHostsAreFine() {
        #expect(KeyRule.portRefusal(["api.example.com", "example.com", "a-b.example.co.uk"]) == nil)
    }

    @Test func aRunWithSuchAKeyIsRefusedNotAskedOrAllowed() {
        var p = Policy()
        p.keys["K"] = KeyRule(mode: .automatic, programs: ["/usr/bin/curl"], hosts: ["api.example.com:8443"])
        guard case .refuse(let why) = p.decide(key: "K", program: "/usr/bin/curl", args: ["https://api.example.com/x"]) else {
            Issue.record("a key bound to a host with a port was not refused"); return
        }
        #expect(why.contains("ports are not supported"))
    }
}
