import Foundation
import Testing
@testable import GateCore

/// The gate takes no grant whose host carries a port: it sends only to 443, so host:8443 was another origin than
/// the one named (it was stripped before, lesson 4).
struct HostPortGateTests {
    @Test func aGrantForAHostWithAPortStopsTheGate() {
        do {
            _ = try Gate(grants: [Grant(name: "K", value: "sk-test-" + String(repeating: "p", count: 24), hosts: ["api.example.com:8443"])])
            Issue.record("the gate took a grant for api.example.com:8443")
        } catch {
            #expect("\(error)".contains("ports are not supported; the gate sends only to 443"), "\(error)")
        }
    }

    @Test func aPlainHostStillWorks() throws {
        _ = try Gate(grants: [Grant(name: "K", value: "sk-test-" + String(repeating: "p", count: 24), hosts: ["api.example.com"])])
    }
}
