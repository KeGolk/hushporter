import Foundation
import Testing
@testable import GateCore

/// 1.0.3: a refusal's problem type is a tag URI dated by the month the domain was registered (2026-03 covers February
/// 2026; a bare 2026 means 1 January, before it). The STI-Refusal header's code does not change.
@Suite(.serialized) struct RefusalTagTests {
    @Test func theProblemTypeCarriesTheMonth() async throws {
        let t = LocalAddressTests()
        let (s, port, _, _) = try await t.start()
        let r = t.send(port, "PUT /.well-known/stand-in HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nContent-Length: 0\r\n\r\n")
        #expect(r.lowercased().contains("sti-refusal: bad-request"))
        #expect(r.contains(#""type":"tag:ivanm.dev,2026-03:stand-in:refusal:bad-request""#) || r.contains(#""type" : "tag:ivanm.dev,2026-03:stand-in:refusal:bad-request""#), "\(r.suffix(200))")
        #expect(!r.contains("ivanm.dev,2026:"))
        withExtendedLifetime(s) {}
    }
}
