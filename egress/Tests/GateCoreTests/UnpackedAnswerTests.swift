import Foundation
import Testing
@testable import GateCore

/// How small an answer packs depends on what stands in it, so the gate asks for none packed, whatever the caller asked for.
@Suite struct UnpackedAnswerTests {
    @Test func theGateNeverAsksForAPackedAnswer() throws {
        for asked in [[], [("Accept-Encoding", "gzip")], [("accept-encoding", "br, gzip")]] as [[(String, String)]] {
            let r = PinnedRequest(method: "GET", tls: true, host: "api.example", port: 443, target: "/x", headers: asked + [("X-A", "b")], body: Data())
            let lines = String(decoding: try #require(r.wire()), as: UTF8.self).components(separatedBy: "\r\n")
            #expect(lines.filter { $0.lowercased().hasPrefix("accept-encoding:") } == ["Accept-Encoding: identity"])
            #expect(lines.contains("X-A: b"))   // control
        }
    }
}
