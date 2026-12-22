import Foundation
import Network
import Testing
@testable import GateCore

/// 1.0.3: GitHub's installation tokens since 2026-10 (ghs_, the app id, a JWT, about 520 characters) and Cloudflare's
/// scannable tokens (cfut_, cfat_, cfk_, cfoat_) in an API answer reach the caller as `[credential]`, whole.
@Suite(.serialized) struct NewTokenShapeGateTests {
    static let ghs = "ghs_4812345_eyJ" + String(repeating: "h", count: 30) + ".eyJ" + String(repeating: "p", count: 400) + "." + String(repeating: "s", count: 43)
    static let cf = ["cfut_", "cfat_", "cfk_", "cfoat_"].map { $0 + String(repeating: "Q", count: 40) + "0a1b2c3d" }

    final class Upstream: @unchecked Sendable {
        let listener: NWListener
        var port: Int { Int(listener.port?.rawValue ?? 0) }
        init(body: String) throws {
            listener = try NWListener(using: .loopback())
            let b = Data(body.utf8)
            let reply = Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(b.count)\r\nConnection: close\r\n\r\n".utf8) + b
            listener.newConnectionHandler = { c in
                c.start(queue: .global())
                c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, _, _ in
                    c.send(content: reply, isComplete: true, completion: .contentProcessed { _ in c.cancel() })
                }
            }
            let ready = DispatchSemaphore(value: 0)
            listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
            listener.start(queue: .global())
            _ = ready.wait(timeout: .now() + 5)
        }
    }

    @Test func newTokensInAnAnswerAreCutWhole() async throws {
        let tokens = [Self.ghs] + Self.cf
        let body = "{" + tokens.enumerated().map { #""t\#($0.offset)":"\#($0.element)""# }.joined(separator: ",") + "}"
        let up = try Upstream(body: body)
        let gate = try Gate(grants: [Grant(name: "SITE_KEY", value: "sk-test-" + String(repeating: "w", count: 24), hosts: ["api.example.test"])])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        s.testUpstream = "http://127.0.0.1:\(up.port)/{host}"
        let port = try await s.start()
        let h = gate.placeholder(for: "SITE_KEY")!
        let r = LocalAddressTests().send(port, "GET /api.example.test/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\nConnection: close\r\n\r\n")
        #expect(r.hasPrefix("HTTP/1.1 200"), "\(r.prefix(80))")
        for (i, t) in tokens.enumerated() {
            #expect(!r.contains(t), "token \(i) came back whole")
            #expect(!r.contains(String(t.suffix(20))), "the end of token \(i) came back")
            #expect(r.contains(#""t\#(i)":"[credential]""#), "token \(i) is not marked")
        }
        withExtendedLifetime((s, up)) {}
    }
}
