import Darwin
import Foundation
import Network
import Testing
@testable import GateCore

/// P2 tests that drive the seams the fix adds (the lock channel, the resolver and dialer, the SQL guard).
@Suite(.serialized) struct P2SeamTests {
    typealias T = P2NetworkTests

    @Test func pgSQLGuardNamesWhatItRefusesAndPassesOrdinarySQL() {
        for sql in ["COPY t TO PROGRAM 'id'", "copy t from\n program 'x'", "/*a*/select PG_READ_FILE('/x')", "select \"lo_import\"('/x')",
                    "select lo_export(1,'/x')", "select pg_read_binary_file('/x')", "copy t to /* c */ program 'id'"] {
            #expect(PGGate.forbiddenSQL(sql) != nil, "not refused: \(sql)")
        }
        for sql in ["select 1", "COPY t TO STDOUT", "select 'program' as copy", "select pg_read_file_like from t", "-- copy t to program\nselect 1"] {
            #expect(PGGate.forbiddenSQL(sql) == nil, "refused: \(sql)")
        }
    }

    // MARK: RT-05 (2) the vault lock closes live relays and refuses new ones

    @Test func pgVaultLockClosesLiveRelaysAndRefusesNewClients() throws {
        let pg = try T.pgGate()
        var lockPipe: [Int32] = [0, 0]
        #expect(pipe(&lockPipe) == 0)
        // Close on exec, as the broker does: a process another test starts must not hold the write end open.
        for f in lockPipe { _ = fcntl(f, F_SETFD, FD_CLOEXEC) }
        let ended = DispatchSemaphore(value: 0)
        pg.followLock(fd: lockPipe[0]) { ended.signal() }

        let (client, clientPeer) = T.pair(), (up, upPeer) = T.pair()
        let relayDone = DispatchSemaphore(value: 0)
        Thread.detachNewThread { pg.relayTracked(client, up); relayDone.signal() }
        T.put(upPeer, T.dataRow("before the lock"))
        Thread.sleep(forTimeInterval: 0.3)
        T.put(lockPipe[1], Data("L\n".utf8))
        #expect(relayDone.wait(timeout: .now() + 3) == .success, "the live relay kept running after the vault locked")
        #expect(String(decoding: T.drain(clientPeer), as: UTF8.self).contains("before the lock"))
        #expect(pg.isLocked?() == true)

        // A new client while locked gets an error and nothing else.
        let (fresh, freshPeer) = T.pair()
        Thread.detachNewThread { pg.serve(fresh.fd) }
        let said = String(decoding: T.drain(freshPeer), as: UTF8.self)
        #expect(said.hasPrefix("E") && said.contains("locked"), "\(said.prefix(80))")

        // Unlock serves again (the startup is read), and the channel's end locks and reports the end.
        T.put(lockPipe[1], Data("U\n".utf8))
        Thread.sleep(forTimeInterval: 0.2)
        #expect(pg.isLocked?() == false)
        close(lockPipe[1])
        #expect(ended.wait(timeout: .now() + 3) == .success)
        #expect(pg.isLocked?() == true)
        for f in [clientPeer, upPeer, freshPeer] { close(f) }
    }

    // MARK: RT-09 one resolution, a pinned connection

    /// Answers a public address for each name the first time and 127.0.0.1 after: a rebinding name.
    final class Rebinder: @unchecked Sendable {
        let lock = NSLock()
        var calls: [String: Int] = [:]
        var dialed: [String] = []
        func resolve(_ host: String) -> [String] {
            lock.withLock {
                calls[host, default: 0] += 1
                return calls[host] == 1 ? ["93.184.215.14"] : ["127.0.0.1"]
            }
        }
        /// Records the address and sends the attempt to a closed local port, so it fails at once.
        func dial(_ address: String, _ port: UInt16) -> NWEndpoint {
            lock.withLock { dialed.append("\(address):\(port)") }
            return .hostPort(host: "127.0.0.1", port: 1)
        }
    }

    @Test func forwardConnectsToTheAddressItCheckedAndNeverResolvesAgain() async throws {
        var g = Grant(name: "REBIND_KEY", value: "sk-test-" + String(repeating: "r", count: 24), hosts: ["api.rebind.example"])
        g.header = "Authorization"; g.format = "Bearer {value}"
        let gate = try Gate(grants: [g])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        let r = Rebinder()
        s.resolve = r.resolve
        s.dial = r.dial
        let port = try await s.start()
        let h = try #require(gate.placeholder(for: "REBIND_KEY"))
        let out = ApprovalServerTests().send(port, "GET /api.rebind.example/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\n\r\n")
        #expect(r.calls["api.rebind.example"] == 1, "resolved \(r.calls["api.rebind.example"] ?? 0) times")
        #expect(r.dialed == ["93.184.215.14:443"], "dialed \(r.dialed)")
        #expect(out.hasPrefix("HTTP/1.1 502"), "\(out.prefix(60))")
        withExtendedLifetime(s) {}
    }

    @Test func tokenMintConnectsToTheAddressItCheckedAndNeverResolvesAgain() async throws {
        var g = Grant(name: "MINT_KEY", value: "ghr_" + String(repeating: "m", count: 30), hosts: ["api.rebind.example"])
        g.processor = "oauth_refresh"; g.tokenURL = "https://token.rebind.example/oauth/token"; g.clientId = "client"
        let gate = try Gate(grants: [g])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        let r = Rebinder()
        s.resolve = r.resolve
        s.dial = r.dial
        let port = try await s.start()
        let h = try #require(gate.placeholder(for: "MINT_KEY"))
        let out = ApprovalServerTests().send(port, "GET /api.rebind.example/v1/me HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(h)\r\n\r\n")
        #expect(r.calls["token.rebind.example"] == 1, "token host resolved \(r.calls["token.rebind.example"] ?? 0) times")
        #expect(r.dialed.first == "93.184.215.14:443" && !r.dialed.contains { $0.hasPrefix("127.") }, "dialed \(r.dialed)")
        #expect(out.hasPrefix("HTTP/1.1 502"), "\(out.prefix(60))")
        withExtendedLifetime(s) {}
    }

    @Test func pgUpstreamConnectsToTheAddressItCheckedAndNeverResolvesAgain() throws {
        let pg = try T.pgGate(host: "db.rebind.example", tls: "require")
        let r = Rebinder()
        pg.resolve = r.resolve
        pg.dial = r.dial
        #expect(pg.connectUpstream() == nil)
        #expect(r.calls["db.rebind.example"] == 1, "resolved \(r.calls["db.rebind.example"] ?? 0) times")
        #expect(r.dialed == ["93.184.215.14:5432"], "dialed \(r.dialed)")
        // A name whose first answer is private is refused before any connection.
        let pg2 = try T.pgGate(host: "db2.rebind.example", tls: "require")
        let r2 = Rebinder()
        _ = r2.resolve("db2.rebind.example")   // spend the public answer: the next one is 127.0.0.1
        pg2.resolve = r2.resolve
        pg2.dial = r2.dial
        #expect(pg2.connectUpstream() == nil)
        #expect(r2.dialed.isEmpty, "dialed \(r2.dialed)")
    }

    @Test func pinnedPlanRefusesAnyPrivateAnswerAndKeepsAPrivateNameTheUserChose() {
        #expect(Pinned.plan(host: "a.example", check: true) { _ in ["93.184.215.14", "10.0.0.1"] }.refusal != nil)
        #expect(Pinned.plan(host: "a.example", check: true) { _ in [] }.refusal != nil)
        #expect(Pinned.plan(host: "a.example", check: true) { _ in ["93.184.215.14", "2606:4700::1111"] }.addresses == ["93.184.215.14", "2606:4700::1111"])
        #expect(Pinned.plan(host: "db.internal", check: true) { _ in ["10.1.2.3"] }.addresses == ["10.1.2.3"])
        var called = false
        #expect(Pinned.plan(host: "10.1.2.3", check: true) { _ in called = true; return [] }.addresses == ["10.1.2.3"])
        #expect(!called, "an address literal is never resolved")
    }

}
