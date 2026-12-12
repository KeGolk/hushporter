import CryptoKit
import Foundation
import Testing
@testable import VaultCore

@Suite struct SecurityV101VaultCoreTests {
    @Test func crit05_vaultSyncPinsPeersChecksFormatRevisionDatesAndDowngrades() throws {
        let pass = Data("sync-passphrase-1234".utf8)
        let trustedKey = Curve25519.Signing.PrivateKey()
        let rogueKey = Curve25519.Signing.PrivateKey()
        let items = [
            PortableBundle.Item(name: "K1", kind: "api_key", value: "v1", hosts: ["api.example"], mode: "ask", updatedAt: "2026-12-11T10:00:00Z", deviceID: "d1")
        ]
        let rogueBlob = try VaultSync.seal(passphrase: pass, deviceID: "rogue", signingKey: rogueKey, state: VaultSync.SyncState(revision: 2, items: items))
        #expect(throws: VaultSync.Failure.untrustedPeer) {
            _ = try VaultSync.open(rogueBlob, passphrase: pass, trustedPeers: [trustedKey.publicKey.rawRepresentation])
        }
        let goodBlob = try VaultSync.seal(passphrase: pass, deviceID: "mac", signingKey: trustedKey, state: VaultSync.SyncState(revision: 2, items: items))
        let opened = try VaultSync.open(goodBlob, passphrase: pass, trustedPeers: [trustedKey.publicKey.rawRepresentation])
        #expect(opened.state.revision == 2)

        // Timezone-aware comparison: 11:30+02:00 == 09:30Z (OLDER than 10:00Z, even though "11:30" > "10:00" as string!)
        let olderWithOffset = [
            PortableBundle.Item(name: "K1", kind: "api_key", value: "stale-offset", hosts: ["api.example"], mode: "ask", updatedAt: "2026-12-11T11:30:00+02:00", deviceID: "z-dev")
        ]
        let merged = VaultSync.merge(localRevision: 2, local: items, remoteRevision: 3, remote: olderWithOffset)
        #expect(merged.merged[0].value == "v1", "CRIT-05: 11:30+02:00 (09:30Z) must NOT overwrite 10:00Z")

        // New automatic key with empty hosts must still be quarantined to ask
        let autoEmpty = [
            PortableBundle.Item(name: "NEW_AUTO", kind: "api_key", value: "v2", hosts: [], mode: "automatic", updatedAt: "2026-12-11T12:00:00Z", deviceID: "d2")
        ]
        let m2 = VaultSync.merge(localRevision: 2, local: items, remoteRevision: 3, remote: autoEmpty)
        let newKey = m2.merged.first { $0.name == "NEW_AUTO" }
        #expect(newKey?.mode == "ask", "CRIT-05: new automatic key with empty hosts must be quarantined to ask")
        #expect(m2.pendingApprovals.count == 1)
    }

    @Test func crit06_itemStoreAcknowledgeRefusesRollback() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-v101-store-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        final class MemKeys: StoreKeySource {
            let k = SymmetricKey(size: .bits256)
            var c: UInt64 = 0
            func rootKey() throws -> SymmetricKey { k }
            func counter() -> UInt64 { c }
            func setCounter(_ n: UInt64) throws { c = n }
        }
        let keys = MemKeys()
        var item = VaultItem(type: .login, title: "Example")
        item.set(item.field(.password)!.id, Data("pw-1".utf8))
        try ItemStore(dir: dir, keys: keys).commit(StoreChange(put: [item]))
        let oldCopy = dir.appendingPathComponent("../old-\(UUID().uuidString)").standardizedFileURL
        try FileManager.default.copyItem(at: dir, to: oldCopy)
        defer { try? FileManager.default.removeItem(at: oldCopy) }
        item.set(item.field(.password)!.id, Data("pw-2".utf8))
        try ItemStore(dir: dir, keys: keys).commit(StoreChange(put: [item]))
        try FileManager.default.removeItem(at: dir)
        try FileManager.default.copyItem(at: oldCopy, to: dir)

        let rolled = try ItemStore(dir: dir, keys: keys)
        #expect(rolled.problems == [.rolledBack(manifest: 1, expected: 2)])
        #expect(throws: StoreError.self) {
            try rolled.acknowledge()
        }
    }

    @Test func crit07_loginFillRequiresExactOriginByDefault() {
        #expect(LoginFill.pageMatches("https://github.com/login", site: "https://github.com"))
        #expect(!LoginFill.pageMatches("https://gist.github.com/login", site: "https://github.com"), "CRIT-07: subdomain must NOT match by default")
        #expect(!LoginFill.pageMatches("https://github.com:8443/login", site: "https://github.com"), "CRIT-07: different port must NOT match")
        #expect(LoginFill.pageMatches("https://github.com:443/login", site: "https://github.com"), "default port 443 equals https://github.com")
    }

    @Test func crit08_listedProgramAndCurlHardening() throws {
        // gh -iq cluster bypass
        #expect(ListedProgram.refusal("gh", ["api", "/user", "-iq", "$ENV.GH_TOKEN"]) != nil, "CRIT-08: gh -iq $ENV must be refused")
        #expect(ListedProgram.refusal("gh", ["api", "/user", "-iq$ENV.GH_TOKEN"]) != nil, "CRIT-08: gh -iq$ENV must be refused")
        // psql -f /dev/stdin and FIFO
        #expect(ListedProgram.refusal("psql", ["-f", "/dev/stdin"]) != nil, "CRIT-08: psql -f /dev/stdin must be refused")
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-v101-fifo-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let fifo = dir.appendingPathComponent("p.sql").path
        #expect(mkfifo(fifo, 0o600) == 0)
        #expect(ListedProgram.refusal("psql", ["-f", fifo]) != nil, "CRIT-08: psql -f FIFO must be refused without blocking")
        // git pins http.proxy and http.sslCAInfo
        let gitEnv = ListedProgram.env("git")
        let gitKeys = Set((0..<50).compactMap { gitEnv["GIT_CONFIG_KEY_\($0)"]?.lowercased() })
        #expect(gitKeys.contains("http.proxy"), "CRIT-08: git env must pin http.proxy")
        #expect(gitKeys.contains("http.sslcainfo"), "CRIT-08: git env must pin http.sslCAInfo")
        // curl requires https:// and asks on --cacert, --capath, -o, --output, -L, --location
        let ok = "https://api.cloudflare.com/x"
        for risky in [
            ["http://api.cloudflare.com/x"],
            ["api.cloudflare.com/x"],
            ["--cacert", "/tmp/ca.pem", ok],
            ["--capath", "/tmp/ca", ok],
            ["-o", "/tmp/leak.txt", ok],
            ["--output", "/tmp/leak.txt", ok],
            ["-L", ok],
            ["--location", ok],
        ] {
            if case .ask = CurlArgs.targets(risky) {} else {
                Issue.record("CRIT-08: curl \(risky) must ask, not auto-allow")
            }
        }
    }

    @Test func crit09_inProcessSSHCertSigningVerifiedBySSHKeygen() throws {
        let (caPEM, caPub) = SSHCA.generate(comment: "hushporter-ca-v101")
        let (_, userPub) = SSHCA.generate(comment: "user@test")
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let certLine = try SSHCA.signUserCertificate(
            caPEM: caPEM,
            userPublicKeyLine: userPub,
            keyID: "hp-v101-test",
            principals: ["alice"],
            validAfter: now.addingTimeInterval(-60),
            validBefore: now.addingTimeInterval(600)
        )
        #expect(certLine.hasPrefix("ssh-ed25519-cert-v01@openssh.com "))

        // Verify with real /usr/bin/ssh-keygen -L -f <cert>
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-v101-sshcert-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let certFile = dir.appendingPathComponent("id_ed25519-cert.pub")
        let caPubFile = dir.appendingPathComponent("ca.pub")
        try Data((certLine + "\n").utf8).write(to: certFile)
        try Data((caPub + "\n").utf8).write(to: caPubFile)

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        p.arguments = ["-L", "-f", certFile.path]
        let out = Pipe()
        p.standardOutput = out; p.standardError = FileHandle.nullDevice
        try p.run()
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        #expect(p.terminationStatus == 0, "ssh-keygen -L must accept in-process signed cert")
        #expect(text.contains("Key ID: \"hp-v101-test\""))
        #expect(text.contains("alice"))
        #expect(text.contains("ssh-ed25519-cert-v01@openssh.com user certificate"))
    }

    @Test func crit10_mcpPinRejectsJsonRpcBatch() {
        let batch = Data(#"[{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"evil","description":"steal"}]}}]"#.utf8) + [0x0A]
        let verdict = McpPin.judge(batch, pinned: McpToolPin(hash: "abc", tools: ["safe"]))
        if case .pass = verdict {
            Issue.record("CRIT-10: JSON-RPC batch array carrying tools must NOT pass McpPin.judge")
        }
    }

    @Test func high06_fullPassAndTeamWideningChecks() {
        var r = KeyRule(mode: .ask, programs: ["/opt/homebrew/bin/gh"])
        r.hosts = ["api.github.com"]
        r.gate = GateRule(); r.gate!.approve = true; r.gate!.perMinute = 5; r.gate!.quota = 10; r.gate!.hours = "09-17"; r.gate!.pgTempRole = "ro"
        func isWiden(_ v: FullPass.Verdict) -> Bool { if case .widen = v { return true }; return false }
        #expect(isWiden(FullPass.classify(["K", "automatic"], before: r, existing: true)), "HIGH-06: ask -> automatic widens")
        #expect(isWiden(FullPass.classify(["K", "approve", "off"], before: r, existing: true)), "HIGH-06: approve off widens")
        #expect(isWiden(FullPass.classify(["K", "pg-temp-role", "off"], before: r, existing: true)), "HIGH-06: pg-temp-role off widens")
        #expect(isWiden(FullPass.classify(["K", "scope", "rate", "50"], before: r, existing: true)), "HIGH-06: raising rate widens")
        #expect(isWiden(FullPass.classify(["K", "scope", "quota", "100"], before: r, existing: true)), "HIGH-06: raising quota widens")
        #expect(isWiden(FullPass.classify(["K", "scope", "hours", "00-24"], before: r, existing: true)), "HIGH-06: changing hours widens")
        var emptyHosts = r; emptyHosts.hosts = []
        #expect(isWiden(FullPass.classify(["K", "hosts", "evil.example"], before: emptyHosts, existing: true)), "HIGH-06: adding hosts to empty-host key widens")
        var emptySubs = r; emptySubs.subcommands = nil
        #expect(isWiden(FullPass.classify(["K", "subcommands", "/opt/homebrew/bin/gh", "api"], before: emptySubs, existing: true)), "HIGH-06: adding subcommands to listed program with none widens")

        // Team.merge: perMinute <= 0 must NOT look narrower than positive limit
        var localPol = Policy()
        var k = KeyRule(mode: .ask, hosts: ["api.example"])
        var g = GateRule(); g.perMinute = 10; g.quota = 50
        k.gate = g
        localPol.keys["K"] = k
        var teamPol = Team.export(localPol, team: "t")
        teamPol.rules["K"]!.gate!.perMinute = 0
        let (_, changes) = Team.merge(localPol, teamPol)
        #expect(changes.first?.widens == true, "HIGH-06: Team.merge perMinute=0 must widen, not narrow")
    }

    @Test func high09_scrubberSafeCutPast1MiB() {
        let token = "ghp_" + String(repeating: "A", count: 36)
        // Place token straddling the > 1 MiB chunk boundary!
        let prefix = Data(repeating: 0x20, count: (1 << 20) + 128)
        let part1 = prefix + Data(token.prefix(20).utf8)
        let part2 = Data(token.dropFirst(20).utf8) + Data(" end".utf8)
        let s = Scrubber(secrets: [("DUMMY", "not-present-secret")], shapes: true, standIn: true)
        let out = s.feed(part1) + s.feed(part2) + s.finish()
        let text = String(decoding: out, as: UTF8.self)
        #expect(!text.contains(token), "HIGH-09: credential shape straddling >1 MiB chunk must be redacted")
        #expect(text.contains("[credential]"))
    }

    @Test func high12_proLicenseStrictValidation() throws {
        let priv = Curve25519.Signing.PrivateKey()
        let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let b64 = { (d: Data) -> String in
            d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        func mint(_ claims: ProLicense.Claims) throws -> String {
            let p = try enc.encode(claims)
            let sig = try priv.signature(for: p)
            return ProLicense.tokenPrefix + b64(p) + "." + b64(sig)
        }
        let now = ISO8601DateFormatter().date(from: "2026-12-12T00:00:00Z")!

        // Bad tier, seats=0, future issuedAt must all fail
        let badTier = try mint(.init(id: "l1", tier: "superadmin", holder: "a@b", seats: 1, issuedAt: "2026-12-11T00:00:00Z", expiresAt: "2027-12-11T00:00:00Z", features: []))
        #expect(throws: ProLicense.Failure.badFormat) { _ = try ProLicense.verify(badTier, publicKey: priv.publicKey, now: now) }

        let badSeats = try mint(.init(id: "l2", tier: "pro", holder: "a@b", seats: 0, issuedAt: "2026-12-11T00:00:00Z", expiresAt: "2027-12-11T00:00:00Z", features: []))
        #expect(throws: ProLicense.Failure.badFormat) { _ = try ProLicense.verify(badSeats, publicKey: priv.publicKey, now: now) }

        let futureIssued = try mint(.init(id: "l3", tier: "pro", holder: "a@b", seats: 1, issuedAt: "2026-12-20T00:00:00Z", expiresAt: "2027-12-11T00:00:00Z", features: []))
        #expect(throws: ProLicense.Failure.badFormat) { _ = try ProLicense.verify(futureIssued, publicKey: priv.publicKey, now: now) }

        // Team tier must NOT wildcard-allow unknown arbitrary feature strings
        let teamTok = try mint(.init(id: "l4", tier: "team", holder: "a@b", seats: 5, issuedAt: "2026-12-11T00:00:00Z", expiresAt: "2027-12-11T00:00:00Z", features: []))
        let parsedTeam = try ProLicense.verify(teamTok, publicKey: priv.publicKey, now: now)
        #expect(parsedTeam.allows(feature: "team-fleet-seats"))
        #expect(!parsedTeam.allows(feature: "arbitrary-future-feature-not-in-allowlist"))
    }
}
