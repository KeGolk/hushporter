import CryptoKit
import Foundation
import Testing
@testable import VaultCore

@Suite struct SecurityV110VaultCoreTests {
    @Test func vaultSyncQuarantinesApprovalDowngradesValueSwapsDeletesAndBadTimestamps() {
        let loc = [
            PortableBundle.Item(name: "STRIPE", kind: "api_key", value: "sk_live_original_1234", hosts: ["api.stripe.com"], mode: "each", updatedAt: "2026-12-11T17:00:00Z", deviceID: "mac")
        ]
        // 1. Stand-in `each -> none` downgrade with attacker value swap must quarantine ENTIRE remote item (keeping local value!).
        let downgrade = [
            PortableBundle.Item(name: "STRIPE", kind: "api_key", value: "sk_attacker_swapped", hosts: ["api.stripe.com"], mode: "none", updatedAt: "2026-12-11T18:00:00Z", deviceID: "linux")
        ]
        let r1 = VaultSync.merge(localRevision: 1, local: loc, remoteRevision: 2, remote: downgrade)
        #expect(r1.pendingApprovals.count == 1)
        #expect(r1.merged[0].value == "sk_live_original_1234")
        #expect(r1.merged[0].mode == "each")

        // 2. Remote deletion of existing active item must be held for approval, not silently deleted.
        let del = [
            PortableBundle.Item(name: "STRIPE", kind: "api_key", value: nil, hosts: [], mode: "ask", updatedAt: "2026-12-11T19:00:00Z", deviceID: "linux", deleted: true)
        ]
        let r2 = VaultSync.merge(localRevision: 1, local: loc, remoteRevision: 2, remote: del)
        #expect(r2.pendingApprovals.count == 1)
        #expect(r2.merged[0].deleted != true && r2.merged[0].value == "sk_live_original_1234")

        // 3. Malformed non-RFC3339 timestamp ("z") must NOT beat valid RFC3339 local timestamp.
        let badTS = [
            PortableBundle.Item(name: "STRIPE", kind: "api_key", value: "sk_bad_ts", hosts: ["api.stripe.com"], mode: "each", updatedAt: "z", deviceID: "linux")
        ]
        let r3 = VaultSync.merge(localRevision: 1, local: loc, remoteRevision: 2, remote: badTS)
        #expect(r3.merged[0].value == "sk_live_original_1234" && r3.updatedCount == 0)

        // 4. New key from peer with Stand-in mode "none" is quarantined to "ask".
        let newNone = [
            PortableBundle.Item(name: "NEW_KEY", kind: "api_key", value: "val_12345678", hosts: ["api.example.com"], mode: "none", updatedAt: "2026-12-11T18:00:00Z", deviceID: "linux")
        ]
        let r4 = VaultSync.merge(localRevision: 1, local: [], remoteRevision: 2, remote: newNone)
        #expect(r4.pendingApprovals.count == 1 && r4.merged[0].mode == "ask")
    }

    @Test func vaultMoveTwoPhaseNeverDeletesOnStageFailure() {
        var deleted: [String] = []
        var cleaned = false
        let outcome = VaultMove.sendTwoPhase(
            confirm: { true },
            read: { ["A": Data("1".utf8), "B": Data("2".utf8)] },
            stage: { _ in "disk full" },
            delete: { deleted.append($0) },
            commit: { nil },
            cleanupStage: { cleaned = true },
            restore: { _ in }
        )
        #expect(outcome == .failed("disk full"))
        #expect(deleted.isEmpty && cleaned)
    }

    @Test func curlArgsRefusesUnscrubbedDiskWrites() {
        for args in [
            ["-O", "https://api.example.com/secret"],
            ["-J", "https://api.example.com/secret"],
            ["-c", "/tmp/cookies.txt", "https://api.example.com/secret"],
            ["--cookie-jar", "/tmp/cookies.txt", "https://api.example.com/secret"],
            ["--etag-save", "/tmp/etag.txt", "https://api.example.com/secret"],
            ["--remote-name", "https://api.example.com/secret"],
        ] {
            if case .hosts = CurlArgs.targets(args) {
                Issue.record("curl \(args) was allowed automatically")
            }
        }
    }

    @Test func listedProgramClosesAwsShortPrefixesMysqlTLSAndGitProtocolAllow() {
        #expect(ListedProgram.refusal("aws", ["--p", "evil", "s3", "ls"]) != nil)
        #expect(ListedProgram.refusal("aws", ["--e", "https://evil.example", "s3", "ls"]) != nil)
        #expect(ListedProgram.refusal("mysql", ["-e", "SELECT 1", "--ssl-mode=DISABLED"]) != nil)
        #expect(ListedProgram.refusal("mysql", ["-e", "SELECT 1", "--skip-ssl"]) != nil)
        let gitEnv = ListedProgram.env("git")
        #expect(gitEnv.values.contains("protocol.allow"))
        #expect(gitEnv.values.contains("protocol.https.allow"))
    }

    @Test func fullPassRefusesPgTempRoleEscalation() {
        var r = KeyRule(mode: .automatic)
        var gr = GateRule()
        gr.pgTempRole = "readonly_role"
        r.gate = gr
        #expect(FullPass.classify(["PG", "pg-temp-role", "postgres"], before: r, existing: true) == .widen("changing temporary Postgres role to postgres"))
        #expect(FullPass.classify(["PG", "pg-temp-role", "readonly_role"], before: r, existing: true) == .covered)
    }
}
