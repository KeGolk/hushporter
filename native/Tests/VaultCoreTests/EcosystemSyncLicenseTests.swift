import CryptoKit
import Foundation
import Testing
@testable import VaultCore

struct EcosystemSyncLicenseTests {
    @Test func ecosystemDiscoveryWiringAndParsers() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-eco-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let custom = #"{"id":"custom-cli","name":"Custom CLI","category":"agent-host","license":"MIT","upstream":"https://example.invalid","summary":"Custom connector","supports_mcp":true}"#
        try Data(custom.utf8).write(to: dir.appendingPathComponent("custom.json"))
        let all = EcosystemIntegrations.discoverPlugins(in: dir)
        #expect(all.count == EcosystemIntegrations.builtin.count + 1)
        #expect(all.contains { $0.id == "custom-cli" && $0.supportsMCP })

        let standin = EcosystemIntegrations.envStandinTemplate(Data("OPENAI_API_KEY=sk_secret_fixture\n".utf8))
        #expect(!standin.contains("sk_secret_fixture"))
        #expect(standin.contains("OPENAI_API_KEY=[secret OPENAI_API_KEY]"))

        let wired = EcosystemIntegrations.wireConfig(toolID: "litellm", port: 8899)
        #expect(wired?.filename == "litellm_config.yaml")
        #expect(wired?.content.contains("http://127.0.0.1:8899/api.openai.com/v1") == true)

        let recs = try EcosystemIntegrations.parseImport(format: "sops-json", data: Data(#"{"STRIPE_KEY":"rk_fx","sops":{"version":"3.8"}}"#.utf8))
        #expect(recs.count == 1 && recs[0].name == "STRIPE_KEY")
    }

    @Test func portableBundleAndSyncRoundTrip() throws {
        let items = [
            PortableBundle.Item(name: "ACME_KEY", kind: "api_key", value: "val-99", hosts: ["api.acme.example"], mode: "ask", updatedAt: "2026-12-11T17:00:00Z", deviceID: "mac")
        ]
        let pass = Data("vault-passphrase-123".utf8)
        let blob = try PortableBundle.seal(passphrase: pass, deviceID: "mac", items: items)
        #expect(blob.starts(with: PortableBundle.magic))
        let opened = try PortableBundle.open(blob, passphrase: pass)
        #expect(opened.payload.items == items)
        #expect(throws: PortableBundle.Failure.self) {
            _ = try PortableBundle.open(blob, passphrase: Data("wrong-passphrase".utf8))
        }

        let signingKey = Curve25519.Signing.PrivateKey()
        let syncBlob = try VaultSync.seal(passphrase: pass, deviceID: "mac", signingKey: signingKey, state: VaultSync.SyncState(revision: 2, items: items))
        let syncOpened = try VaultSync.open(syncBlob, passphrase: pass, trustedPeers: [signingKey.publicKey.rawRepresentation])
        #expect(syncOpened.state.revision == 2 && syncOpened.header.deviceID == "mac")

        let wideningRemote = [
            PortableBundle.Item(name: "ACME_KEY", kind: "api_key", value: "val-newer", hosts: ["api.acme.example", "extra.example"], mode: "automatic", updatedAt: "2026-12-11T18:00:00Z", deviceID: "linux")
        ]
        let merged = VaultSync.merge(localRevision: 2, local: items, remoteRevision: 3, remote: wideningRemote)
        #expect(merged.pendingApprovals.count == 1)
        #expect(merged.merged[0].value == "val-newer")
        #expect(merged.merged[0].mode == "ask")
        #expect(merged.merged[0].hosts == ["api.acme.example"])
    }

    @Test func offlineLicenseVerification() throws {
        let priv = Curve25519.Signing.PrivateKey()
        let claims = ProLicense.Claims(id: "lic_swift_1", tier: "pro", holder: "dev@example.test", seats: 1, issuedAt: "2026-12-11T00:00:00Z", expiresAt: "2027-12-11T00:00:00Z", features: ["managed-cloud-sync"])
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let payload = try enc.encode(claims)
        let sig = try priv.signature(for: payload)
        let b64 = { (d: Data) -> String in
            d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        let token = ProLicense.tokenPrefix + b64(payload) + "." + b64(sig)
        let parsed = try ProLicense.verify(token, publicKey: priv.publicKey, now: ISO8601DateFormatter().date(from: "2026-12-12T00:00:00Z")!)
        #expect(parsed.allows(feature: "managed-cloud-sync"))
        #expect(!parsed.allows(feature: "compliance-siem-export"))
    }
}
