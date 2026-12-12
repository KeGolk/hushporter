import CryptoKit
import Foundation
import VaultCore

@MainActor
enum IntegrationsCommand {
    static func run(_ args: [String]) -> Never {
        guard let sub = args.first else {
            fail("usage: hushporter integrations list [--json] | wire TOOL [--port N] [--keys K1,K2] | env-standin FILE | import FORMAT FILE", code: 64)
        }
        switch sub {
        case "list":
            let asJSON = args.contains("--json")
            let list = EcosystemIntegrations.discoverPlugins()
            if asJSON {
                let enc = JSONEncoder()
                enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
                if let d = try? enc.encode(list) { print(String(decoding: d, as: UTF8.self)) }
                exit(0)
            }
            for c in list {
                print("\(c.id.padding(toLength: 14, withPad: " ", startingAt: 0)) \(c.category.padding(toLength: 16, withPad: " ", startingAt: 0)) \(c.license.padding(toLength: 14, withPad: " ", startingAt: 0)) \(c.summary)")
            }
            exit(0)
        case "wire" where args.count >= 2:
            let tool = args[1]
            var port = 8899
            var keys = ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GITHUB_TOKEN"]
            var i = 2
            while i < args.count {
                if args[i] == "--port", i + 1 < args.count { port = Int(args[i + 1]) ?? 8899; i += 2 }
                else if args[i] == "--keys", i + 1 < args.count { keys = args[i + 1].split(separator: ",").map(String.init); i += 2 }
                else { i += 1 }
            }
            guard let wired = EcosystemIntegrations.wireConfig(toolID: tool, port: port, keys: keys) else {
                fail("tool \(tool) has no wiring template; run `hushporter integrations list`", code: 64)
            }
            print("# \(wired.filename)\n\(wired.content)", terminator: "")
            exit(0)
        case "env-standin" where args.count >= 2:
            let path = (args[1] as NSString).expandingTildeInPath
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
                fail("cannot read \(args[1])", code: 66)
            }
            print(EcosystemIntegrations.envStandinTemplate(data), terminator: "")
            exit(0)
        case "import" where args.count >= 3:
            let format = args[1]
            let path = (args[2] as NSString).expandingTildeInPath
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
                fail("cannot read \(args[2])", code: 66)
            }
            guard let recs = try? EcosystemIntegrations.parseImport(format: format, data: data) else {
                fail("failed to parse \(format) export", code: 65)
            }
            guard Auth.confirm("import \(recs.count) key(s) from \(format)") else { fail("cancelled", code: 77) }
            for r in recs {
                let s = String(decoding: r.value, as: UTF8.self)
                do { try Store.put(r.name, s) } catch { fail("\(error)") }
            }
            Audit.log(.init(kind: "import", key: format, outcome: "allowed", reason: "\(recs.count) records"))
            print("imported \(recs.count) item(s) from \(format)")
            exit(0)
        default:
            fail("usage: hushporter integrations list [--json] | wire TOOL | env-standin FILE | import FORMAT FILE", code: 64)
        }
    }
}

@MainActor
enum ExportBundleCommand {
    static func run(_ args: [String]) -> Never {
        if args.contains("--rules-only") {
            guard let data = try? PortableBundle.exportRulesOnly(Store.policy()) else { fail("cannot encode rules") }
            if let idx = args.firstIndex(of: "--out"), idx + 1 < args.count {
                let path = (args[idx + 1] as NSString).expandingTildeInPath
                guard FileManager.default.createFile(atPath: path, contents: data, attributes: [.posixPermissions: 0o600]) else {
                    fail("cannot write \(path)", code: 74)
                }
                print("exported zero-value rules to \(path)")
            } else {
                print(String(decoding: data, as: UTF8.self))
            }
            exit(0)
        }
        guard let bIdx = args.firstIndex(of: "--bundle"), bIdx + 1 < args.count else {
            fail("usage: hushporter export --rules-only [--out FILE] | --bundle FILE [--cxf]", code: 64)
        }
        let bundlePath = (args[bIdx + 1] as NSString).expandingTildeInPath
        let cxf = args.contains("--cxf")
        guard Auth.confirm("export vault items to \(bundlePath)") else { fail("cancelled", code: 77) }
        guard let pw = RecoverySecrets.ask("Export Passphrase (8+ chars): ") else {
            fail(RecoverySecrets.noTerminal, code: 77)
        }
        let pol = Store.policy()
        let ts = ISO8601DateFormatter().string(from: Date())
        let dev = Host.current().localizedName ?? "mac"
        var items: [PortableBundle.Item] = []
        for (name, rule) in pol.keys.sorted(by: { $0.key < $1.key }) where !name.hasPrefix("_") {
            let val = Store.value(name)
            items.append(PortableBundle.Item(
                name: name, kind: rule.login != nil ? "password" : "api_key",
                value: val, hosts: rule.hosts.sorted(), mode: rule.mode.rawValue,
                note: rule.note, updatedAt: ts, deviceID: dev
            ))
        }
        guard let blob = try? PortableBundle.seal(passphrase: Data(pw.utf8), deviceID: dev, items: items, cxf: cxf),
              FileManager.default.createFile(atPath: bundlePath, contents: blob, attributes: [.posixPermissions: 0o600]) else {
            fail("cannot write encrypted bundle to \(bundlePath)", code: 74)
        }
        Audit.log(.init(kind: "backup", key: "export", outcome: "allowed", reason: "\(items.count) items"))
        print("exported \(items.count) encrypted item(s) to \(bundlePath) (HPVAULT1)")
        exit(0)
    }
}

@MainActor
enum SyncCommand {
    struct Config: Codable {
        var target: String
        var deviceID: String
        var pubKey: Data
        var revision: Int
        var trustedPeers: [Data]?
        var pinnedPeers: [Data] {
            let list = trustedPeers ?? []
            return list.contains(pubKey) ? list : [pubKey] + list
        }
    }
    static var cfgFile: URL { Audit.dir.appendingPathComponent("sync.json") }
    static let signingKeyAccount = "_sync_ed25519"

    static func run(_ args: [String]) -> Never {
        guard let sub = args.first else {
            fail("usage: hushporter sync init --target DIR|URL | trust BASE64_PUBKEY | status | push | pull", code: 64)
        }
        if sub == "init" {
            guard let tIdx = args.firstIndex(of: "--target"), tIdx + 1 < args.count else {
                fail("usage: hushporter sync init --target file://DIR|git://DIR", code: 64)
            }
            let target = args[tIdx + 1]
            if target.hasPrefix("hushporter-cloud://") {
                fail("managed cloud sync (hushporter-cloud://) is launching in Hushporter v2.0; use file:// or git:// targets today", code: 69)
            }
            let priv = Curve25519.Signing.PrivateKey()
            do { try Store.put(signingKeyAccount, priv.rawRepresentation.base64EncodedString()) } catch { fail("\(error)") }
            let dev = Host.current().localizedName ?? "mac"
            let pub = priv.publicKey.rawRepresentation
            let cfg = Config(target: target, deviceID: dev, pubKey: pub, revision: 0, trustedPeers: [pub])
            guard let data = try? JSONEncoder().encode(cfg),
                  FileManager.default.createFile(atPath: cfgFile.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
                fail("cannot save sync config", code: 74)
            }
            print("sync initialized for \(dev) targeting \(target)")
            print("device pubkey (pin on other devices with `hushporter sync trust`): \(pub.base64EncodedString())")
            exit(0)
        }
        guard let cfgData = try? Data(contentsOf: cfgFile),
              var cfg = try? JSONDecoder().decode(Config.self, from: cfgData) else {
            fail("sync not configured; run hushporter sync init --target ...", code: 65)
        }
        if cfg.target.hasPrefix("hushporter-cloud://") {
            fail("managed cloud sync (hushporter-cloud://) is launching in Hushporter v2.0; use file:// or git:// targets today", code: 69)
        }
        switch sub {
        case "trust" where args.count == 2:
            guard let peerKey = Data(base64Encoded: args[1]), peerKey.count == 32,
                  (try? Curve25519.Signing.PublicKey(rawRepresentation: peerKey)) != nil else {
                fail("invalid Ed25519 peer public key (expected 32-byte base64)", code: 64)
            }
            guard Auth.confirm("trust sync peer \(Team.fingerprint(peerKey))") else { fail("cancelled", code: 77) }
            var peers = cfg.pinnedPeers
            if !peers.contains(peerKey) { peers.append(peerKey) }
            cfg.trustedPeers = peers
            guard let updated = try? JSONEncoder().encode(cfg),
                  FileManager.default.createFile(atPath: cfgFile.path, contents: updated, attributes: [.posixPermissions: 0o600]) else {
                fail("cannot update sync config", code: 74)
            }
            Audit.log(.init(kind: "rule", key: "sync", outcome: "allowed", reason: "trusted peer \(Team.fingerprint(peerKey))"))
            print("trusted sync peer \(Team.fingerprint(peerKey)) (\(peers.count) pinned peer(s))")
            exit(0)
        case "status":
            print("device: \(cfg.deviceID)\ntarget: \(cfg.target)\nrevision: \(cfg.revision)\npubkey: \(cfg.pubKey.base64EncodedString())\ntrusted_peers: \(cfg.pinnedPeers.count)")
            exit(0)
        case "push":
            guard let rawKey = Store.value(signingKeyAccount).flatMap({ Data(base64Encoded: $0) }),
                  let priv = try? Curve25519.Signing.PrivateKey(rawRepresentation: rawKey),
                  let pw = RecoverySecrets.ask("Sync Passphrase (HPSYNC1): ") else {
                fail(RecoverySecrets.noTerminal, code: 77)
            }
            let pol = Store.policy()
            let ts = ISO8601DateFormatter().string(from: Date())
            var items: [PortableBundle.Item] = []
            for (name, rule) in pol.keys.sorted(by: { $0.key < $1.key }) where !name.hasPrefix("_") {
                items.append(PortableBundle.Item(
                    name: name, kind: rule.login != nil ? "password" : "api_key",
                    value: Store.value(name), hosts: rule.hosts.sorted(), mode: rule.mode.rawValue,
                    note: rule.note, updatedAt: ts, deviceID: cfg.deviceID
                ))
            }
            cfg.revision += 1
            guard let blob = try? VaultSync.seal(passphrase: Data(pw.utf8), deviceID: cfg.deviceID, signingKey: priv, state: VaultSync.SyncState(revision: cfg.revision, items: items)) else {
                fail("failed to seal HPSYNC1 blob", code: 74)
            }
            let destDir = cfg.target.replacingOccurrences(of: "file://", with: "").replacingOccurrences(of: "git://", with: "")
            let outURL = URL(fileURLWithPath: (destDir as NSString).expandingTildeInPath).appendingPathComponent("vault.hpsync")
            try? FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            guard FileManager.default.createFile(atPath: outURL.path, contents: blob, attributes: [.posixPermissions: 0o600]),
                  let updatedCfg = try? JSONEncoder().encode(cfg) else {
                fail("cannot write \(outURL.path)", code: 74)
            }
            _ = FileManager.default.createFile(atPath: cfgFile.path, contents: updatedCfg, attributes: [.posixPermissions: 0o600])
            print("pushed HPSYNC1 revision \(cfg.revision) (\(items.count) item(s)) to \(outURL.path)")
            exit(0)
        case "pull":
            guard let pw = RecoverySecrets.ask("Sync Passphrase (HPSYNC1): ") else {
                fail(RecoverySecrets.noTerminal, code: 77)
            }
            let srcDir = cfg.target.replacingOccurrences(of: "file://", with: "").replacingOccurrences(of: "git://", with: "")
            let inURL = URL(fileURLWithPath: (srcDir as NSString).expandingTildeInPath).appendingPathComponent("vault.hpsync")
            guard let blob = try? Data(contentsOf: inURL) else {
                fail("cannot read HPSYNC1 at \(inURL.path)", code: 65)
            }
            let opened: (state: VaultSync.SyncState, header: VaultSync.Header)
            do {
                opened = try VaultSync.open(blob, passphrase: Data(pw.utf8), trustedPeers: cfg.pinnedPeers, minRevision: cfg.revision)
            } catch {
                fail("HPSYNC1 verification failed: \(error)", code: 65)
            }
            let pol = Store.policy()
            let ts = ISO8601DateFormatter().string(from: Date())
            var localItems: [PortableBundle.Item] = []
            for (name, rule) in pol.keys.sorted(by: { $0.key < $1.key }) where !name.hasPrefix("_") {
                localItems.append(PortableBundle.Item(
                    name: name, kind: rule.login != nil ? "password" : "api_key",
                    value: Store.value(name), hosts: rule.hosts.sorted(), mode: rule.mode.rawValue,
                    note: rule.note, updatedAt: ts, deviceID: cfg.deviceID
                ))
            }
            let merged = VaultSync.merge(localRevision: cfg.revision, local: localItems, remoteRevision: opened.state.revision, remote: opened.state.items)
            cfg.revision = opened.state.revision
            if let updatedCfg = try? JSONEncoder().encode(cfg) {
                _ = FileManager.default.createFile(atPath: cfgFile.path, contents: updatedCfg, attributes: [.posixPermissions: 0o600])
            }
            print("verified HPSYNC1 revision \(opened.state.revision) from \(opened.header.deviceID): \(merged.merged.count) item(s), \(merged.updatedCount) updated, \(merged.pendingApprovals.count) rule widening(s) held for approval")
            exit(0)
        default:
            fail("unknown sync command \(sub)", code: 64)
        }
    }

    static func enforcePaidFeature(_ id: String) {
        let licensed = LicenseCommand.activeClaims()?.allows(feature: id) ?? false
        if let feat = ProFeatures.feature(id), case .refused(let msg) = ProFeatures.check(feat, licensed: licensed) {
            fail(msg, code: ProFeatures.exitCode)
        }
    }
}

@MainActor
enum LicenseCommand {
    static var licenseFile: URL { Audit.dir.appendingPathComponent("license.token") }

    static func activeClaims() -> ProLicense.Claims? {
        guard let raw = try? String(contentsOf: licenseFile, encoding: .utf8) else { return nil }
        return try? ProLicense.verify(raw)
    }

    static func run(_ args: [String]) -> Never {
        let sub = args.first ?? "status"
        switch sub {
        case "status":
            let claims = activeClaims()
            if args.contains("--json") {
                if let claims, let d = try? JSONEncoder().encode(claims) {
                    print(String(decoding: d, as: UTF8.self))
                } else {
                    print("{\"tier\":\"community\",\"active\":false}")
                }
                exit(0)
            }
            if let claims {
                print("edition: \(claims.tier) (id=\(claims.id), seats=\(claims.seats), expires=\(claims.expiresAt))")
            } else {
                print("edition: community ($0) — local custody, Stand-in gate, MCP, 22 OSS connectors, and folder/git sync included")
            }
            exit(0)
        case "activate" where args.count >= 2:
            let tok = args[1].trimmingCharacters(in: .whitespacesAndNewlines)
            guard let claims = try? ProLicense.verify(tok) else {
                fail("invalid or expired HPLIC1 license token", code: 65)
            }
            guard FileManager.default.createFile(atPath: licenseFile.path, contents: Data((tok + "\n").utf8), attributes: [.posixPermissions: 0o600]) else {
                fail("cannot save license token", code: 74)
            }
            Audit.log(.init(kind: "rule", key: "license", outcome: "allowed", reason: "\(claims.tier) \(claims.id)"))
            print("activated \(claims.tier) license (\(claims.id), expires \(claims.expiresAt))")
            exit(0)
        case "deactivate":
            try? FileManager.default.removeItem(at: licenseFile)
            print("license removed; edition returned to community")
            exit(0)
        default:
            fail("usage: hushporter license status [--json] | activate TOKEN | deactivate", code: 64)
        }
    }
}
