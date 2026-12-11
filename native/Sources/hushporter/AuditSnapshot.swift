#if DEBUG
import AppKit
import SwiftUI
import VaultCore

/// `hushporter snapshot DIR --audit GROUP [--lang en|sr-Cyrl|sr-Latn]`, debug builds only: the UI audit picture set (E1),
/// drawn by the real views from a model built by hand. It refuses to run unless the test state, home, vault and policy
/// file all point away from this Mac's own, writes a made-up policy to that file, and never calls `Status.collect`.
/// Files: `surface-state-theme-language.png`.
@MainActor
enum AuditSnapshot {
    static let knobs = ["HUSHPORTER_TEST_STATE", "HUSHPORTER_TEST_HOME", "HUSHPORTER_TEST_VAULT", "HUSHPORTER_TEST_POLICY_FILE"]
    static let groups = ["window", "menu", "film", "panels", "import"]

    static func run(_ dir: String, group: String, lang: String) -> Never {
        let env = ProcessInfo.processInfo.environment
        let missing = knobs.filter { (env[$0] ?? "").isEmpty }
        guard missing.isEmpty else { fail("snapshot --audit needs \(missing.joined(separator: ", ")) set to throwaway paths", code: 64) }
        guard groups.contains(group) else { fail("snapshot --audit takes \(groups.joined(separator: ", "))", code: 64) }
        Loc.use(setting: lang)
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let now = Date()
        writePolicy(Fx.keys(now: now), to: env["HUSHPORTER_TEST_POLICY_FILE"]!)
        for dark in [false, true] {
            let tag = "\(dark ? "dark" : "light")-\(lang)"
            switch group {
            case "window": window(dir, tag: tag, dark: dark, now: now)
            case "film": film(dir, tag: tag, dark: dark)
            case "panels": panels(dir, tag: tag, dark: dark, now: now)
            case "import": importPanels(dir, tag: tag, dark: dark)
            default: menu(dir, tag: tag, dark: dark, now: now)
            }
        }
        exit(0)
    }

    /// The rules Store.policy() hands the views that read it directly, matching the made-up keys.
    static func writePolicy(_ keys: [Status.Key], to path: String) {
        var p = Policy()
        for k in keys { p.keys[k.name] = KeyRule(mode: k.mode == "automatic" ? .automatic : .ask, programs: k.programs, hosts: k.hosts) }
        p.settings.source = "bitwarden"
        guard let d = try? JSONEncoder.iso.encode(p) else { fail("could not encode the sample policy") }
        guard FileManager.default.createFile(atPath: path, contents: d) else { fail("could not write \(path)") }
    }

    // MARK: states

    enum State: String, CaseIterable { case typical, locked, empty, unreadable, stress, backupFailing = "backup-failing", backupOff = "backup-off" }

    static func status(_ s: State, now: Date) -> Status {
        let stress = s == .stress
        let keys = s == .empty ? [] : stress ? Fx.stressKeys(now: now) : Fx.keys(now: now)
        let recent = s == .empty ? [] : Fx.recent(now: now, stress: stress)
        let card = RecoverySnapshot.card(s == .backupFailing ? "failing" : s == .backupOff || s == .empty ? "off" : "ok", now: now)
        var setup: SetupRecord? = nil
        if s == .empty { var r = SetupRecord(); r.startedAt = now.addingTimeInterval(-120); setup = r }
        return Status(version: appVersion, unlockedUntil: s == .locked || s == .empty ? nil : now.addingTimeInterval(3 * 3600 + 20 * 60),
                      keys: keys, recent: recent, accounts: [], touchIDForSudo: true, sudoTouchIDReady: true, unlockHours: 4,
                      plaintextLeft: s == .typical ? ["openai.env"] : [], health: s == .empty ? nil : Snapshot.demoReport(), source: "bitwarden",
                      checkOnOpen: true, vaultUnreadable: s == .unreadable ? true : nil, setup: setup,
                      backupSeenAt: s == .empty || s == .backupOff ? nil : now.addingTimeInterval(-3 * 3600),
                      backup: backupStatus(card), backupCard: card)
    }

    static func backupStatus(_ c: BackupCardInfo) -> BackupStatus? {
        // The menu line reads BackupStatus; RecoverySnapshot only hands back the card, so build the status the same way.
        let now = Date()
        var set = BackupSettings(); set.places = RecoverySnapshot.places
        var rec = BackupStateRecord()
        for p in set.places { var st = BackupStateRecord.PlaceState(); st.lastSuccess = now.addingTimeInterval(-3 * 3600); rec.places[p.path] = st }
        if c.state == "failing" { rec.places[set.places[0].path]?.failure = "the disk is full" }
        return BackupStatus.make(settings: c.state == "off" ? nil : set, record: rec, kitSetUp: c.state != "off", now: now) { _ in true }
    }

    static func model(_ s: State, now: Date) -> VaultModel {
        let m = VaultModel(madeUp: status(s, now: now))
        m.now = now
        m.bw = ["status": "unlocked", "serverUrl": "https://vault.bitwarden.com", "lastSync": ISO8601DateFormatter().string(from: now.addingTimeInterval(-900))]
        return m
    }

    // MARK: groups

    /// The four import panels as `snapshot --demo` draws them (made-up counts and apps), without the rest of --demo,
    /// which reads this Mac's vault model. Named import-STEP-theme-language.png.
    static func importPanels(_ dir: String, tag: String, dark: Bool) {
        let tmp = dir + "/.import-" + tag
        try? FileManager.default.createDirectory(atPath: tmp, withIntermediateDirectories: true)
        Snapshot.importPanels(tmp, dark: dark)
        for f in (try? FileManager.default.contentsOfDirectory(atPath: tmp)) ?? [] where f.hasSuffix(".png") {
            let base = f.replacingOccurrences(of: "-dark.png", with: "").replacingOccurrences(of: "-light.png", with: "")
            try? FileManager.default.moveItem(atPath: tmp + "/" + f, toPath: "\(dir)/\(base)-\(tag).png")
        }
        try? FileManager.default.removeItem(atPath: tmp)
    }

    static func window(_ dir: String, tag: String, dark: Bool, now: Date) {
        for s in State.allCases {
            let sections: [VaultModel.Section] = switch s {
            case .typical, .stress, .unreadable, .empty: VaultModel.Section.allCases
            case .locked, .backupFailing, .backupOff: [.overview, .preferences]
            }
            for section in sections {
                let m = model(s, now: now)
                m.section = section
                // Natural height: a fixed one centres the content and cuts off its top and bottom.
                Snapshot.writeHosted(VaultWindowView(model: m, scrolls: false).frame(width: 980).frame(minHeight: 700, alignment: .top).fixedSize(horizontal: false, vertical: true)
                    .background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous)),
                                     dark: dark, to: "\(dir)/window-\(section.rawValue.lowercased())-\(s.rawValue)-\(tag).png")
            }
        }
    }

    static func menu(_ dir: String, tag: String, dark: Bool, now: Date) {
        for s in State.allCases {
            Snapshot.write(MenuView(model: model(s, now: now), openWindow: {}).background(Color(nsColor: .windowBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous)), dark: dark, to: "\(dir)/menu-\(s.rawValue)-\(tag).png")
        }
    }

    /// The films' password panels: the real AskView as ssh and sudo show it, nothing typed, nothing answered.
    static func film(_ dir: String, tag: String, dark: Bool) {
        let panels: [(String, Asker, String, String?, String, Bool)] = [
            ("ssh-password", .ssh("ssh"), "deploy@build.acme.example's password: ", nil, "ssh deploy@build.acme.example", false),
            ("sudo-touchid", .sudo, "Password:", "sudo launchctl kickstart -k system/com.acme.build-agent", "sudo launchctl kickstart -k system/com.acme.build-agent", true),
        ]
        for (n, asker, prompt, root, ran, touch) in panels {
            Snapshot.writeHosted(AskView(asker: asker, prompt: prompt, rootCommand: root, claudeRan: ran, touchID: touch, finish: { _ in })
                .frame(width: 400).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                                 dark: dark, to: "\(dir)/panel-\(n)-\(tag).png")
        }
    }

    /// Panels drawn from their own view functions with made-up requests. Titles and rows are the call sites' own:
    /// unlock and run approval (Flows.swift), add key (main.swift:91), forget (main.swift:201), rename (Backup.swift:77).
    /// Uninstall is drawn from Uninstall.plan below. Unlock hours, update and rule are drawn by the real commands instead (the driver's HUSHPORTER_SNAPSHOT_CONFIRM).
    static func panels(_ dir: String, tag: String, dark: Bool, now: Date) {
        func put<V: View>(_ name: String, width: CGFloat = 400, _ v: V) {
            Snapshot.writeHosted(v.frame(width: width).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                                 dark: dark, to: "\(dir)/panel-\(name)-\(tag).png")
        }
        let gh = "/opt/homebrew/bin/gh"
        put("unlock", UnlockFlow.view(span: "4 hours", command: "gh pr list --repo acme/billing", keys: ["GITHUB_TOKEN"], program: gh,
                                      claudeRan: "gh pr list --repo acme/billing", sample: true, finish: { _ in }))
        put("run-automatic", width: 420, ApproveFlow.view(keys: ["GITHUB_TOKEN"], program: gh, command: "gh pr list --repo acme/billing", claudeRan: nil,
                                                          alwaysOK: true, changed: nil, agentSays: nil, sample: true, finish: { _ in }))
        put("run-asks", width: 420, ApproveFlow.view(keys: ["STRIPE_KEY"], program: "/usr/bin/curl", command: "curl https://api.stripe.com/v1/balance",
                                                     claudeRan: "curl -s https://api.stripe.com/v1/balance | jq .available", alwaysOK: false, changed: nil,
                                                     agentSays: "Checking the balance before the refund run.", sample: true, finish: { _ in }))
        put("run-changed", width: 420, ApproveFlow.view(keys: ["GITHUB_TOKEN"], program: gh, command: "gh release create v2.4.0", claudeRan: nil,
                                                        alwaysOK: true, changed: "sha256 9f2c 41ab 0e77 d3c5 (was 6b1e 08aa 72fd 13c9)", agentSays: nil,
                                                        sample: true, finish: { _ in }))
        put("add-key", AddKeyView(name: "ACME_API_KEY", replacing: false, finish: { _ in }))
        put("add-key-replace", AddKeyView(name: "GITHUB_TOKEN", replacing: true, warning: KeyShape.warning(name: "GITHUB_TOKEN", value: String(repeating: "x", count: 20)),
                                          finish: { _ in }))
        put("add-key-agent-asked", AddKeyView(name: "ACME_API_KEY", replacing: false, agentSays: "The deploy script needs the Acme key to publish the build.",
                                              finish: { _ in }))
        put("forget", ConfirmFlow.view(symbol: "trash.fill", title: "Forget ACME_API_KEY?",
                                       subtitle: "Removes the key from your vault. Programs that used it will need it added again.",
                                       rows: [("Key", "ACME_API_KEY")], reason: "remove ACME_API_KEY from your vault", sample: true, finish: { _ in }))
        put("rename", ConfirmFlow.view(symbol: "pencil", title: "Rename ACME_API_KEY?", subtitle: "Programs and scripts that use the old name must use the new one.",
                                       rows: [("From", "ACME_API_KEY"), ("To", "ACME_BILLING_KEY")], reason: "rename ACME_API_KEY to ACME_BILLING_KEY",
                                       sample: true, finish: { _ in }))
        // Uninstall: the rows come from Uninstall.plan over a throwaway home (a login item, the state folder, the mod and
        // the programs folder). The programs folder is shown as the installed path, never the throwaway one.
        let home = URL(fileURLWithPath: ProcessInfo.processInfo.environment["HUSHPORTER_TEST_HOME"]!).appendingPathComponent("uninstall-sample")
        let dest = home.appendingPathComponent("libexec/hushporter").path
        let fm = FileManager.default
        try? fm.createDirectory(atPath: dest + "/mod", withIntermediateDirectories: true)
        try? fm.createDirectory(at: home.appendingPathComponent(".local/state/hushporter"), withIntermediateDirectories: true)
        try? fm.createDirectory(at: home.appendingPathComponent("Library/LaunchAgents"), withIntermediateDirectories: true)
        // Both login items an installed Mac has (the menu bar app and the backup job), drawn with the backup job's own
        // plist builder pointed at the throwaway programs folder; Uninstall.plan lists a plist only when its program is ours.
        for f in ["hushporter.app.plist", "\(BackupLaunchAgent.label).plist"] {
            fm.createFile(atPath: home.appendingPathComponent("Library/LaunchAgents/" + f).path,
                          contents: Data(BackupLaunchAgent.plist(executable: dest + "/hushporter").utf8))
        }
        for deleteVault in [false, true] {
            var items = Uninstall.plan(home: home, dest: dest, honey: [], vaultCount: 12)
            if !deleteVault { items.removeAll { $0.kind == .vault } }
            let rows = items.map { ($0.title, $0.detail.replacingOccurrences(of: dest, with: SelfPath.installedFolder)) } + (deleteVault ? [] : [("Vault", "12 items, kept")])
            // Title, subtitle and action as UninstallCommand.swift:38 has them.
            put(deleteVault ? "uninstall-delete-vault" : "uninstall", ConfirmFlow.view(symbol: "trash", title: "Remove Hushporter from this Mac?",
                subtitle: (deleteVault ? "Your keys are deleted too; back them up first with hushporter backup." : "Your keys stay in the keychain.")
                    + " The programs need your Mac password next.",
                rows: rows, reason: "remove Hushporter from this Mac", destructive: deleteVault, sample: true, finish: { _ in }))
        }
        // S35: the value row in each step, a made-up value; nothing is read from the vault.
        let m = model(.typical, now: now)
        let fake = "sk-demo-NOT-A-REAL-KEY-4f2a9c1e7b"
        let key = Fx.keys(now: now)[3]
        let steps: [(String, KeyValueRow.Step, String?, Bool)] = [("masked", .idle, nil, false), ("armed", .idle, fake, false), ("holding", .idle, fake, false),
            ("touchid", .approving(.show), nil, false), ("copied", .idle, nil, true), ("editing", .editing, nil, false), ("removing", .removing, nil, false)]
        for (n, st, v, c) in steps {
            Snapshot.writeHosted(VStack(alignment: .leading, spacing: 0) {
                KeyRow(key: key, now: now)
                KeyValueRow(model: m, key: key, demo: (st, v, c), demoHolding: n == "holding").padding(.horizontal, 56).padding(.bottom, 14).padding(.top, 2)
            }
            .frame(width: 720).background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.primary.opacity(0.03)))
            .padding(12).background(Color(nsColor: .windowBackgroundColor)), dark: dark, to: "\(dir)/value-\(n)-\(tag).png")
        }
    }

    // MARK: made-up data

    enum Fx {
        static func key(_ n: String, _ mode: String = "ask", programs: [String] = [], hosts: [String], used: TimeInterval?, added days: Double, now: Date,
                        rotate: Bool = false, expires: TimeInterval? = nil, alwaysAsk: Bool = false) -> Status.Key {
            Status.Key(name: n, mode: mode, programs: programs, hosts: hosts, source: "keychain", lastUsed: used.map { now.addingTimeInterval(-$0) },
                       added: now.addingTimeInterval(-days * 86400), needsRotation: rotate, stored: true, expires: expires.map { now.addingTimeInterval($0) },
                       alwaysAsk: alwaysAsk ? true : nil)
        }

        static func keys(now: Date) -> [Status.Key] {
            [key("ACME_API_KEY", hosts: ["api.acme.example"], used: 600, added: 12, now: now, alwaysAsk: true),
             key("ANTHROPIC_API_KEY", "automatic", programs: ["/opt/homebrew/bin/claude"], hosts: ["api.anthropic.com"], used: 90, added: 40, now: now),
             key("CLOUDFLARE_API_TOKEN", hosts: ["api.cloudflare.com"], used: 86400 * 3, added: 200, now: now, rotate: true),
             key("GITHUB_TOKEN", "automatic", programs: ["/opt/homebrew/bin/gh"], hosts: ["api.github.com"], used: 3600, added: 30, now: now),
             key("OPENAI_API_KEY", hosts: ["api.openai.com"], used: nil, added: 2, now: now),
             key("STRIPE_KEY", hosts: ["api.stripe.com"], used: 7200, added: 90, now: now, expires: 86400 * 5)]
        }

        static func stressKeys(now: Date) -> [Status.Key] {
            let longProgram = "/Users/sample/Projects/acme/very/deep/folder/tools/bin/reconcile-billing-ledgers"
            let longHosts = ["billing-reconciliation.eu-central-1.internal.acme-corporation.example", "api.acme.example"]
            return (0..<200).map { (i: Int) -> Status.Key in
                let long = i % 3 == 0
                let name: String = long ? "ACME_PRODUCTION_BILLING_RECONCILIATION_SERVICE_ACCOUNT_TOKEN_\(i)" : "SERVICE_\(i)_API_KEY"
                let mode: String = i % 2 == 0 ? "automatic" : "ask"
                let programs: [String] = long ? [longProgram] : []
                let hosts: [String] = long ? longHosts : ["api\(i).example.com"]
                let used: TimeInterval? = i % 5 == 0 ? nil : Double(i * 600)
                return key(name, mode, programs: programs, hosts: hosts, used: used, added: Double(i % 90 + 1), now: now,
                           rotate: i % 17 == 0, alwaysAsk: i % 11 == 0)
            }
        }

        static func recent(now: Date, stress: Bool) -> [Audit.Entry] {
            func e(_ ago: TimeInterval, _ kind: String, _ key: String?, _ program: String?, _ outcome: String, _ reason: String? = nil) -> Audit.Entry {
                var x = Audit.Entry(kind: kind, key: key, program: program, outcome: outcome, reason: reason)
                x.at = now.addingTimeInterval(-ago)
                return x
            }
            if stress {
                return (0..<40).map { (i: Int) -> Audit.Entry in
                    let refused = i % 6 == 0
                    let why: String? = refused ? "the host billing-reconciliation.eu-central-1.internal.acme-corporation.example is not on the key's list" : nil
                    return e(Double(i * 300), i % 4 == 0 ? "gate" : "run", "ACME_PRODUCTION_BILLING_RECONCILIATION_SERVICE_ACCOUNT_TOKEN_\(i)",
                             "/Users/sample/Projects/acme/very/deep/folder/tools/bin/reconcile-billing-ledgers", refused ? "refused" : "allowed", why)
                }
            }
            return [e(60, "run", "GITHUB_TOKEN", "/opt/homebrew/bin/gh", "allowed"),
                    e(300, "gate", "ACME_API_KEY", nil, "allowed"),
                    e(900, "run", "ANTHROPIC_API_KEY", "/opt/homebrew/bin/claude", "allowed"),
                    e(1500, "gate", "STRIPE_KEY", nil, "refused", "the host is not on the key's list"),
                    e(2400, "unlock", nil, nil, "allowed"),
                    e(3600, "run", "OPENAI_API_KEY", "/usr/bin/curl", "cancelled"),
                    e(7200, "backup", nil, nil, "allowed", "backup written to 2 place(s)"),
                    e(86400, "lock", nil, nil, "allowed")]
        }
    }
}
#endif
