import Foundation
import VaultCore

/// `uninstall [--dry-run] [--delete-vault]` (M13): removes what Hushporter put on this Mac, listed from what is
/// actually there. The vault stays in the keychain unless --delete-vault is given; back it up first with
/// `hushporter backup FILE`. Touch ID in our panel before anything is removed; the programs folder last, with sudo.
@MainActor
enum UninstallCommand {
    static let usage = "usage: hushporter uninstall [--dry-run] [--delete-vault]"

    static func run(_ a: [String]) -> Never {
        guard a.allSatisfy({ ["--dry-run", "--delete-vault"].contains($0) }) else { fail(usage, code: 64) }
        let deleteVault = a.contains("--delete-vault")
        var home = FileManager.default.homeDirectoryForCurrentUser
        var dest = (Handover.installed as NSString).deletingLastPathComponent
        var test = false
        #if DEBUG
        // Tests: a temp HOME and a fake programs folder; the keychain, sudo and claude are never touched.
        if let h = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_HOME"], ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"] != nil {
            home = URL(fileURLWithPath: h); dest = h + "/libexec/hushporter"; test = true
        }
        #endif
        var vault = test ? [] : Keychain.allAccounts()
        #if DEBUG
        // Samples: a made-up vault size, names only, never read from the keychain.
        if test, let n = Int(ProcessInfo.processInfo.environment["HUSHPORTER_TEST_VAULT_COUNT"] ?? "") { vault = (0..<n).map { "SAMPLE_\($0)" } }
        #endif
        let honey = HoneyCommand.load()   // tests: from HUSHPORTER_TEST_STATE, never the keychain
        var items = Uninstall.plan(home: home, dest: dest, honey: honey, vaultCount: vault.count)
        if !deleteVault { items.removeAll { $0.kind == .vault } }
        guard !items.isEmpty else { print("nothing of Hushporter is left on this Mac"); exit(0) }
        if a.contains("--dry-run") {
            for i in items { print("would remove: \(i.label)") }
            if !deleteVault, !vault.isEmpty { print("would keep: \(vault.count) vault items in the keychain (add --delete-vault to remove them)") }
            exit(0)
        }
        let rows = items.map { ($0.title, $0.detail) } + (deleteVault || vault.isEmpty ? [] : [("Vault", "\(vault.count) items, kept")])
        guard ConfirmFlow.present(symbol: "trash", title: "Remove Hushporter from this Mac?",
                                  subtitle: (deleteVault ? "Your keys are deleted too; back them up first with hushporter backup."
                                                         : "Your keys stay in the keychain.") + " The programs need your Mac password next.",
                                  rows: rows, action: "Remove with Touch ID", reason: "remove Hushporter from this Mac",
                                  destructive: deleteVault) else { fail("cancelled", code: 77) }
        var failed = false
        func done(_ i: Uninstall.Item, _ ok: Bool) { print(ok ? "removed: \(i.label)" : "could not remove: \(i.label)"); failed = failed || !ok }
        let fm = FileManager.default
        for i in items where i.kind != .program {
            switch i.kind {
            case .loginItem:
                if !test { _ = runQuiet("/bin/launchctl", ["bootout", "gui/\(getuid())", i.path]) }
                done(i, (try? fm.removeItem(atPath: i.path)) != nil)
            case .state, .browserHost:
                done(i, (try? fm.removeItem(atPath: i.path)) != nil)
            case .honeytoken:
                var ok = true
                for e in honey where e.file == i.path {
                    guard let t = try? String(contentsOfFile: e.file, encoding: .utf8), let n = Uninstall.unplant(t, e) else { continue }
                    ok = ok && (try? Data(n.utf8).write(to: URL(fileURLWithPath: e.file))) != nil
                }
                done(i, ok)
            case .mod:
                // The marketplace copy Claude Code runs; the root-owned files go with the programs folder.
                done(i, test || runQuiet("/usr/bin/env", ["claude", "plugin", "uninstall", "hushporter@hushporter"]) == 0)
            case .vault:
                done(i, test || vault.allSatisfy { Keychain.delete($0) })   // a test run never touches the keychain
            case .program: break
            }
        }
        if let p = items.first(where: { $0.kind == .program }) {
            if test { done(p, (try? fm.removeItem(atPath: p.path)) != nil) }
            else {
                PanelGuard.check("sudo")
                done(p, runQuiet("/usr/bin/sudo", ["-A", "/bin/rm", "-rf", p.path],
                                 only: SudoEnv.askpass(Handover.installed, home: NSHomeDirectory(), user: NSUserName())) == 0)
            }
        }
        exit(failed ? 1 : 0)
    }

    /// Runs a program with no output shown; its exit status.
    /// `only`: the whole environment instead of this process's.
    static func runQuiet(_ exe: String, _ args: [String], only: [String: String]? = nil) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = only ?? ProcessInfo.processInfo.environment
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return -1 }
        p.waitUntilExit()
        return p.terminationStatus
    }
}
