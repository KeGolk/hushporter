import Foundation
import SwiftUI
import VaultCore

/// Encrypted copies only. `backup FILE`: every key and rule, sealed with AES-GCM under a passphrase typed in the
/// native panel (PBKDF2-SHA256, 600,000 rounds). `restore FILE` reverses it. `export-bitwarden FILE`: Bitwarden's own
/// encrypted_json export, sealed with your Bitwarden account key. No plain-text export exists on purpose.
enum Backup {
    typealias Contents = Sealing.Contents
    static func seal(_ c: Contents, passphrase: String) throws -> Data { try Sealing.seal(c, passphrase: passphrase) }
    static func open(_ d: Data, passphrase: String) throws -> Contents { try Sealing.open(d, passphrase: passphrase) }

    static func write(_ data: Data, to path: String) -> Bool {
        FileManager.default.createFile(atPath: path, contents: data, attributes: [.posixPermissions: 0o600])
    }

    @MainActor
    static func backup(_ path: String) -> Never {
        let p = Store.policy()
        let names = Keychain.accounts()
        // Touch ID first: the panel below is typed into, and computer use could type; it cannot touch the sensor.
        guard ConfirmFlow.present(symbol: "externaldrive.fill", title: "Back up your vault?", subtitle: "Every key and rule, encrypted with a passphrase you choose next.",
                                  rows: [("Keys", "\(names.count)"), ("To", path)], action: "Continue with Touch ID",
                                  reason: "back up your vault, encrypted") else { fail("cancelled", code: 77) }
        guard let pass = PanelHost.run(width: 400, { finish in PassphraseView(title: "Back up \(names.count) keys", confirm: true, finish: finish) }) else { fail("cancelled", code: 77) }
        var keys: [String: String] = [:]
        for n in names { keys[n] = Store.value(n) }
        guard let sealed = try? seal(Contents(keys: keys, policy: p), passphrase: pass), write(sealed, to: path) else { fail("could not write \(path)") }
        Audit.log(.init(kind: "backup", outcome: "allowed", reason: "\(keys.count) keys, encrypted"))
        print("backed up \(keys.count) keys to \(path) (encrypted)")
        exit(0)
    }

    /// Format 1 applies only valid keys and the rules attached to those keys.
    static func preview(_ data: Data) -> Never {
        guard let pass = RecoverySecrets.ask("Passphrase: ") else {
            fail("open Terminal to enter the backup passphrase for this dry run.", code: 77)
        }
        guard let contents = try? open(data, passphrase: pass) else { fail("wrong passphrase or not a backup", code: 65) }
        let keys = contents.keys.keys.filter(KeyName.isValid)
        let rules = keys.filter { contents.policy.keys[$0] != nil }.count
        let keyCount = "\(keys.count) \(keys.count == 1 ? "key" : "keys")"
        let ruleCount = "\(rules) matching \(rules == 1 ? "rule" : "rules")"
        print("would restore \(keyCount) and \(ruleCount)")
        print("dry run: nothing was written")
        exit(0)
    }

    @MainActor
    static func restore(_ path: String) -> Never {
        guard let data = FileManager.default.contents(atPath: path) else { fail("cannot read \(path)", code: 66) }
        guard let pass = PanelHost.run(width: 400, { finish in PassphraseView(title: "Restore from backup", confirm: false, finish: finish) }) else { fail("cancelled", code: 77) }
        guard let c = try? open(data, passphrase: pass) else { fail("wrong passphrase or not a backup", code: 65) }
        let names = c.keys.keys.sorted()
        guard ConfirmFlow.present(symbol: "arrow.counterclockwise", title: "Restore \(names.count) keys?",
                                  subtitle: "Keys with the same name are replaced. Your preferences stay as they are.",
                                  rows: [("Keys", names.joined(separator: ", ")), ("From", path)],
                                  action: "Restore with Touch ID", reason: "restore \(names.count) keys into your vault") else { fail("cancelled", code: 77) }
        var p = Store.policy()
        for n in names where KeyName.isValid(n) {
            do { try Store.put(n, c.keys[n]!) } catch { fail("\(error)") }
            if let r = c.policy.keys[n] { p.keys[n] = r }
        }
        try? Store.save(p)
        Audit.log(.init(kind: "store", key: "\(names.count) keys", outcome: "allowed", reason: "restored from backup", via: "restore"))
        print("restored \(names.count) keys")
        exit(0)
    }

    @MainActor
    static func exportBitwarden(_ path: String) -> Never {
        guard ConfirmFlow.present(symbol: "square.and.arrow.up", title: "Export your Bitwarden vault?",
                                  subtitle: "Encrypted with your Bitwarden account key: it imports back into the same account only.",
                                  rows: [("To", path), ("Format", "encrypted_json")],
                                  action: "Export with Touch ID", reason: "export your Bitwarden vault, encrypted") else { fail("cancelled", code: 77) }
        guard let s = Bitwarden.session() else { fail("could not unlock Bitwarden", code: 74) }
        defer { _ = Bitwarden.run(["lock"], env: ["BW_SESSION": s]) }
        let (rc, _) = Bitwarden.run(["export", "--format", "encrypted_json", "--output", path], env: ["BW_SESSION": s])
        guard rc == 0, FileManager.default.fileExists(atPath: path) else { fail("bw export failed (\(rc))") }
        chmod(path, 0o600)
        Audit.log(.init(kind: "backup", outcome: "allowed", reason: "Bitwarden encrypted export"))
        print("exported Bitwarden vault to \(path) (encrypted)")
        exit(0)
    }

    @MainActor
    static func rename(_ old: String, _ new: String) -> Never {
        guard KeyName.isValid(old), KeyName.isValid(new), old != new else { fail("usage: rename OLD NEW (letters, digits, _)", code: 64) }
        var p = Store.policy()
        guard p.keys[old] != nil || Keychain.read(old) != nil else { fail("no key named \(old)", code: 65) }
        guard p.keys[new] == nil, Keychain.read(new) == nil else { fail("\(new) already exists", code: 65) }
        guard ConfirmFlow.present(symbol: "pencil", title: "Rename \(old)?", subtitle: "Programs and scripts that use the old name must use the new one.",
                                  rows: [("From", old), ("To", new)], action: "Rename with Touch ID", reason: "rename \(old) to \(new)") else { fail("cancelled", code: 77) }
        if let v = Store.value(old) {
            do { try Store.put(new, v) } catch { fail("\(error)") }
            Keychain.delete(old)
        }
        p.keys[new] = p.keys[old] ?? KeyRule()
        p.keys[old] = nil
        try? Store.save(p)
        Audit.log(.init(kind: "rule", key: new, outcome: "allowed", reason: "renamed from \(old)"))
        print("renamed \(old) to \(new)")
        exit(0)
    }
}

struct PassphraseView: View {
    let title: String
    let confirm: Bool
    let finish: (String?) -> Void
    @State private var first = ""
    @State private var second = ""
    @State private var note: String?
    @FocusState private var focused: Int?

    var body: some View {
        VStack(spacing: 0) {
            IconTile(symbol: "lock.doc.fill").padding(.top, 26)
            Text(title).font(.system(size: 15, weight: .semibold)).padding(.top, 16)
            Text(confirm ? "Choose a passphrase. Without it the backup cannot be opened, by you or anyone." : "The passphrase you chose for this backup.")
                .font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.horizontal, 28)
            SecureField("Passphrase", text: $first).focused($focused, equals: 0).field(focused: focused == 0)
                .padding(.horizontal, 20).padding(.top, 18).onSubmit(next)
            if confirm {
                SecureField("Again", text: $second).focused($focused, equals: 1).field(focused: focused == 1)
                    .padding(.horizontal, 20).padding(.top, 8).onSubmit(next)
            }
            if let note { Text(note).font(.system(size: 11)).foregroundStyle(.red).padding(.top, 8) }
            HStack(spacing: 10) {
                Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                Button(confirm ? "Back up" : "Open", action: next).buttonStyle(CapsuleButton(prominent: true)).keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 20)
        }
        .onAppear { focused = 0 }
    }

    private func next() {
        if confirm && first.count < 12 { note = "At least 12 characters."; return }
        if confirm && first != second { note = "The two do not match."; return }
        guard !first.isEmpty else { return }
        finish(first)
    }
}
