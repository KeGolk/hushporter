import AppKit
import Foundation
import Security
import SwiftUI
import VaultCore

/// `hushporter import` with no arguments, the menu bar's Import Passwords, and `import FILE` for a password export:
/// the four panels around `ImportEngine` (import spec section 5). The CLI prints counts and app names only.
@MainActor
enum ImportFlow {
    /// A source found on this Mac, with what the import needs to read it.
    struct Found {
        var choice: ImportChoice
        /// Chromium: every profile's rows, passwords still encrypted.
        var rows: [Chromium.Row] = []
        var safeStorage: String?
    }

    static func run(files given: [URL]) -> Never {
        guard let helper = ImportCommand.helper else { fail("the import helper is not installed: run ./install.sh", code: 69) }
        let folder: URL
        do { folder = try ImportFolder.prepare() } catch { fail("could not make the import folder: \(error)") }
        let store: ItemStore
        do { store = try KeychainStoreKeys.open() } catch { fail("the store could not be opened: \(error)", code: 74) }
        guard store.problems.isEmpty else { fail("the store failed its checks, so nothing is written to it: hushporter store status", code: 65) }
        let fileVaultOff = fileVaultIsOff()
        var files = given
        var lines: [String] = []

        flow: while true {
            var inputs: [ImportInput] = []
            var direct: [String] = []
            var browsers: [String] = []
            var asks: [String] = []
            var fileApps: [URL: String] = [:]
            if files.isEmpty {
                let found = detect(helper: helper)
                guard let answer = PanelHost.run(width: ImportLook.width, timeout: 900, { ImportChooseView(choices: found.map(\.choice), finish: $0) }) else { break flow }
                let picked = answer.split(separator: "\n").map(String.init)
                var guides = found.filter { picked.contains($0.choice.app) && !$0.choice.direct }.map { ImportGuide.of($0.choice.app) }
                if picked.contains("+file") { guides.append(ImportGuide.of("+file")) }
                for (i, g) in guides.enumerated() {
                    let path = PanelHost.run(width: ImportLook.width, timeout: 1800) {
                        ImportGuideView(guide: g, index: i, total: guides.count, folder: folder, fileVaultOff: fileVaultOff,
                                        check: { check($0, for: g, helper: helper) }, finish: $0)
                    }
                    if let path { let u = URL(fileURLWithPath: path); files.append(u); fileApps[u] = g.kind == nil ? nil : g.app }
                }
                for f in found where picked.contains(f.choice.app) && f.choice.direct {
                    direct.append(f.choice.app)
                    if let service = f.safeStorage {
                        browsers.append(f.choice.app); asks.append(f.choice.app)
                        let rows = f.rows, app = f.choice.app
                        inputs.append(.direct(app: app, preview: Chromium.preview(rows, browser: app), read: { browserBatch(rows, app: app, service: service) }))
                    } else if f.choice.app == "Bitwarden" {
                        inputs.append(bitwardenInput(helper: helper))
                    }
                }
            }
            inputs += files.map(ImportInput.file)
            guard !inputs.isEmpty else { lines.append("nothing to import"); break flow }
            let started = Date()

            var back = false
            var keyNames = Set(Store.policy().keys.keys)
            keyNames.formUnion(Keychain.accounts())
            let outcome: ImportEngine.Outcome
            do {
                outcome = try ImportEngine.run(
                    inputs: inputs, store: store, helper: helper, folder: folder,
                    mapping: { ImportColumn.autoMap($0) },
                    password: { askFilePassword() },
                    weak: weakScorer(), keyNames: keyNames
                ) { review in
                    let info = reviewInfo(review, asks: asks, apple: fileApps.values.contains("Apple Passwords") || review.sources.contains { $0.app == "Apple Passwords" })
                    let answer = PanelHost.run(width: ImportLook.width, timeout: 600) { ImportReviewView(info: info, finish: $0) }
                    guard let answer, answer != "back" else { back = answer == "back"; return nil }
                    let flags = answer.split(separator: ",")
                    // The answer is the Import button, pressed with the column mapping in view (see `reviewInfo`).
                    return ImportEngine.Choices(replaceExisting: flags.contains("replace"), agentKeys: flags.contains("keys") ? review.apiKeys : [],
                                                acceptGuessedColumns: true)
                }
            } catch {
                Audit.log(.init(kind: "import", outcome: "refused", reason: "\(error)"))
                for f in files where ImportFolder.isInside(f, folder) { _ = ImportFolder.shred(f, folder: folder) }
                fail("could not import: \(error)", code: 65)
            }
            files = []
            if outcome.cancelled {
                Audit.log(.init(kind: "import", outcome: "cancelled", reason: outcome.summary))
                lines.append(outcome.summary)
                if back { continue flow }
                break flow
            }
            let keysOn = applyAgentKeys(outcome.agentKeys)
            Audit.log(.init(kind: "import", outcome: "allowed", reason: outcome.summary + (keysOn > 0 ? "; \(keysOn) API keys for agents" : "")))
            lines.append(outcome.summary + (keysOn > 0 ? "; \(keysOn) API keys usable by agents, each asking first" : ""))
            let done = doneInfo(outcome, inputs: inputs, fileApps: fileApps, direct: direct, browsers: browsers, since: started, keysOn: keysOn)
            let next = PanelHost.run(width: ImportLook.width, timeout: 900) { ImportDoneView(info: done, finish: $0) }
            if next != "more" { break flow }
        }
        for l in lines { print(l) }
        exit(lines.contains { $0.hasPrefix("imported") } ? 0 : 77)
    }

    // MARK: sources

    /// Every source this Mac has, counted without decrypting anything (spec 5.1).
    static func detect(helper: URL) -> [Found] {
        let support = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        let linked = Keychain.read(Sources.bitwardenMaster) != nil
        var sources = ImportSources.detect(support: support, bitwardenCLI: Bitwarden.bw != nil, bitwardenLinked: linked, onePasswordCLI: false)
        let installed = { (id: String) in NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) != nil }
        if !sources.contains(where: { $0.app == "Bitwarden" }), installed("com.bitwarden.desktop") { sources.append(ImportSource(app: "Bitwarden", method: .file)) }
        if installed("com.1password.1password") { sources.append(ImportSource(app: "1Password", method: .file)) }
        if !sources.contains(where: { $0.app == "Firefox" }), installed("org.mozilla.firefox") { sources.append(ImportSource(app: "Firefox", method: .file)) }
        var out: [Found] = []
        for s in sources {
            switch (s.app, s.method) {
            case (_, .direct):
                var rows: [Chromium.Row] = []
                var blocked: String?
                for f in s.loginData {
                    guard let db = FileManager.default.contents(atPath: f.path) else { blocked = "Could not read its passwords"; break }
                    let wal = ((try? FileManager.default.attributesOfItem(atPath: f.path + "-wal"))?[.size] as? Int) ?? 0
                    guard case .chromiumRows(let r)? = try? ImportHelper.run(.chromium(db: db, walBytes: wal), helper: helper) else {
                        blocked = wal > 0 ? "Quit \(s.app) first: it is still writing its passwords" : "Could not read its passwords"
                        break
                    }
                    rows += r.map(\.row)
                }
                let n = rows.filter { !$0.neverSave && !$0.password.isEmpty }.count
                let profiles = s.loginData.count
                out.append(Found(choice: ImportChoice(app: s.app, detail: blocked ?? "\(n.formatted()) login\(n == 1 ? "" : "s")" + (profiles > 2 ? " in \(profiles / 2) profiles" : ""),
                                                      direct: true, kind: .browser, on: blocked == nil && n > 0, blocked: blocked != nil),
                                 rows: rows, safeStorage: s.safeStorageService))
            case ("Bitwarden", .cli):
                out.append(Found(choice: ImportChoice(app: "Bitwarden", detail: "Already linked: read directly, with no file", direct: true, kind: .manager, on: true)))
            case ("Bitwarden", _):
                out.append(Found(choice: ImportChoice(app: "Bitwarden", detail: "A password-protected export, we guide you through it", direct: false, kind: .manager, on: false)))
            case ("Apple Passwords", _):
                out.append(Found(choice: ImportChoice(app: "Apple Passwords", detail: "One export, we guide you through it", direct: false, kind: .manager, on: true)))
            case ("Firefox", _):
                out.append(Found(choice: ImportChoice(app: "Firefox", detail: "One export from about:logins", direct: false, kind: .browser, on: false)))
            case ("1Password", _):
                out.append(Found(choice: ImportChoice(app: "1Password", detail: "A 1PUX export, we guide you through it", direct: false, kind: .manager, on: false)))
            default: break
            }
        }
        // Direct first, then files, as the sample shows them.
        return out.filter(\.choice.direct) + out.filter { !$0.choice.direct }
    }

    /// After the touch: macOS asks whether Hushporter may read the browser's Safe Storage item (it trusts the browser,
    /// not us). A deny gives nil, and the done panel says that browser was not read.
    static func browserBatch(_ rows: [Chromium.Row], app: String, service: String) -> ImportBatch? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
                                kSecUseDataProtectionKeychain as String: false]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, var password = out as? Data else { return nil }
        defer { password.resetBytes(in: 0..<password.count) }
        var key = Chromium.key(safeStorage: password)
        defer { key.resetBytes(in: 0..<key.count) }
        return Chromium.batch(rows, key: key, browser: app)
    }

    /// The linked Bitwarden: counted before the review while the vault is unlocked, else read only after the touch.
    static func bitwardenInput(helper: URL) -> ImportInput {
        let read: () throws -> ImportBatch? = {
            guard var json = Bitwarden.exportJSON() else { return nil }
            defer { json.resetBytes(in: 0..<json.count) }
            return try ImportHelper.run(.parse(format: .bitwardenJSON, bytes: json, mapping: nil), helper: helper).batch
        }
        guard Session.current() != nil, let preview = try? read() else { return .direct(app: "Bitwarden", preview: nil, read: read) }
        return .direct(app: "Bitwarden", preview: preview, read: { preview })
    }

    /// The guide's check on a file that arrived: the export we asked for, or why not. Detection runs in the helper.
    static func check(_ url: URL, for g: ImportGuide, helper: URL) -> String? {
        let wrong = g.kind == nil ? "This file is not an export Hushporter reads. Export as CSV with a header row."
                                  : "This does not look like \(article(g.app)) \(g.app) export."
        guard let bytes = FileManager.default.contents(atPath: url.path), !bytes.isEmpty else { return "That file could not be read." }
        if BitwardenEncrypted.isPasswordProtected(bytes) { return g.expect.isEmpty || g.expect.contains(.bitwardenJSON) ? nil : wrong }
        guard case .format(let f)? = try? ImportHelper.run(.detect(head: ImportDetect.head(bytes)), helper: helper) else { return "That file could not be read." }
        if let f { return g.expect.isEmpty || g.expect.contains(f) ? nil : wrong }
        if g.kind == nil, ImportColumn.autoMap(bytes) != nil { return nil }
        // No header names we know: the helper may still find the columns from what the cells look like (shown in the review).
        if g.kind == nil, (try? ImportHelper.run(.parse(format: .genericCSV, bytes: bytes, mapping: nil), helper: helper))?.batch != nil { return nil }
        return g.kind == nil ? "No column in this file looks like passwords. Export as CSV with a header row." : wrong
    }

    static func article(_ s: String) -> String { "AEIOU".contains(s.prefix(1)) ? "an" : "a" }

    static func askFilePassword() -> Data? {
        // ponytail: SwiftUI's SecureField gives a String; it becomes bytes at once and is not kept.
        PanelHost.run(width: 440) { ImportPasswordView(finish: $0) }.map { Data($0.utf8) }
    }

    static func weakScorer() -> ((Data) -> Bool)? {
        guard let fn = Strength.scorer().0 else { return nil }
        return { Strength.score(fn, String(decoding: $0, as: UTF8.self)) < 3 }
    }

    static func fileVaultIsOff() -> Bool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/fdesetup")
        p.arguments = ["status"]
        let out = Pipe(); p.standardOutput = out; p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return false }
        let s = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        return s.contains("FileVault is Off")
    }

    // MARK: after the touch

    /// The API keys the user let agents use: each a vault key that points at its item's field, asking every time and
    /// bound to no program or host, so its first use still needs the user (spec 5.3).
    static func applyAgentKeys(_ offers: [ImportReview.APIKeyOffer]) -> Int {
        guard !offers.isEmpty else { return 0 }
        var p = Store.policy()
        for o in offers where p.keys[o.suggestedName] == nil {
            var r = KeyRule()
            r.mode = .ask
            r.item = ItemLink(item: o.item, field: o.field)
            r.note = "imported, \(o.provider)"
            p.keys[o.suggestedName] = r
        }
        do { try Store.save(p) } catch { return 0 }
        return offers.filter { p.keys[$0.suggestedName]?.item?.item == $0.item }.count
    }

    // MARK: what the panels say

    static func reviewInfo(_ r: ImportReview, asks: [String], apple: Bool) -> ImportReviewInfo {
        let total = r.byType.values.reduce(0, +)
        var from = r.sources.isEmpty ? "Nothing counted yet" : r.sources.map { "\($0.app) \($0.items.formatted())" }.joined(separator: ", ")
        // Which column became what for a CSV we had to map: shown here, and a guess from the cells is stored only on Import.
        if !r.columnMaps.isEmpty { from += " (" + r.columnMaps.map { $0.report.summary }.joined(separator: "; ") + ")" }
        var becomes = r.byType.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key.rawValue < $1.key.rawValue }.map { t, n -> String in
            var s = ImportText.typeName(t, n)
            if t == .login {
                let extra = [r.withOTP > 0 ? "\(r.withOTP.formatted()) with one-time codes" : nil, r.passkeysStored > 0 ? "\(r.passkeysStored.formatted()) with passkeys" : nil].compactMap { $0 }
                if !extra.isEmpty { s += " (" + extra.joined(separator: ", ") + ")" }
            }
            return s
        }.joined(separator: ", ")
        if becomes.isEmpty { becomes = "Nothing yet" }
        if r.attachments > 0 { becomes += "; \(r.attachments.formatted()) attachment\(r.attachments == 1 ? "" : "s")" }
        var dup = r.duplicatesMerged == 0 ? "None found." : "\(r.duplicatesMerged.formatted()) merged: same site and username."
        if r.hadAnotherPassword > 0 { dup += " \(r.hadAnotherPassword.formatted()) had another password: the newest is kept, the rest go to its history." }
        var health: String
        let h = ImportText.health(weak: r.weak ?? 0, reused: r.reused)
        health = h.isEmpty ? (r.weak == nil ? "\(r.reused) reused. Weak passwords are not scored: zxcvbn is not installed." : "No weak or reused passwords found.") : h + "."
        if r.sealed > 0 { health += " Browser passwords are checked after the touch." }
        let skipped = r.skipped.values.reduce(0, +)
        if skipped > 0 { dup += " \(skipped.formatted()) left out: trash, never-save sites and kinds we do not read." }
        var missing: [String] = []
        if apple { missing.append("Apple's Wi-Fi passwords, Sign in with Apple and shared groups you did not create") }
        if !asks.isEmpty { missing.append("\(ImportText.list(asks)) passkeys") }
        let notIn = missing.isEmpty ? nil : ImportText.list(missing) + ". " + (apple && !asks.isEmpty ? "Apple and the browsers do not export these." : apple ? "Apple does not export these." : "Browsers do not export these.")
        return ImportReviewInfo(total: total, from: from, becomes: becomes, duplicates: dup, health: health, notInFiles: notIn,
                                pending: r.pending, apiKeyNames: r.apiKeys.map(\.suggestedName), wouldChange: r.wouldChangeExisting,
                                keychainAsks: asks)
    }

    static func doneInfo(_ o: ImportEngine.Outcome, inputs: [ImportInput], fileApps: [URL: String], direct: [String], browsers: [String],
                         since: Date, keysOn: Int) -> ImportDoneInfo {
        var lines: [ImportDoneInfo.Line] = []
        let files = inputs.compactMap { i -> URL? in if case .file(let u) = i { return u }; return nil }
        for (u, c) in zip(files, o.cleanup) {
            let what = fileApps[u].map { "The \($0) export" } ?? "The export \(u.lastPathComponent)"
            if c.deleted {
                var t = "\(what) is deleted." + (c.wasOutsideFolder ? "" : " It never left the import folder.")
                if c.wasInICloud { t += " It was in iCloud Drive, which keeps deleted files for 30 days: empty Recently Deleted there." }
                lines.append(.init(ok: !c.wasInICloud, text: t))
            } else {
                lines.append(.init(ok: false, text: "\(what) could not be deleted. Delete \(u.lastPathComponent) yourself and empty the Trash."))
            }
        }
        let read = direct.filter { !o.notRead.contains($0) }
        if !read.isEmpty {
            lines.append(.init(ok: true, text: "\(ImportText.list(read)) \(read.count == 1 ? "was" : "were") read directly. No file was made for \(read.count == 1 ? "it" : "them")."))
        }
        for app in o.notRead {
            lines.append(.init(ok: false, text: browsers.contains(app)
                ? "\(app) was not read: macOS did not let Hushporter use its Safe Storage key. Import again and click Allow."
                : "\(app) could not be read. Check that it is unlocked in its app, then import again."))
        }
        if !files.isEmpty, let snap = TimeMachine.snapshots(since: since).last {
            lines.append(.init(ok: false, text: "A Time Machine snapshot from \(snap.formatted(date: .omitted, time: .shortened)) may still hold the file. macOS removes it within 24 hours.",
                               action: (label: "Remove that snapshot now (asks for your Mac password)", run: { TimeMachine.delete(snap) })))
        }
        return ImportDoneInfo(imported: o.imported, cleanup: lines, browsers: browsers.filter { !o.notRead.contains($0) },
                              weak: o.written?.weak, reused: o.written?.reused ?? 0, keysOn: keysOn)
    }
}

/// Local Time Machine snapshots cover the whole volume, exclusions or not (spec section 7).
enum TimeMachine {
    static let stamp: DateFormatter = { let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyy-MM-dd-HHmmss"; return f }()

    static func snapshots(since: Date) -> [Date] {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/tmutil")
        p.arguments = ["listlocalsnapshotdates", "/"]
        let out = Pipe(); p.standardOutput = out; p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return [] }
        let s = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        return s.split(separator: "\n").compactMap { stamp.date(from: String($0).trimmingCharacters(in: .whitespaces)) }.filter { $0 >= since }.sorted()
    }

    /// `tmutil deletelocalsnapshots` needs root: sudo asks through our own askpass panel. Runs in the background.
    static func delete(_ date: Date) {
        PanelGuard.check("sudo")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        p.arguments = ["-A", "/usr/bin/tmutil", "deletelocalsnapshots", stamp.string(from: date)]
        // The askpass gets the Mac password: it must be this build as the kernel sees it, never a path from argv[0].
        guard let askpass = SelfPath.executable else { FileHandle.standardError.write(Data((SelfPath.refusal + "\n").utf8)); return }
        p.environment = SudoEnv.askpass(askpass, home: NSHomeDirectory(), user: NSUserName())
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try? p.run()
    }
}

#if DEBUG
extension ImportFlow {
    /// `import --test-run FOLDER STORE` (debug builds only): every file in FOLDER through the helper and the engine
    /// into a store with in-memory keys, choices "import, API keys on", the same audit line and CLI output.
    static func testRun(folder: String, store dir: String) -> Never {
        guard let helper = ImportCommand.helper else { fail("no helper", code: 69) }
        let f = URL(fileURLWithPath: folder, isDirectory: true)
        let files = ((try? FileManager.default.contentsOfDirectory(at: f, includingPropertiesForKeys: nil)) ?? []).sorted { $0.path < $1.path }
        do {
            let store = try ItemStore(dir: URL(fileURLWithPath: dir, isDirectory: true), keys: MemoryKeySource())
            let o = try ImportEngine.run(inputs: files.map(ImportInput.file), store: store, helper: helper, folder: f,
                                         mapping: { ImportColumn.autoMap($0) }, weak: weakScorer()) { r in
                print("review: \(r.byType.values.reduce(0, +)) items, \(r.apiKeys.count) API keys offered")
                return ImportEngine.Choices(agentKeys: r.apiKeys, acceptGuessedColumns: true)
            }
            Audit.log(.init(kind: "import", outcome: "allowed", reason: o.summary))
            print(o.summary)
            exit(0)
        } catch { fail("\(error)") }
    }
}
#endif
