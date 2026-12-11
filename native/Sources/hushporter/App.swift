import AppKit
import SwiftUI
import VaultCore

// The menu bar item and the vault window. The app holds no key values: it reads names and rules, relocks the vault
// when the Mac locks or sleeps, and every widening change asks for Touch ID.

@MainActor
@Observable
final class VaultModel {
    var status: Status
    private let persistLanguage: ((LanguagePreference) throws -> Void)?
    var languageSaveFailed = false
    var now = Date()
    var section: Section = .overview
    var selectedKey: String?
    var filter: Report?
    var fixing: Finding?
    var checking = false
    var bw: [String: String] = [:]
    /// The use pass this app holds, if one runs (PassKeeper); refreshed with everything else.
    var pass: UsePass?
    /// Decisions the pass answered, and writes among them (PassDesk.usage).
    var passUsage = (used: 0, writes: 0)
    /// Pass step 3: vault changes the running full pass answered, and "Allow full passes" in Preferences.
    var passChanges = 0
    var fullPasses = false
    /// S35: a value shown in the window, or our item on the clipboard. Never written anywhere.
    let reveal = ValueReveal()
    /// M14: the Get Started card's logic and actions.
    let setup = SetupModel()

    init() {
        persistLanguage = { try $0.save(in: Store.policy(), using: Store.save) }
        status = Status.collect()
        Loc.use(setting: status.language)
        setup.model = self
    }

    #if DEBUG
    /// `snapshot --audit` only: a model built by hand from made-up data. `refresh` does nothing on it, so nothing shown
    /// is ever read from this device.
    private(set) var madeUp = false
    init(madeUp status: Status, persistLanguage: ((LanguagePreference) throws -> Void)? = nil) {
        self.status = status
        self.persistLanguage = persistLanguage
        madeUp = true
        setup.model = self
    }
    #endif

    enum Section: String, CaseIterable, Identifiable {
        case overview = "Overview", health = "Health", keys = "Keys", activity = "Activity", preferences = "Preferences"
        var id: String { rawValue }
        var icon: String {
            switch self {
            case .overview: return "square.grid.2x2"
            case .health: return "heart.text.square"
            case .keys: return "key.horizontal"
            case .activity: return "clock.arrow.circlepath"
            case .preferences: return "gearshape"
            }
        }
    }

    func refresh() {
        #if DEBUG
        if madeUp { return }
        #endif
        let latest = Status.collect()
        if latest.language != status.language { Loc.use(setting: latest.language) }
        status = latest; now = Date(); pass = PassKeeper.shared.current; passUsage = PassKeeper.shared.usage
        passChanges = PassKeeper.shared.changesUsed; fullPasses = Store.policy().settings.fullPasses == true
        // Switched off from the command line: the running full pass ends here, with its summary.
        if pass?.full != nil && !fullPasses { PassKeeper.shared.fullPassesSwitchedOff() }
        setup.afterRefresh()
    }

    func setLanguage(_ choice: LanguagePreference) {
        guard !unreadable, let persistLanguage else { return }
        do {
            try persistLanguage(choice)
            Loc.use(setting: choice.storedValue)
            status.language = choice.storedValue
            languageSaveFailed = false
        } catch {
            languageSaveFailed = true
        }
    }

    /// On asks for Touch ID in the command's own panel (no wait in the click); off needs none and ends a running full pass.
    func setFullPasses(_ on: Bool) {
        if on { return child(["pass", "allow-full", "on"]) }
        var p = Store.policy(); p.settings.fullPasses = nil; try? Store.save(p)
        Audit.log(.init(kind: "pass", outcome: "allowed", reason: "full passes switched off"))
        PassKeeper.shared.fullPassesSwitchedOff(); refresh()
    }

    /// The keychain refused the rules to this build: no count, list or save means anything until install.sh runs again.
    var unreadable: Bool { status.vaultUnreadable == true }

    var remaining: String? {
        guard let until = status.unlockedUntil, until > now else { return nil }
        let m = Int(until.timeIntervalSince(now) / 60)
        return m >= 60 ? "\(m / 60) h \(m % 60) min" : "\(max(m, 1)) min"
    }

    var attention: Int {
        status.keys.filter(\.needsRotation).count + (status.plaintextLeft.isEmpty ? 0 : 1)
    }

    var openItems: Int { status.accounts.flatMap(\.items).filter { $0.data.contains("Passwords") && !$0.done }.count }

    var usesToday: Int {
        let start = Calendar.current.startOfDay(for: now)
        return status.recent.filter { $0.kind == "run" && $0.outcome == "allowed" && $0.at >= start }.count
    }

    func lock() { reveal.dropAll(); PassKeeper.shared.end(.vaultLocked); Session.lock(); Audit.log(.init(kind: "lock", outcome: "allowed")); refresh() }

    /// The menu's Start Pass: the same start panel an agent's `hushporter pass` gets, asked by the menu bar app itself.
    func startPass() {
        Thread.detachNewThread { _ = PassKeeper.shared.startAsked(.standard, writes: false, asker: PassAsker(pid: getpid(), chain: ["Hushporter menu bar"])) }
    }
    func endPass() { PassKeeper.shared.end(.endPass); refresh() }

    private var pending: AnyObject?

    /// Async: the window keeps serving the Touch ID sheet while it waits.
    func unlock() {
        pending = Auth.begin("unlock your vault") { ok in
            self.pending = nil
            guard ok else { return }
            try? Session.open(hours: self.status.unlockHours)
            Audit.log(.init(kind: "unlock", outcome: "allowed"))
            self.refresh()
            self.check(force: false)
        }
    }

    func setMode(_ name: String, ask: Bool) {
        if !ask {
            pending = Auth.begin("let \(name) be used without asking") { ok in
                self.pending = nil
                if ok { self.applyMode(name, ask: false) }
            }
            return
        }
        applyMode(name, ask: true)
    }

    private func applyMode(_ name: String, ask: Bool) {
        var p = Store.policy()
        p.keys[name]?.mode = ask ? .ask : .automatic
        try? Store.save(p)
        Audit.log(.init(kind: "rule", key: name, outcome: "allowed", reason: ask ? "ask" : "automatic"))
        refresh()
    }

    func unbind(_ name: String, _ program: String) {
        var p = Store.policy()
        p.keys[name]?.programs.removeAll { $0 == program }
        p.keys[name]?.pins?[program] = nil
        try? Store.save(p)
        Audit.log(.init(kind: "rule", key: name, program: program, outcome: "allowed", reason: "unbind"))
        refresh()
    }

    /// Opens a panel in a child process: the add flow is the same binary, same checks.
    func add(_ name: String) {
        guard let me = Self.me else { return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: me)
        p.arguments = ["add", name]
        p.terminationHandler = { _ in Task { @MainActor in self.refresh() } }
        try? p.run()
    }

    func forget(_ name: String) {
        guard let me = Self.me else { return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: me)
        p.arguments = ["forget", name]
        p.terminationHandler = { _ in Task { @MainActor in self.refresh() } }
        try? p.run()
    }

    func setHours(_ h: Double) {
        var p = Store.policy()
        // M3: a longer window asks with Touch ID in the CLI's own panel; no wait here in the click.
        if p.settings.raisesUnlock(to: h) { return child(["hours", "\(h)"]) }
        p.settings.unlockHours = h; try? Store.save(p); refresh()
    }

    func setTouchIDForSudo(_ on: Bool) {
        var p = Store.policy(); p.settings.touchIDForSudo = on; try? Store.save(p); refresh()
    }

    func toggleDone(_ email: String, _ item: String, _ done: Bool) { Accounts.setDone("\(email)|\(item)", done); refresh() }

    // MARK: health

    var healthCount: Int { status.health?.findings.count ?? 0 }

    /// The check runs in a child process (this same binary), so passwords never sit in the window's memory.
    func check(force: Bool) {
        guard !checking else { return }
        if !force {
            guard status.checkOnOpen, remaining != nil, status.source != "keychain" else { return }
            if let h = status.health, now.timeIntervalSince(h.checked) < 86_400 { return }
        }
        checking = true
        child(force ? ["check", "--quiet"] : ["check", "--quiet", "--if-unlocked"]) { self.checking = false; self.refreshBitwarden() }
    }

    /// This build, as the kernel sees it (never argv[0]); nil, with the refusal on stderr, when a release build is not
    /// the installed one.
    static var me: String? {
        if let e = SelfPath.executable { return e }
        FileHandle.standardError.write(Data((SelfPath.refusal + "\n").utf8))
        return nil
    }

    func child(_ args: [String], then: (() -> Void)? = nil) {
        guard let me = Self.me else { then?(); return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: me)
        p.arguments = args
        p.terminationHandler = { _ in Task { @MainActor in then?(); self.refresh() } }
        if (try? p.run()) == nil { then?() }
    }

    func open(_ url: String) {
        guard let u = URL(string: url), ["https", "http"].contains(u.scheme ?? "") else { return }
        NSWorkspace.shared.open(u)
    }

    func openInBitwarden(_ id: String) {
        let server = bw["serverUrl"].flatMap { $0.isEmpty ? nil : $0 } ?? "https://vault.bitwarden.com"
        open("\(server)/#/vault?itemId=\(id)")
    }

    func markTwoFactor(_ id: String) { Accounts.setDone("\(id)|twoFactor", true); fixing = nil; child(["check", "--quiet", "--if-unlocked"]) }

    var sourceChosen: Bool { Store.policy().settings.source != nil }

    func setSource(_ v: String) { var p = Store.policy(); p.settings.source = v; try? Store.save(p); refresh() }

    /// Backup settings the window changes itself: cadence, drill interval, places. Words and paths only.
    func changeBackup(_ edit: (inout BackupSettings) -> Void) {
        guard RecoveryEnv.mayWrite else { return }
        let v = RecoveryEnv.vault()
        let old = RecoveryEnv.settings(v)
        var s = old ?? BackupSettings()
        edit(&s)
        // Turning backups off or taking a place away asks for Touch ID: those go through `backup off` and
        // `backup remove-place`, whose panel asks. This in-place save never lowers protection.
        guard !BackupSettings.lowersProtection(from: old, to: s) else { refresh(); return }
        try? RecoveryEnv.saveSettings(s, v)
        refresh()
    }

    func setCheckOnOpen(_ on: Bool) { var p = Store.policy(); p.settings.checkOnOpen = on; try? Store.save(p); refresh() }

    /// `bw status` needs no unlock: server, address, last sync, signed in or not. No vault data.
    func refreshBitwarden() {
        Task.detached {
            let (rc, out) = Bitwarden.run(["status"])
            let o = rc == 0 ? (try? JSONSerialization.jsonObject(with: Data(out.utf8)) as? [String: Any]) ?? [:] : [:]
            let m = o.compactMapValues { $0 as? String }
            await MainActor.run { self.bw = m }
        }
    }

    var bwSignedIn: Bool { (bw["status"] ?? "unauthenticated") != "unauthenticated" }

    var bwLine: String {
        guard Bitwarden.bw != nil else { return "Bitwarden CLI not installed: brew install bitwarden-cli" }
        guard bwSignedIn else { return "Not signed in. Sign in once in Terminal; your password goes to Bitwarden only." }
        let host = bw["serverUrl"].flatMap { URL(string: $0)?.host } ?? "vault.bitwarden.com"
        let sync = bw["lastSync"].flatMap(Login.date).map { "last sync " + ago($0, now: now).lowercased() } ?? "never synced"
        return [host, bw["userEmail"] ?? "", sync].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    /// Opens Terminal with `bw login`: Bitwarden asks for the password and code there, never this app or Claude.
    func bitwardenSignIn() {
        let f = Audit.dir.appendingPathComponent("bitwarden-sign-in.command")
        let script = "#!/bin/sh\n# Sign in to the Bitwarden CLI once. For bitwarden.eu or a self-hosted server run first:\n#   bw config server https://vault.bitwarden.eu\nbw login\necho; echo 'Done. You can close this window.'\n"
        FileManager.default.createFile(atPath: f.path, contents: Data(script.utf8), attributes: [.posixPermissions: 0o700])
        NSWorkspace.shared.open(f)
    }

    func saveThen(_ name: String, _ then: @escaping (String) -> Void) {
        PanelGuard.check("a save panel")
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Documents")
        if panel.runModal() == .OK, let u = panel.url { then(u.path) }
    }

    func openThen(_ then: @escaping (String) -> Void) {
        PanelGuard.check("an open panel")
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let u = panel.url { then(u.path) }
    }

    func openFolderThen(_ then: @escaping (String) -> Void) {
        PanelGuard.check("an open panel")
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true; panel.canChooseFiles = false; panel.canCreateDirectories = true; panel.allowsMultipleSelection = false
        panel.prompt = "Use this folder"
        if panel.runModal() == .OK, let u = panel.url { then(u.path) }
    }

    func rename(_ old: String, _ new: String) { child(["rename", old, new]) }
}

// MARK: Menu bar

struct MenuView: View {
    @Bindable var model: VaultModel
    let openWindow: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let p = model.pass, p.until > model.now {
                if p.full != nil { FullPassMenuBlock(pass: p, now: model.now, changes: model.passChanges, end: model.endPass) }
                else { PassMenuBlock(pass: p, now: model.now, used: model.passUsage.used, writesUsed: model.passUsage.writes, end: model.endPass) }
            }
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(model.remaining == nil ? Color.secondary.opacity(0.15) : Color.green.opacity(0.18)).frame(width: 34, height: 34)
                    Image(systemName: model.remaining == nil ? "lock.fill" : "lock.open.fill")
                        .font(.system(size: 15, weight: .semibold)).foregroundStyle(model.remaining == nil ? Color.secondary : Color.green)
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text("Vault").font(.system(size: 14, weight: .semibold))
                    Text(model.remaining.map { "Unlocked · \($0)" } ?? "Locked · Touch ID on next use").font(.system(size: 12)).foregroundStyle(.secondary)
                        .lineLimit(1).minimumScaleFactor(0.9)
                }
                Spacer()
                Button(model.remaining == nil ? "Unlock" : "Lock") { model.remaining == nil ? model.unlock() : model.lock() }
                    .buttonStyle(CapsuleButton(prominent: model.remaining == nil && !model.unreadable)).frame(width: 72).controlSize(.small)
            }
            if model.unreadable {
                Label("Cannot read the vault. Run install.sh again.", systemImage: "lock.trianglebadge.exclamationmark")
                    .font(.system(size: 12, weight: .medium)).foregroundStyle(.red).lineLimit(1)
            }
            HStack(spacing: 8) {
                MiniStat(value: model.unreadable ? "–" : "\(model.status.keys.count)", label: "Keys")
                MiniStat(value: model.unreadable ? "–" : "\(model.usesToday)", label: "Uses today")
                MiniStat(value: model.unreadable ? "–" : "\(model.healthCount)", label: "To fix", warn: !model.unreadable && model.healthCount > 0)
            }
            if !model.status.recent.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Recent").font(.system(size: 11, weight: .semibold)).foregroundStyle(.secondary)
                    ForEach(Array(model.status.recent.prefix(4).enumerated()), id: \.offset) { _, e in ActivityRow(entry: e, compact: true) }
                }
            }
            if let b = model.status.backup, !model.unreadable {
                BackupMenuLine(status: b, now: Date()) { model.section = .preferences; openWindow() }
            }
            Divider()
            HStack {
                Button("Open Vault…", action: openWindow).buttonStyle(.plain).foregroundStyle(Color.accentColor)
                Button("Import Passwords…") { model.child(["import"]) }.buttonStyle(.plain)
                    .foregroundStyle(model.unreadable ? Color.secondary : Color.accentColor).padding(.leading, 10).disabled(model.unreadable)
                if model.pass == nil {
                    Button("Start Pass…", action: model.startPass).buttonStyle(.plain)
                        .foregroundStyle(model.unreadable ? Color.secondary : Color.accentColor).padding(.leading, 10).disabled(model.unreadable)
                }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }.buttonStyle(.plain).foregroundStyle(.secondary)
            }
            .font(.system(size: 12, weight: .medium))
        }
        .padding(14)
        .frame(width: 320)
    }
}

/// Shown on every section while the keychain refuses the rules to this build (2026-10-29).
struct UnreadableBanner: View {
    var body: some View {
        Banner(icon: "lock.trianglebadge.exclamationmark", tint: .red,
               text: "This build cannot read the vault. Run ./install.sh again. Nothing is saved until then.")
    }
}

struct MiniStat: View {
    let value: String, label: String
    var warn = false
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.system(size: 17, weight: .semibold, design: .rounded)).foregroundStyle(warn ? Color.orange : .primary)
            Text(label).font(.system(size: 10)).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 10).padding(.vertical, 8).frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.05)))
    }
}

// MARK: Window

struct VaultWindowView: View {
    @Bindable var model: VaultModel
    var scrolls = true

    var body: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(VaultModel.Section.allCases) { s in
                    if s == .preferences { Spacer() }
                    Button { model.section = s } label: {
                        SidebarRow(icon: s.icon, title: L(s.rawValue), badge: badge(s), selected: model.section == s)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(10).padding(.top, 34).frame(width: 206)
            .frame(maxHeight: .infinity, alignment: .top)
            .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(Color.primary.opacity(0.05)))
            .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(Color.primary.opacity(0.06)))
            .padding(8)

            if scrolls { ScrollView { content } } else { content.fixedSize(horizontal: false, vertical: true).frame(maxHeight: .infinity, alignment: .top).clipped() }
        }
        .id(model.status.language)
        .frame(minWidth: 960, minHeight: 600)
        .sheet(item: $model.fixing) { f in FixSheet(model: model, f: f) }
    }

    var content: some View {
        VStack(alignment: .leading, spacing: 16) {
            Header(model: model)
            if model.unreadable { UnreadableBanner() }
            Group {
                switch model.section {
                case .overview: OverviewSection(model: model)
                case .health: HealthSection(model: model)
                case .keys: KeysSection(model: model)
                case .activity: ActivitySection(model: model)
                case .preferences: PreferencesSection(model: model)
                }
            }
            .disabled(model.unreadable)   // every save is refused meanwhile; the banner says why
        }
        .padding(.horizontal, 22).padding(.vertical, 26)
    }

    func badge(_ s: VaultModel.Section) -> String? {
        switch s {
        case .keys: return model.unreadable ? "–" : "\(model.status.keys.count)"
        case .health: return model.healthCount > 0 ? "\(model.healthCount)" : nil
        default: return nil
        }
    }
}

struct SidebarRow: View {
    let icon: String, title: String
    var badge: String?
    var selected: Bool
    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: icon).font(.system(size: 13)).frame(width: 18).foregroundStyle(selected ? Color.white : Color.accentColor)
            Text(title).font(.system(size: 13))
            Spacer()
            if let badge {
                Text(badge).font(.system(size: 11, weight: .semibold)).padding(.horizontal, 6).padding(.vertical, 1)
                    .background(Capsule().fill(selected ? Color.white.opacity(0.25) : Color.primary.opacity(0.08)))
            }
        }
        .foregroundStyle(selected ? Color.white : Color.primary)
        .padding(.horizontal, 10).padding(.vertical, 6)
        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(selected ? Color.accentColor : .clear))
        .contentShape(Rectangle())
    }
}

struct Header: View {
    @Bindable var model: VaultModel
    var body: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 3) {
                Text(L(model.section == .overview ? "Vault" : model.section.rawValue)).font(.system(size: 22, weight: .bold))
                Text(subtitle).font(.system(size: 12)).foregroundStyle(.secondary)
            }
            Spacer()
            if model.section == .health || model.section == .overview {
                Pill(title: model.checking ? "Checking…" : "Check now", icon: "arrow.clockwise") { model.check(force: true) }.disabled(model.checking)
            }
            HStack(spacing: 6) {
                Circle().fill(model.remaining == nil ? Color.secondary : Color.green).frame(width: 7, height: 7)
                Text(model.remaining.map { "Unlocked · \($0)" } ?? L("Locked")).font(.system(size: 12, weight: .medium))
            }
            .padding(.horizontal, 10).padding(.vertical, 5)
            .background(Capsule().fill((model.remaining == nil ? Color.secondary : Color.green).opacity(0.12)))
            Button { model.remaining == nil ? model.unlock() : model.lock() } label: {
                HStack(spacing: 5) {
                    Image(systemName: model.remaining == nil ? "touchid" : "lock.fill").font(.system(size: 11))
                    Text(L(model.remaining == nil ? "Unlock" : "Lock")).font(.system(size: 12, weight: .medium))
                }
                .padding(.horizontal, 12).padding(.vertical, 5)
                .background(Capsule().fill(Color.primary.opacity(0.08)))
            }
            .buttonStyle(.plain)
        }
    }

    var subtitle: String {
        switch model.section {
        case .overview: return "Claude uses keys by name. Values stay in your keychain."
        case .keys: return "Each key, the programs it may reach, and when it was last used."
        case .activity: return L("Every use, approval and refusal. Names only, never values.")
        case .health:
            guard let h = model.status.health else { return "Six reports on your logins, computed on this device." }
            return "Checked \(ago(h.checked, now: model.now).lowercased()) · \(h.logins) logins · passwords never leave this device"
        case .preferences: return "Where passwords come from, when checks run, and how the vault behaves."
        }
    }
}

struct Tile: View {
    let value: String, label: String, icon: String, tint: Color
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Image(systemName: icon).font(.system(size: 14, weight: .semibold)).foregroundStyle(tint).frame(height: 18, alignment: .leading)
            Text(value).font(.system(size: 22, weight: .semibold, design: .rounded))
            Text(label).font(.system(size: 11)).foregroundStyle(.secondary)
        }
        .padding(12).frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.primary.opacity(0.045)))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.06)))
    }
}

struct Card<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(spacing: 0) { content }
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.primary.opacity(0.03)))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.06)))
    }
}

func keyStyle(_ name: String) -> (String, Color) {
    let n = name.uppercased()
    if n.contains("CLOUDFLARE") || n.hasPrefix("CF") { return ("cloud.fill", .orange) }
    if n.contains("GITHUB") || n.hasPrefix("GH") { return ("chevron.left.forwardslash.chevron.right", .purple) }
    if n.contains("GEMINI") || n.contains("GOOGLE") || n.contains("TTS") { return ("waveform", .blue) }
    if n.contains("CIVITAI") || n.contains("HF") || n.contains("HUGGING") { return ("photo.stack", .pink) }
    if n == MacPassword.account { return ("desktopcomputer", .gray) }
    if n == Sources.bitwardenMaster { return ("shield.lefthalf.filled", .indigo) }
    return ("key.horizontal.fill", .teal)
}

func ago(_ d: Date?, now: Date) -> String {
    guard let d else { return "Never used" }
    let s = now.timeIntervalSince(d)
    if s < 60 { return "Just now" }
    if s < 3600 { return "\(Int(s / 60)) min ago" }
    if s < 86_400 { return "\(Int(s / 3600)) h ago" }
    if s < 172_800 { return "Yesterday" }
    return "\(Int(s / 86_400)) days ago"
}

struct KeyRow: View {
    let key: Status.Key
    let now: Date
    var body: some View {
        let (icon, tint) = keyStyle(key.name)
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous).fill(tint.opacity(0.15)).frame(width: 30, height: 30)
                Image(systemName: icon).font(.system(size: 13, weight: .semibold)).foregroundStyle(tint)
            }
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(verbatim: key.name).font(.system(size: 13, weight: .medium, design: .monospaced))
                    if key.alwaysAsk == true { AlwaysAskCapsule() }
                }
                HStack(spacing: 4) {
                    if key.needsRotation || !key.stored {
                        Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 10)).foregroundStyle(.orange)
                    }
                    Text(rule).font(.system(size: 11)).foregroundStyle(key.needsRotation || !key.stored ? Color.orange : .secondary)
                }
            }
            Spacer()
            Text(ago(key.lastUsed, now: now)).font(.system(size: 11)).foregroundStyle(.secondary)
            Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold)).foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 14).padding(.vertical, 9)
        .contentShape(Rectangle())
    }

    var rule: String {
        if !key.stored { return "No value stored yet" }
        if key.needsRotation { return "Older than 180 days, rotate it" }
        if key.mode == "ask" { return "Asks every time" }
        if key.programs.isEmpty { return "Asks until you approve a program" }
        let names = key.programs.map { ($0 as NSString).lastPathComponent }
        return "Automatic for " + names.joined(separator: ", ") + (key.hosts.isEmpty ? "" : " and " + key.hosts.joined(separator: ", "))
    }
}

/// The mark of a key marked always ask (Ivan's pick A, 2026-12-09): a small capsule beside the name; the rule line
/// under it stays as it is.
struct AlwaysAskCapsule: View {
    var body: some View {
        HStack(spacing: 3) {
            Image(systemName: "hand.raised.fill").font(.system(size: 8, weight: .semibold))
            Text(verbatim: L("Always asks")).font(.system(size: 10, weight: .medium))
        }
        .foregroundStyle(Color.accentColor)
        .padding(.horizontal, 6).padding(.vertical, 2)
        .background(Capsule().fill(Color.accentColor.opacity(0.12)))
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Text(verbatim: L("Always asks, even in a pass")))
    }
}

struct OverviewSection: View {
    @Bindable var model: VaultModel
    var body: some View {
        let s = model.status
        // M14: the Get Started card sits on top while setup is open. Unreadable: the banner above says so, and the card
        // (like the old first-run steps) would only mislead.
        if !model.unreadable, model.setup.visible { SetupCard(model: model) }
        HStack(spacing: 10) {
            let dash = model.unreadable
            Tile(value: dash ? "–" : "\(s.keys.count)", label: "Keys", icon: "key.horizontal.fill", tint: .accentColor)
            Tile(value: dash ? "–" : "\(s.keys.filter { $0.mode == "automatic" && !$0.programs.isEmpty }.count)", label: "Automatic", icon: "bolt.fill", tint: .green)
            Tile(value: dash ? "–" : "\(model.usesToday)", label: "Uses today", icon: "chart.bar.fill", tint: .purple)
            Tile(value: s.health.map { "\($0.findings.count)" } ?? "–", label: "Logins to fix", icon: "heart.text.square.fill", tint: .orange)
        }
        if !s.plaintextLeft.isEmpty {
            Banner(icon: "doc.badge.ellipsis", tint: .orange,
                   text: "\(s.plaintextLeft.count) plain-text file\(s.plaintextLeft.count == 1 ? "" : "s") left in ~/.secrets. Move the keys in, then delete the files.")
        }
        if let b = s.backup, !model.unreadable {
            BackupFindings(status: b, now: Date(), openBackups: { model.section = .preferences },
                           backUpNow: { model.child(["backup"]) }, drill: { model.section = .preferences })
        }
        if let h = s.health, let top = h.findings.first {
            Banner(icon: "heart.text.square.fill", tint: .orange,
                   text: "\(h.findings.count) logins to fix. Worst: \(top.title) (\(top.chips().map(\.0).joined(separator: ", "))).",
                   action: ("Health", { model.section = .health }))
        }
        if !s.keys.isEmpty {
            Text("Keys").font(.system(size: 13, weight: .semibold))
            Card {
                ForEach(Array(s.keys.prefix(6).enumerated()), id: \.element.id) { i, k in
                    if i > 0 { Divider().padding(.leading, 56) }
                    Button { model.selectedKey = k.name; model.section = .keys } label: { KeyRow(key: k, now: model.now) }.buttonStyle(.plain)
                }
            }
        } else if !model.unreadable, !model.setup.visible {
            // The card owns the first start; this stays for a Mac whose card is hidden or finished.
            EmptyState(icon: "key.horizontal", title: "Add your first key", text: "Claude will use it by name; the value never leaves your keychain.") {
                model.section = .keys
            }
        }
        // S9: a host turned a key away, and no test since has found it alive.
        if let r = s.recent.first(where: { $0.kind == "rejected" }),
           !s.recent.contains(where: { $0.kind == "check" && $0.key == r.key && $0.outcome == "allowed" && $0.at > r.at }) {
            Banner(icon: "exclamationmark.triangle.fill", tint: .orange,
                   text: "\(ago(r.at, now: model.now)) · \(r.program ?? "A host") rejected \(r.key ?? "a key"). It may be expired or revoked: test it with hushporter check \(r.key ?? "NAME").",
                   action: ("Keys", { model.selectedKey = r.key; model.section = .keys }))
        }
        if let refused = s.recent.first(where: { $0.outcome == "refused" }) {
            Banner(icon: "hand.raised.fill", tint: .red,
                   text: ["Refused \(ago(refused.at, now: model.now).lowercased())", refused.key ?? refused.program.map { ($0 as NSString).lastPathComponent } ?? "a request", refused.reason ?? ""].filter { !$0.isEmpty }.joined(separator: " · "),
                   action: ("Activity", { model.section = .activity }))
        }
    }
}

/// The Get Started card, filled from the setup model.
struct SetupCard: View {
    @Bindable var model: VaultModel
    var body: some View { SetupCardView(state: model.setup.state(), actions: model.setup.actions) }
}

struct Banner: View {
    let icon: String, tint: Color, text: String
    var action: (String, () -> Void)?
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: icon).foregroundStyle(tint).font(.system(size: 13))
            Text(verbatim: Display.safe(text)).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
            Spacer()
            if let action { Button(action.0, action: action.1).buttonStyle(.plain).font(.system(size: 12, weight: .medium)).foregroundStyle(Color.accentColor) }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(tint.opacity(0.08)))
    }
}

struct EmptyState: View {
    let icon: String, title: String, text: String
    var button: String? = "Add a key"
    let action: () -> Void
    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: icon).font(.system(size: 28)).foregroundStyle(.secondary)
            Text(title).font(.system(size: 14, weight: .semibold))
            Text(text).font(.system(size: 12)).foregroundStyle(.secondary)
            if let button { Button(button, action: action).buttonStyle(CapsuleButton(prominent: true)).frame(width: 140).padding(.top, 4) }
        }
        .frame(maxWidth: .infinity).padding(28)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.primary.opacity(0.03)))
    }
}

struct KeysSection: View {
    @Bindable var model: VaultModel
    @State private var newName = ""
    @State private var nameError: String?

    var body: some View {
        // Unreadable: no add row at all (a disabled capsule still looks live); the banner says why.
        if !model.unreadable { addRow }
        list
    }

    var addRow: some View {
        HStack(spacing: 8) {
            TextField("NEW_KEY_NAME", text: $newName).font(.system(size: 13, design: .monospaced)).field(focused: false).frame(width: 260)
                .onSubmit(add)
            Button(action: add) { Label("Add key", systemImage: "plus") }.buttonStyle(CapsuleButton(prominent: true)).frame(width: 120)
            if let nameError { Text(nameError).font(.system(size: 11)).foregroundStyle(.red) }
            Spacer()
        }
    }

    @ViewBuilder var list: some View {
        Card {
            ForEach(Array(model.status.keys.enumerated()), id: \.element.id) { i, k in
                if i > 0 { Divider().padding(.leading, 56) }
                VStack(spacing: 0) {
                    Button { model.selectedKey = model.selectedKey == k.name ? nil : k.name } label: { KeyRow(key: k, now: model.now) }.buttonStyle(.plain)
                        .contextMenu {
                            Button(k.stored ? "Replace value…" : "Add value…") { model.add(k.name) }
                            Button("Rename…") { model.selectedKey = k.name }
                            Divider()
                            Button("Remove \(k.name)…", role: .destructive) { model.forget(k.name) }
                        }
                    if model.selectedKey == k.name { KeyDetail(model: model, key: k) }
                }
            }
        }
    }

    func add() {
        let n = newName.trimmingCharacters(in: .whitespaces).uppercased()
        guard KeyName.isValid(n) else { nameError = "Letters, digits and _ only"; return }
        nameError = nil
        newName = ""
        model.add(n)
    }
}

struct KeyDetail: View {
    @Bindable var model: VaultModel
    let key: Status.Key
    @State private var newName = ""

    func rename() {
        let n = newName.trimmingCharacters(in: .whitespaces).uppercased()
        guard KeyName.isValid(n), n != key.name else { return }
        newName = ""
        model.rename(key.name, n)
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if key.stored {
                KeyValueRow(model: model, key: key).padding(.bottom, 4)
            }
            Segments(items: [(false, "Automatic for approved programs"), (true, "Ask every time")], selected: key.mode == "ask") { model.setMode(key.name, ask: $0) }
            if !key.programs.isEmpty {
                Text("Approved programs").font(.system(size: 11, weight: .semibold)).foregroundStyle(.secondary)
                ForEach(key.programs, id: \.self) { p in
                    HStack {
                        Image(systemName: "checkmark.seal.fill").foregroundStyle(.green).font(.system(size: 11))
                        Text(verbatim: p).font(.system(size: 11, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Button("Remove") { model.unbind(key.name, p) }.buttonStyle(.plain).font(.system(size: 11)).foregroundStyle(.red)
                    }
                }
            }
            HStack(spacing: 14) {
                Text("Source: \(key.source == "keychain" ? "Keychain" : key.source.replacingOccurrences(of: "bitwarden:", with: "Bitwarden "))")
                Text("Added \(key.added.formatted(date: .abbreviated, time: .omitted))")
            }
            .font(.system(size: 11)).foregroundStyle(.secondary)
            HStack(spacing: 8) {
                if !key.stored { Pill(title: "Add value", icon: "plus") { model.add(key.name) } }
                TextField("NEW_NAME", text: $newName).font(.system(size: 12, design: .monospaced)).field(focused: false).frame(width: 180)
                    .onSubmit(rename)
                Pill(title: "Rename", icon: "pencil", action: rename)
                Spacer()
                if !key.stored { Pill(title: "Remove", icon: "trash", prominent: true, tint: .red) { model.forget(key.name) } }
            }
        }
        .padding(.horizontal, 56).padding(.bottom, 14).padding(.top, 2)
    }
}

struct ActivityRow: View {
    let entry: Audit.Entry
    var compact = false
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: icon).font(.system(size: compact ? 11 : 13, weight: .semibold)).foregroundStyle(tint).frame(width: 18)
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: Display.safe(title)).font(.system(size: compact ? 12 : 13, weight: .medium)).lineLimit(1)
                if !compact, let c = entry.command {
                    Text(verbatim: Display.safe(c)).font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
                }
                if !compact, let r = entry.reason, entry.outcome != "allowed" { Text(verbatim: Display.safe(r)).font(.system(size: 11)).foregroundStyle(.secondary) }
            }
            Spacer()
            Text(ago(entry.at, now: Date())).font(.system(size: 11)).foregroundStyle(.secondary)
        }
        .padding(.horizontal, compact ? 0 : 14).padding(.vertical, compact ? 0 : 8)
    }

    var icon: String {
        switch entry.outcome {
        case "refused": return "hand.raised.fill"
        case "cancelled": return "xmark.circle.fill"
        case "failed": return "exclamationmark.triangle.fill"
        default:
            switch entry.kind {
            case "askpass": return "terminal.fill"
            case "unlock": return "lock.open.fill"
            case "lock": return "lock.fill"
            case "store": return "plus.circle.fill"
            default: return "checkmark.circle.fill"
            }
        }
    }

    var tint: Color {
        switch entry.outcome {
        case "refused": return .red
        case "cancelled", "failed": return .orange
        default: return entry.kind == "lock" ? .secondary : .green
        }
    }

    var title: String {
        let prog = entry.program.map { ($0 as NSString).lastPathComponent }
        let tail = entry.outcome == "allowed" ? "" : " · \(entry.outcome)"
        switch entry.kind {
        case "askpass": return (entry.reason == "touch id" ? "\(prog ?? "sudo") approved with Touch ID" : "\(prog ?? "sudo") password") + tail
        case "run": return "\(entry.key ?? "Key") for \(prog ?? "a program")" + tail
        case "unlock": return "Vault unlocked" + tail
        case "lock": return entry.reason.map { "Vault locked (\($0))" } ?? "Vault locked"
        case "store": return "\(entry.key ?? "Key") \(entry.reason ?? "stored")"
        case "forget": return "\(entry.key ?? "Key") removed"
        case "rule": return "Rule for \(entry.key ?? "key"): \(entry.reason ?? "changed")"
        case "handover": return "Vault moved to the new build"
        case "bw": return "Bitwarden" + tail
        case "rejected": return "\(entry.key ?? "Key") rejected by \(entry.program ?? "its host")"
        case "check" where entry.key != nil: return "\(entry.key!) tested against \(entry.program ?? "its host")" + tail
        default: return entry.kind + tail
        }
    }
}

struct ActivitySection: View {
    @Bindable var model: VaultModel
    var body: some View {
        if model.status.recent.isEmpty {
            Text(L("Nothing yet.")).font(.system(size: 12)).foregroundStyle(.secondary)
        } else {
            Card {
                ForEach(Array(model.status.recent.enumerated()), id: \.offset) { i, e in
                    if i > 0 { Divider().padding(.leading, 42) }
                    ActivityRow(entry: e)
                }
            }
        }
    }
}

struct AccountsSection: View {
    @Bindable var model: VaultModel
    var body: some View {
        Banner(icon: "key.viewfinder", tint: .blue, text: "Apple Passwords lists which of your saved passwords appear in leaks. Change those first, then work down this list.",
               action: ("Open Passwords", { NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/Passwords.app")) }))
        ForEach(model.status.accounts) { a in
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Text(verbatim: a.email).font(.system(size: 13, weight: .semibold))
                    Text("\(a.breaches) breaches · \(a.withPasswords) with passwords · \(a.stealerLogs == 0 ? "no stealer logs" : "\(a.stealerLogs) stealer logs")")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                    Spacer()
                    Text("Checked \(a.checked)").font(.system(size: 11)).foregroundStyle(.secondary)
                }
                Card {
                    ForEach(Array(a.items.enumerated()), id: \.element.id) { i, item in
                        if i > 0 { Divider().padding(.leading, 42) }
                        HStack(spacing: 10) {
                            Button { model.toggleDone(a.email, item.name, !item.done) } label: {
                                Image(systemName: item.done ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(item.done ? Color.green : (item.data.contains("Passwords") ? Color.orange : Color.secondary))
                                    .font(.system(size: 15))
                            }
                            .buttonStyle(.plain)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.name).font(.system(size: 13, weight: .medium)).strikethrough(item.done, color: .secondary)
                                Text("\(item.date) · \(item.data)").font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
                            }
                            Spacer()
                            if let site = item.site, item.data.contains("Passwords"), !item.done,
                               let url = URL(string: "https://\(site)/.well-known/change-password") {
                                Button { NSWorkspace.shared.open(url) } label: {
                                    HStack(spacing: 4) { Text("Change password"); Image(systemName: "arrow.up.forward.square") }
                                        .font(.system(size: 12, weight: .medium)).foregroundStyle(Color.accentColor)
                                }
                                .buttonStyle(.plain)
                            } else if item.data.contains("Passwords") && item.site == nil && !item.done {
                                Text("Covered by Passwords").font(.system(size: 11)).foregroundStyle(.secondary)
                            }
                        }
                        .padding(.horizontal, 14).padding(.vertical, 8)
                    }
                }
            }
        }
        if model.status.accounts.isEmpty {
            Text("Paste a haveibeenpwned breach list into Claude to add an address here.").font(.system(size: 12)).foregroundStyle(.secondary)
        }
    }
}

// MARK: App

@MainActor
final class AppController: NSObject, NSWindowDelegate {
    let model = VaultModel()
    var statusItem: NSStatusItem!
    let popover = NSPopover()
    var window: NSWindow?
    var timer: Timer?

    func start() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.button?.target = self
        statusItem.button?.action = #selector(toggle)
        popover.behavior = .transient
        popover.contentViewController = NSHostingController(rootView: MenuView(model: model, openWindow: { [weak self] in self?.openWindow() }))
        NSApp.applicationIconImage = BrandMark.dockIcon   // shown in the Dock while the vault window is open
        updateIcon()
        // Item 2c (2026-11-24): this ran Status.collect every 3 s on the main thread, reading the whole audit log. Now
        // the audit log's own writes (every unlock, lock, use and rule change writes a line) refresh it, as does
        // opening the menu or the window; one timer a minute moves the expiry shown and the icon.
        timer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { _ in MainActor.assumeIsolated { self.model.now = Date(); self.updateIcon() } }
        watchAudit()
        // Relock when the Mac locks or sleeps. A use pass ends first, and leaves the window to the relock.
        DistributedNotificationCenter.default().addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { PassKeeper.shared.end(.screenLocked); self.relock("screen locked") }
        }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { PassKeeper.shared.end(.slept); self.relock("sleep") }
        }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { PassKeeper.shared.end(.userSwitched) }
        }
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { PassKeeper.stop() }
        }
        PassKeeper.shared.changed = { [weak self] in MainActor.assumeIsolated { self?.model.refresh(); self?.updateIcon() } }
        PassKeeper.start()
        model.pass = PassKeeper.shared.current
        refreshBackupAgent()
        model.refreshBitwarden()
        model.check(force: false)
        if CommandLine.arguments.contains("--window") { openWindow() }
        // `hushporter app --window` against a running app: install.sh opens the window once after a first install.
        DistributedNotificationCenter.default().addObserver(forName: VaultApp.openWindowNote, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { self.openWindow() }
        }
    }

    /// A scheduled-backup job definition already in ~/Library/LaunchAgents is rewritten when its text differs from this
    /// build's (an older one sent its output to backup.log through launchd, which follows a link planted there), then
    /// reloaded. None is installed here: absent stays absent. Installed build only.
    func refreshBackupAgent() {
        guard RecoveryEnv.testDir == nil, RecoveryEnv.mayWrite else { return }
        let url = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/\(BackupLaunchAgent.label).plist")
        let exe = Handover.installed
        Task.detached {
            guard BackupLaunchAgent.refresh(at: url, executable: exe) else { return }
            for verb in ["bootout", "bootstrap"] {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
                p.arguments = [verb, "gui/\(getuid())", url.path]
                p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
                guard (try? p.run()) != nil else { return }
                p.waitUntilExit()
            }
        }
    }

    private var auditWatch: DispatchSourceFileSystemObject?
    private var pendingRefresh = false
    /// Refreshes once, 0.3 s after a burst of audit lines; follows the file when it is replaced or recreated.
    func watchAudit() {
        auditWatch?.cancel(); auditWatch = nil
        let path = Audit.dir.appendingPathComponent("audit.jsonl").path
        let fd = open(path, O_EVTONLY)
        guard fd >= 0 else { DispatchQueue.main.asyncAfter(deadline: .now() + 5) { MainActor.assumeIsolated { self.watchAudit() } }; return }
        let src = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .extend, .delete, .rename], queue: .main)
        src.setEventHandler { [weak self] in
            MainActor.assumeIsolated {
                guard let self else { return }
                if src.data.contains(.delete) || src.data.contains(.rename) { self.watchAudit() }
                guard !self.pendingRefresh else { return }
                self.pendingRefresh = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                    MainActor.assumeIsolated { self.pendingRefresh = false; self.model.refresh(); self.updateIcon() }
                }
            }
        }
        src.setCancelHandler { close(fd) }
        src.resume()
        auditWatch = src
    }

    func relock(_ why: String) {
        model.reveal.dropAll()
        // Every lock ends a use pass first, whatever the reason; a later unlock never brings it back (PassDesk too).
        PassKeeper.shared.end(.vaultLocked)
        guard Session.current() != nil else { return }
        Session.lock()
        Audit.log(.init(kind: "lock", outcome: "allowed", reason: why))
        model.refresh(); updateIcon()
    }

    func updateIcon() {
        let open = model.remaining != nil
        let dot = model.status.backup?.markDot(now: Date()) ?? .none
        let described = (open ? "Vault unlocked" : "Vault locked") + (dot == .none ? "" : ", backup needs attention")
        if let p = PassKeeper.shared.current {
            statusItem.button?.image = BrandMark.passMenuBarImage(open: open, dot: dot, left: CGFloat(p.left(at: Date()) / p.span.seconds),
                                                                  full: p.full != nil,
                                                                  description: described + (p.full != nil ? ", full pass running" : ", pass running"))
        } else {
            statusItem.button?.image = BrandMark.menuBarImage(open: open, dot: dot, description: described)
        }
        statusItem.button?.toolTip = (open ? "Vault unlocked · \(model.remaining ?? "")" : "Vault locked") + (model.status.backup.map { " · " + $0.line(now: Date()) } ?? "")
    }

    @objc func toggle() {
        if popover.isShown { popover.performClose(nil); return }
        model.refresh()
        if let b = statusItem.button { popover.show(relativeTo: b.bounds, of: b, preferredEdge: .minY) }
        NSApp.activate()
    }

    func openWindow() {
        popover.performClose(nil)
        if window == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 920, height: 600),
                             styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
            w.sharingType = .none   // H6: the vault window can show a value
            w.titlebarAppearsTransparent = true
            w.titleVisibility = .hidden
            w.title = "Vault"
            w.isReleasedWhenClosed = false
            w.contentView = NSHostingView(rootView: VaultWindowView(model: model))
            w.center()
            w.delegate = self
            window = w
        }
        model.refresh()
        model.setup.windowOpened()
        NSApp.setActivationPolicy(.regular)
        // A bare binary's Dock tile falls back to the generic exec image after a switch to .regular: set it again,
        // now and once the switch has gone through.
        NSApp.applicationIconImage = BrandMark.dockIcon
        DispatchQueue.main.async { NSApp.applicationIconImage = BrandMark.dockIcon }
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate()
    }

    func windowWillClose(_ notification: Notification) { model.reveal.hide(); NSApp.setActivationPolicy(.accessory) }
}

@MainActor
enum VaultApp {
    static var pidFile: URL { Audit.dir.appendingPathComponent("app.pid") }

    /// One menu bar app at a time: a live pid running this same binary means it is already up.
    static func running() -> Bool {
        guard let s = try? String(contentsOf: pidFile, encoding: .utf8), let pid = pid_t(s.trimmingCharacters(in: .whitespacesAndNewlines)),
              pid != getpid(), let path = Proc.realPath(pid) else { return false }
        return path == Proc.realPath(getpid())
    }

    /// Posted by `app --window` when the app is already running; the running app opens its window.
    static let openWindowNote = Notification.Name("dev.hushporter.open-window")

    static func run() -> Never {
        if running() {
            if CommandLine.arguments.contains("--window") {
                DistributedNotificationCenter.default().postNotificationName(openWindowNote, object: nil, userInfo: nil, deliverImmediately: true)
                print("already running; asked it to open the window"); exit(0)
            }
            print("already running"); exit(0)
        }
        try? FileManager.default.createDirectory(at: Audit.dir, withIntermediateDirectories: true)
        try? String(getpid()).write(to: pidFile, atomically: true, encoding: .utf8)
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let c = AppController()
        c.start()
        withExtendedLifetime(c) { app.run() }
        exit(0)
    }
}

/// `hushporter snapshot DIR`: the real window and menu, from live status (names only), as PNGs in light and dark.
/// For reviewing the look without screen-recording permission.
@MainActor
enum Snapshot {
    static func run(_ dir: String, demo: Bool = false) -> Never {
        let model = VaultModel()
        if demo { model.status.health = demoReport(); model.status.source = "bitwardenPremium" }
        for dark in [false, true] {
            let tag = dark ? "dark" : "light"
            for section in VaultModel.Section.allCases {
                model.section = section
                writeHosted(VaultWindowView(model: model, scrolls: false).frame(width: 980, height: section == .preferences ? 900 : 700).background(Color(nsColor: .windowBackgroundColor))
                    .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous)),
                      dark: dark, to: "\(dir)/window-\(section.rawValue.lowercased())-\(tag).png")
            }
            if let f = model.status.health?.findings.first {
                write(FixSheet(model: model, f: f).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                      dark: dark, to: "\(dir)/fix-\(tag).png")
            }
            write(MenuView(model: model, openWindow: {}).background(Color(nsColor: .windowBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous)), dark: dark, to: "\(dir)/menu-\(tag).png")
            if demo {
                // S36 warning in the add panel, and the S35 vault manager sample (not wired).
                write(AddKeyView(name: "GITHUB_TOKEN", replacing: true, warning: KeyShape.warning(name: "GITHUB_TOKEN", value: String(repeating: "x", count: 20)), finish: { _ in })
                    .frame(width: 400).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                      dark: dark, to: "\(dir)/add-warning-\(tag).png")
                // S33: a command that hides its tail behind a bidi override, a zero-width space and a newline.
                write(AskView(asker: .sudo, prompt: "Password:", rootCommand: "sudo cp ./notes\u{202E}txt.hs /usr/local/bin/notes",
                              claudeRan: "ls\u{200B} -la\nrm -rf ~/Documents", touchID: false, finish: { _ in })
                    .frame(width: 400).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                      dark: dark, to: "\(dir)/s33-ask-\(tag).png")
                // Brand: the Stand-in tile in the sudo and key panels, the menu bar mark beside system icons, the Dock icon.
                writeHosted(AskView(asker: .sudo, prompt: "Password:", rootCommand: "sudo brew services restart postgresql@17",
                              claudeRan: "brew services restart postgresql@17", touchID: false, finish: { _ in })
                    .frame(width: 400).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                      dark: dark, to: "\(dir)/brand-sudo-\(tag).png")
                writeHosted(AskView(asker: .git("git"), prompt: "Password for 'https://github.com':", rootCommand: nil,
                              claudeRan: "git push origin main", touchID: false, finish: { _ in })
                    .frame(width: 400).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                      dark: dark, to: "\(dir)/brand-key-\(tag).png")
                // The shipped stroke 9 and the brand files' 11, side by side.
                let mark = { (open: Bool, w: CGFloat) in Image(nsImage: BrandMark.menuBarImage(open: open, stroke: w, description: "")).renderingMode(.template) }
                let big = { (open: Bool, w: CGFloat) in
                    Canvas { ctx, sz in
                        let t = BrandMark.fit(CGRect(origin: .zero, size: sz))
                        ctx.fill(Path(BrandMark.brackets(stroke: w, in: t)), with: .foreground); ctx.fill(Path(BrandMark.bar(open: open, in: t)), with: .foreground)
                    }.frame(width: 72, height: 72)
                }
                write(VStack(alignment: .leading, spacing: 10) {
                    ForEach([CGFloat(9), 11], id: \.self) { w in
                        HStack(spacing: 18) {
                            ForEach([false, true], id: \.self) { open in
                                HStack(spacing: 14) {
                                    Image(systemName: "magnifyingglass"); Image(systemName: "wifi"); mark(open, w); Image(systemName: "battery.75percent")
                                    Text("Wed 28 Oct  20:41").font(.system(size: 13))
                                }
                                .font(.system(size: 14)).padding(.horizontal, 12).frame(height: 24)
                                .background(dark ? Color(white: 0.12) : Color(white: 0.96))
                            }
                            HStack(spacing: 10) { big(false, w); big(true, w) }.padding(8).background(dark ? Color(white: 0.12) : Color(white: 0.96))
                            Text("stroke \(Int(w))").font(.system(size: 12))
                        }
                    }
                }.foregroundStyle(dark ? .white : .black), dark: dark, to: "\(dir)/brand-menubar-\(tag).png")
                if let icon = BrandMark.appIcon() {
                    write(HStack(alignment: .bottom, spacing: 16) {
                        ForEach([256, 128, 64, 32], id: \.self) { s in Image(nsImage: icon).resizable().frame(width: CGFloat(s), height: CGFloat(s)) }
                    }, dark: dark, to: "\(dir)/brand-appicon-\(tag).png")
                }
                importPanels(dir, dark: dark)
                // S11: the connect panel waiting, approved (Touch ID next) and declined. The code is made up.
                let dc = DeviceFlow.Code(deviceCode: "-", userCode: "WDJB-MJHT", verificationURI: "https://github.com/login/device", interval: 5, expiresIn: 900)
                for (n, d) in [("waiting", 0), ("approved", 1), ("failed", 2)] {
                    write(ConnectView(provider: DeviceFlow.provider("github")!, name: "GITHUB_OAUTH", replacing: false, code: dc, finish: { _ in }, got: { _ in }, demo: d)
                        .frame(width: 400).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                          dark: dark, to: "\(dir)/s11-\(n)-\(tag).png")
                }
                // S35: the real value row, drawn with a fake value (nothing is read from the vault here).
                let fake = "sk-demo-NOT-A-REAL-KEY-4f2a9c1e7b"
                let steps: [(String, KeyValueRow.Step, String?, Bool)] = [("masked", .idle, nil, false), ("armed", .idle, fake, false), ("holding", .idle, fake, false),
                    ("touchid", .approving(.show), nil, false), ("copied", .idle, nil, true), ("editing", .editing, nil, false), ("removing", .removing, nil, false)]
                let demoKey = Status.Key(name: "GITHUB_TOKEN", mode: "automatic", programs: ["/opt/homebrew/bin/gh"], hosts: ["api.github.com"], source: "keychain",
                                         lastUsed: Date().addingTimeInterval(-3600), added: Date().addingTimeInterval(-86400 * 30), needsRotation: false, stored: true)
                for (n, st, v, c) in steps {
                    write(VStack(alignment: .leading, spacing: 0) {
                        KeyRow(key: demoKey, now: Date())
                        KeyValueRow(model: model, key: demoKey, demo: (st, v, c), demoHolding: n == "holding").padding(.horizontal, 56).padding(.bottom, 14).padding(.top, 2)
                    }
                    .frame(width: 720).background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.primary.opacity(0.03)))
                    .padding(12).background(Color(nsColor: .windowBackgroundColor)), dark: dark, to: "\(dir)/s35-\(n)-\(tag).png")
                }
            }
        }
        exit(0)
    }

    /// Example data for reviewing the look on a machine with no check yet. Never written to disk.
    static func demoReport() -> HealthReport {
        var d = Datasets()
        d.twoFactor = ["dropbox.com": .init(methods: ["totp", "u2f"], guide: "https://help.dropbox.com/account-access/enable-two-step-verification"),
                       "linkedin.com": .init(methods: ["totp", "sms"], guide: "https://www.linkedin.com/help/linkedin/answer/a1338223")]
        d.deletion = ["adobe.com": .init(url: "https://account.adobe.com/privacy", difficulty: "easy", notes: "Privacy, Delete Adobe account."),
                      "oldforum.example": .init(url: "https://oldforum.example/contact", difficulty: "hard", notes: "Email the admins.")]
        d.breachDomain = ["LinkedIn": "linkedin.com", "Adobe": "adobe.com"]
        func l(_ id: String, _ u: String, _ pw: String, _ user: String = "you@example.com", changed: String? = "2010-01-01T00:00:00Z") -> Login {
            Login(id: id, name: id, username: user, uris: [u], password: pw, hasTOTP: false, passwordChanged: changed.flatMap(Login.date))
        }
        let logins = [l("dropbox", "https://www.dropbox.com", "a"), l("linkedin", "https://linkedin.com", "b"), l("adobe", "https://adobe.com", "c"),
                      l("forum", "http://oldforum.example", "a", "you"), l("shop", "https://shop.example", "a")]
        let br = [Breach(email: "you@example.com", name: "LinkedIn", date: Login.date("2012-05-05T00:00:00Z"), passwords: true),
                  Breach(email: "you@example.com", name: "Adobe", date: Login.date("2013-10-04T00:00:00Z"), passwords: true)]
        var r = Health.evaluate(logins, data: d, breaches: br, exposed: ["dropbox": 1204], strength: ["dropbox": 3, "linkedin": 3, "adobe": 1, "forum": 1, "shop": 3],
                                checked: Date().addingTimeInterval(-7200), source: "bitwarden", skipped: [])
        r.logins = 412
        return r
    }

    static func write<V: View>(_ view: V, dark: Bool, to path: String) {
        let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)!
        appearance.performAsCurrentDrawingAppearance {
            let r = ImageRenderer(content: view.padding(24).environment(\.colorScheme, dark ? .dark : .light))
            r.scale = 2
            guard let cg = r.cgImage, let png = NSBitmapImageRep(cgImage: cg).representation(using: .png, properties: [:]) else { return }
            try? png.write(to: URL(fileURLWithPath: path))
            print(path)
        }
    }

    /// Like `write`, but draws through a hosting view, so AppKit controls (the password field) render as they do on
    /// screen instead of as ImageRenderer's placeholder.
    static func writeHosted<V: View>(_ view: V, dark: Bool, to path: String) {
        let host = NSHostingView(rootView: view.padding(24).environment(\.colorScheme, dark ? .dark : .light))
        host.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        host.setFrameSize(host.fittingSize)
        host.layoutSubtreeIfNeeded()
        let size = host.bounds.size
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width * 2), pixelsHigh: Int(size.height * 2),
                                         bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return }
        rep.size = size
        host.cacheDisplay(in: host.bounds, to: rep)
        guard let png = rep.representation(using: .png, properties: [:]) else { return }
        try? png.write(to: URL(fileURLWithPath: path))
        print(path)
    }
}
