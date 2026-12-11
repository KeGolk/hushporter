import AppKit
import SwiftUI
import VaultCore

// The Health section, the fix sheet and Preferences. Own segment and switch controls: ImageRenderer (snapshots)
// cannot draw Picker or Toggle, and these look the same live.

struct Segments<T: Hashable>: View {
    let items: [(T, String)]
    let selected: T
    let pick: (T) -> Void
    var body: some View {
        HStack(spacing: 2) {
            ForEach(Array(items.enumerated()), id: \.offset) { _, it in
                Button { pick(it.0) } label: {
                    Text(it.1).font(.system(size: 11, weight: it.0 == selected ? .semibold : .regular))
                        .padding(.horizontal, 10).frame(height: 24)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(it.0 == selected ? Color.primary.opacity(0.14) : .clear))
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(it.0 == selected ? .isSelected : [])
            }
        }
        .padding(2).background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.primary.opacity(0.06)))
    }
}

struct Switch: View {
    let on: Bool
    let set: (Bool) -> Void
    var body: some View {
        Button { set(!on) } label: {
            Capsule().fill(on ? Color.green : Color.primary.opacity(0.15)).frame(width: 34, height: 20)
                .overlay(Circle().fill(.white).frame(width: 16, height: 16).shadow(radius: 1).offset(x: on ? 7 : -7))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(on ? "On" : "Off")
    }
}

struct Chip: View {
    let text: String, tint: Color
    var body: some View {
        Text(text).font(.system(size: 10, weight: .semibold)).foregroundStyle(tint).lineLimit(1)
            .padding(.horizontal, 7).padding(.vertical, 2).background(Capsule().fill(tint.opacity(0.13)))
    }
}

struct Pill: View {
    let title: String, icon: String
    var prominent = false
    var tint: Color = .accentColor
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: icon).font(.system(size: 10, weight: .semibold))
                Text(title).font(.system(size: 11, weight: .medium)).lineLimit(1)
            }
            .foregroundStyle(prominent ? Color.white : Color.primary)
            .padding(.horizontal, 10).frame(height: 24)
            .background(Capsule().fill(prominent ? tint : Color.primary.opacity(0.08)))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
    }
}

extension Report {
    var title: String {
        switch self {
        case .exposed: return "Exposed passwords"
        case .reused: return "Reused passwords"
        case .weak: return L("Weak passwords")
        case .unsecure: return "Unsecure websites"
        case .twoFactor: return "Two-step login off"
        case .breach: return "Data breaches"
        }
    }
    var icon: String {
        switch self {
        case .exposed: return "exclamationmark.shield.fill"
        case .reused: return "arrow.triangle.2.circlepath"
        case .weak: return "lock.trianglebadge.exclamationmark"
        case .unsecure: return "lock.open.trianglebadge.exclamationmark"
        case .twoFactor: return "key.viewfinder"
        case .breach: return "envelope.badge.shield.half.filled"
        }
    }
    var tint: Color {
        switch self {
        case .exposed: return .red
        case .reused: return .orange
        case .weak: return .yellow
        case .unsecure: return .purple
        case .twoFactor: return .blue
        case .breach: return .pink
        }
    }
    var line: String {
        switch self {
        case .exposed: return "Seen in breach dumps. Only a 5-character hash prefix is sent to HIBP."
        case .reused: return "The same password on more than one site. Sites that share a login count once."
        case .weak: return L("Easy to guess (zxcvbn score below 3, as Bitwarden scores).")
        case .unsecure: return "Login URL starts with http://. Switch it to https://."
        case .twoFactor: return "The site offers an authenticator code and the item has none."
        case .breach: return "Your address was in a breach of this site after the password was set."
        }
    }
}

extension Finding {
    func chips() -> [(String, Color)] {
        reports.map { r in
            switch r {
            case .exposed: return ("Exposed \(exposedCount.formatted())×", r.tint)
            case .reused: return ("Reused on \(reusedWith + 1) sites", r.tint)
            case .weak: return ("Weak", r.tint)
            case .unsecure: return ("http://", r.tint)
            case .twoFactor: return ("2FA off", r.tint)
            case .breach: return ("Breach: \(breach ?? "")", r.tint)
            }
        }
    }
    var needsNewPassword: Bool { reports.contains { [.exposed, .reused, .weak, .breach].contains($0) } }
    var title: String { domain ?? (name.isEmpty ? "Untitled login" : name) }
}

struct ReportCard: View {
    let report: Report
    let count: Int
    let selected: Bool
    let tap: () -> Void
    var body: some View {
        Button(action: tap) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    ZStack {
                        RoundedRectangle(cornerRadius: 8, style: .continuous).fill(report.tint.opacity(0.15)).frame(width: 30, height: 30)
                        Image(systemName: report.icon).font(.system(size: 13, weight: .semibold)).foregroundStyle(report.tint)
                    }
                    Spacer()
                    Text("\(count)").font(.system(size: 24, weight: .semibold, design: .rounded)).foregroundStyle(count == 0 ? Color.green : Color.primary)
                }
                Text(report.title).font(.system(size: 13, weight: .semibold))
                Text(report.line).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .padding(12).frame(maxWidth: .infinity, alignment: .topLeading).frame(height: 116, alignment: .top)
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(selected ? report.tint.opacity(0.10) : Color.primary.opacity(0.045)))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(selected ? report.tint.opacity(0.6) : Color.primary.opacity(0.06), lineWidth: selected ? 1.5 : 1))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(report.title): \(count)")
    }
}

struct FindingRow: View {
    @Bindable var model: VaultModel
    let f: Finding
    var body: some View {
        HStack(spacing: 12) {
            ZStack {
                Circle().fill(Color.primary.opacity(0.08)).frame(width: 30, height: 30)
                Text(String(f.title.prefix(1)).uppercased()).font(.system(size: 13, weight: .semibold))
            }
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(verbatim: f.title).font(.system(size: 13, weight: .medium)).lineLimit(1)
                    Text(verbatim: f.username).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
                }
                HStack(spacing: 4) { ForEach(f.chips(), id: \.0) { Chip(text: $0.0, tint: $0.1) } }
            }
            Spacer(minLength: 8)
            if let d = f.deletion { Text("delete: \(d.difficulty)").font(.system(size: 10)).foregroundStyle(.tertiary) }
            if f.needsNewPassword, let u = f.changeURL {
                Pill(title: "Change password", icon: "arrow.up.forward.app", prominent: true) { model.open(u) }
            } else if f.reports.contains(.unsecure) {
                Pill(title: "Fix URL in Bitwarden", icon: "link", prominent: true) { model.openInBitwarden(f.id) }
            } else if f.reports.contains(.twoFactor) {
                Pill(title: "Turn on 2FA", icon: "key.viewfinder", prominent: true) { model.open(f.twoFactor?.guide ?? "https://\(f.domain ?? "")") }
            }
            Pill(title: "Fix", icon: "chevron.right") { model.fixing = f }
        }
        .padding(.horizontal, 14).padding(.vertical, 9)
        .contentShape(Rectangle())
        .onTapGesture { model.fixing = f }
    }
}

struct HealthSection: View {
    @Bindable var model: VaultModel
    var limit = 60
    var body: some View {
        let h = model.status.health
        if model.status.source == "keychain" && h == nil {
            Banner(icon: "info.circle.fill", tint: .blue, text: "Password reports need a password source. Choose Bitwarden in Preferences (the free plan works).",
                   action: ("Preferences", { model.section = .preferences }))
        }
        if let h {
            Grid(horizontalSpacing: 10, verticalSpacing: 10) {
                GridRow { ForEach([Report.exposed, .reused, .weak], id: \.self) { card($0, h) } }
                GridRow { ForEach([Report.unsecure, .twoFactor, .breach], id: \.self) { card($0, h) } }
            }
            ForEach(h.skipped, id: \.self) { s in Banner(icon: "exclamationmark.triangle.fill", tint: .orange, text: "Not checked: " + s) }
            let list = h.findings.filter { f in model.filter.map { f.reports.contains($0) } ?? true }
            HStack(spacing: 8) {
                Text(model.filter?.title ?? "Fix next").font(.system(size: 13, weight: .semibold))
                Text(model.filter == nil ? "worst first · change it in your browser, then Re-check" : "\(list.count) logins")
                    .font(.system(size: 11)).foregroundStyle(.secondary)
                Spacer()
                if model.filter != nil { Button("Show all") { model.filter = nil }.buttonStyle(.plain).font(.system(size: 12, weight: .medium)).foregroundStyle(Color.accentColor) }
            }
            if list.isEmpty {
                EmptyState(icon: "checkmark.seal", title: "Nothing to fix here", text: "Checked \(ago(h.checked, now: model.now).lowercased()).", button: nil) {}
            } else {
                Card {
                    ForEach(Array(list.prefix(limit).enumerated()), id: \.element.id) { i, f in
                        if i > 0 { Divider().padding(.leading, 56) }
                        FindingRow(model: model, f: f)
                    }
                }
                if list.count > limit { Text("\(list.count - limit) more: pick a report above to narrow the list.").font(.system(size: 11)).foregroundStyle(.secondary) }
            }
            if model.filter == .breach { AccountsSection(model: model) }
        } else {
            if HealthStart.incomplete(model) {
                HealthStart(model: model)
            } else {
                EmptyState(icon: "heart.text.square", title: "No check yet",
                           text: "One check reads your logins on this device, hashes and scores them here, and keeps only names and domains.",
                           button: model.checking ? nil : "Check now") { model.check(force: true) }
            }
        }
    }

    func card(_ r: Report, _ h: HealthReport) -> some View {
        ReportCard(report: r, count: r == .breach ? (h.counts["breach"] ?? 0) : (h.counts[r.rawValue] ?? 0), selected: model.filter == r) {
            model.filter = model.filter == r ? nil : r
        }
    }
}

struct FixSheet: View {
    @Bindable var model: VaultModel
    let f: Finding
    var body: some View {
        let worst = f.reports.first ?? .weak
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                IconTile(symbol: worst.icon, colors: [worst.tint.opacity(0.85), worst.tint])
                VStack(alignment: .leading, spacing: 3) {
                    Text("Fix \(f.title)").font(.system(size: 18, weight: .bold))
                    Text(([f.username] + f.chips().map(\.0)).filter { !$0.isEmpty }.joined(separator: " · ")).font(.system(size: 12)).foregroundStyle(.secondary)
                }
            }
            if f.needsNewPassword {
                DetailCard {
                    step(1, "Open the change-password page", f.changeURL ?? "", button: f.changeURL.map { u in ("Open", { model.open(u) }) })
                    Divider().padding(.leading, 46)
                    step(2, "Make a new password with Bitwarden's generator", "In the browser extension. Claude never sees or types it.", button: nil)
                    Divider().padding(.leading, 46)
                    step(3, "Save it in Bitwarden when the extension asks",
                         f.reusedWith > 0 ? "The other \(f.reusedWith) site\(f.reusedWith == 1 ? "" : "s") with this password stay on the list until changed too." : "Then come back here.", button: nil)
                    Divider().padding(.leading, 46)
                    step(4, "Re-check", "Syncs Bitwarden, then runs every report again.", button: model.checking ? nil : ("Re-check", { model.check(force: true) }))
                }
            }
            DetailCard {
                if let u = f.unsecureURI {
                    DetailRow(label: "Website") {
                        HStack { Text(verbatim: "\(u): change to https:// in the item").font(.system(size: 12)); Spacer()
                            Pill(title: "Open in Bitwarden", icon: "link") { model.openInBitwarden(f.id) } }
                    }
                    Divider()
                }
                if let t = f.twoFactor {
                    DetailRow(label: "Two-step") {
                        HStack {
                            Text(f.reports.contains(.twoFactor) ? "Offers: \(t.methods.map(methodName).joined(separator: ", ")). Save the code in Bitwarden (Premium) or another app." : "On (a code is stored in Bitwarden).")
                                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                            Spacer()
                            if f.reports.contains(.twoFactor) {
                                if let g = t.guide { Pill(title: "Guide", icon: "arrow.up.forward.app") { model.open(g) } }
                                Pill(title: "I turned it on", icon: "checkmark") { model.markTwoFactor(f.id) }
                            }
                        }
                    }
                    Divider()
                }
                if let b = f.breach {
                    DetailRow(label: "Breach") { Text("\(b): your address was in it, and this password is older than the breach.").font(.system(size: 12)).fixedSize(horizontal: false, vertical: true) }
                    Divider()
                }
                DetailRow(label: "Not using it?") {
                    HStack {
                        if let d = f.deletion {
                            Text("Delete the account: \(d.difficulty).\(d.notes.map { " \($0)" } ?? "") Steps from justdeleteme.")
                                .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                            Spacer()
                            if d.difficulty != "impossible" { Pill(title: "Delete account", icon: "trash", tint: .red) { model.open(d.url) } }
                        } else {
                            Text("No deletion page on record. Look for Account, Privacy or Delete in the site's settings, or email its support.")
                                .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
            HStack(spacing: 8) {
                Button("Close") { model.fixing = nil }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                Button(model.checking ? "Checking…" : "Re-check") { model.check(force: true) }.buttonStyle(CapsuleButton(prominent: true)).disabled(model.checking)
            }
        }
        .padding(22).frame(width: 620)
    }

    func step(_ n: Int, _ title: String, _ line: String, button: (String, () -> Void)?) -> some View {
        HStack(spacing: 12) {
            Text("\(n)").font(.system(size: 12, weight: .bold)).frame(width: 22, height: 22)
                .background(Circle().fill(Color.accentColor.opacity(0.15))).foregroundStyle(Color.accentColor)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 13, weight: .medium))
                Text(verbatim: line).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(2).truncationMode(.middle)
            }
            Spacer()
            if let button { Pill(title: button.0, icon: n == 4 ? "arrow.clockwise" : "arrow.up.forward.app", prominent: n == 1, action: button.1) }
        }
        .padding(.horizontal, 12).padding(.vertical, 10)
    }
}

func methodName(_ m: String) -> String {
    ["totp": "authenticator app", "sms": "text message", "u2f": "security key", "email": "email code", "call": "phone call",
     "custom-software": "the site's own app", "custom-hardware": "the site's own device"][m] ?? m
}

struct PrefRow<Trailing: View>: View {
    let title: String, line: String
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 13, weight: .medium))
                Text(line).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            trailing
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
    }
}

struct PreferencesSection: View {
    @Bindable var model: VaultModel
    var body: some View {
        let s = model.status
        let master = s.keys.contains { $0.name == Sources.bitwardenMaster && $0.stored }
        let hibp = s.keys.contains { $0.name == Check.hibpKey && $0.stored }
        Card {
            PrefRow(title: L("Language"), line: L("Used for Hushporter windows and prompts.")) {
                Segments(items: [
                    (LanguagePreference.system, L("Same as system")), (.english, "English"),
                    (.cyrillic, "Српски (ћирилица)"), (.latin, "Srpski (latinica)")
                ], selected: LanguagePreference(stored: s.language), pick: model.setLanguage)
                .fixedSize()
            }
            if model.languageSaveFailed {
                Text(L("Couldn’t save the language. Try again."))
                    .font(.caption).foregroundStyle(.secondary).padding(.horizontal, 14).padding(.bottom, 10)
            }
        }
        group("Password source")
        Card {
            PrefRow(title: "Source", line: s.source == "bitwardenPremium" ? "Premium adds two-step codes (a key can be a Bitwarden item's TOTP) and file attachments."
                    : s.source == "bitwarden" ? "Bitwarden's free plan is enough for all six reports."
                    : "Keys only. Password reports need Bitwarden (free or Premium).") {
                Segments(items: [("keychain", "Keychain only"), ("bitwarden", "Bitwarden"), ("bitwardenPremium", "Premium")], selected: s.source) { model.setSource($0) }
            }
            if s.source != "keychain" {
                Divider().padding(.leading, 14)
                PrefRow(title: "Bitwarden", line: model.bwLine) {
                    if model.bwSignedIn {
                        Pill(title: model.checking ? "Syncing…" : "Sync and check", icon: "arrow.clockwise") { model.check(force: true) }
                    } else {
                        Pill(title: "Sign in…", icon: "terminal", prominent: true) { model.bitwardenSignIn() }
                    }
                }
                Divider().padding(.leading, 14)
                PrefRow(title: "Bitwarden master password", line: master ? "In your vault: Touch ID unlocks Bitwarden, the CLI never asks you to type it." : "Not stored yet. Needed to read your logins for the reports.") {
                    Pill(title: master ? "Replace" : "Add", icon: master ? "arrow.triangle.2.circlepath" : "plus", prominent: !master) { model.add(Sources.bitwardenMaster) }
                }
            }
        }
        group("Checks")
        Card {
            PrefRow(title: "Check when the app opens or the vault unlocks", line: "At most once a day, and only while unlocked. No background schedule runs.") {
                Switch(on: s.checkOnOpen) { model.setCheckOnOpen($0) }
            }
            Divider().padding(.leading, 14)
            PrefRow(title: "Have I Been Pwned API key", line: hibp ? "Stored. Breaches refresh for every address on each check." : "Optional. Without it, breaches come from lists you paste per address.") {
                Pill(title: hibp ? "Replace" : "Add key", icon: hibp ? "arrow.triangle.2.circlepath" : "plus") { model.add(Check.hibpKey) }
            }
        }
        group("Passes")
        Card {
            PrefRow(title: "Allow full passes", line: "A full pass lets one agent add and forget keys and change rules for up to an hour. Off unless you need it.") {
                Switch(on: model.fullPasses) { model.setFullPasses($0) }
            }
            Divider().padding(.leading, 14)
            HStack(spacing: 6) {
                Image(systemName: "touchid").foregroundStyle(Color.pink.opacity(0.85))
                Text(verbatim: model.fullPasses ? "On. Turning it off needs no Touch ID." : "Turning it on asks for Touch ID. Each full pass asks again.")
            }
            .font(.system(size: 11)).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 14).padding(.vertical, 9)
        }
        group("Vault")
        Card {
            PrefRow(title: "Stay unlocked for", line: "Also locks when your Mac locks or sleeps.") {
                Segments(items: [1.0, 2, 4, 8, 12].map { ($0, "\(Int($0)) h") }, selected: s.unlockHours) { model.setHours($0) }
            }
            Divider().padding(.leading, 14)
            PrefRow(title: L("Setup guide"), line: L("Walk through the first steps again.")) {
                Pill(title: L("Show again"), icon: "list.bullet.clipboard") { model.setup.showAgain(); model.section = .overview }
            }
            Divider().padding(.leading, 14)
            PrefRow(title: "Touch ID for sudo", line: s.sudoTouchIDReady ? "Ready. sudo shows Allow with Touch ID first." : "Type your Mac password once with \"Use Touch ID next time\" ticked.") {
                Switch(on: s.touchIDForSudo) { model.setTouchIDForSudo($0) }
            }
        }
        group("Export and backup")
        Card {
            PrefRow(title: "Bitwarden export", line: "Encrypted with your Bitwarden account key; imports back into the same account.") {
                Pill(title: "Export…", icon: "square.and.arrow.up") { model.saveThen("bitwarden-export.json") { model.child(["export-bitwarden", $0]) } }
            }
        }
        if let info = s.backupCard {
            BackupsCard(info: info,
                        setUp: { model.child(["recovery", "setup"]) },
                        restore: { model.openThen { model.child(["restore", $0]) } },
                        backUpNow: { model.child(["backup"]) },
                        addPlace: { model.openFolderThen { model.child(["backup", "add-place", $0]) } },
                        removePlace: { model.child(["backup", "remove-place", $0]) },
                        setCadence: { on in model.changeBackup { $0.cadence = on ? .onChange : .daily } },
                        setDrill: { d in model.changeBackup { $0.drillDays = d } },
                        drillNow: { model.child(["backup", "drill"]) },
                        showKit: { model.child(["recovery", "kit"]) })
        }
        Banner(icon: "exclamationmark.shield.fill", tint: .orange,
               text: "If macOS ever asks whether \"security\" or any other app may use this vault's items, click Deny. Only this app reads the vault.")
        Text("Version \(s.version) · FSL-1.1-ALv2 · values live in your login keychain, readable only by this exact build.")
            .font(.system(size: 11)).foregroundStyle(.secondary)
    }

    func group(_ t: String) -> some View { Text(t).font(.system(size: 12, weight: .semibold)).foregroundStyle(.secondary) }
}

/// The password-health setup, in order: where passwords come from, the Bitwarden CLI, the master password, the first
/// check. M14 moved these four steps, unchanged, from the Overview's first-run card to Health's own empty state: they
/// set up the Health side feature, not the product. Hidden once a source is set up and a check has run.
struct HealthStart: View {
    @Bindable var model: VaultModel

    /// Whether any step is still open (the Health empty state shows the steps then, and its plain "Check now" otherwise).
    static func incomplete(_ model: VaultModel) -> Bool { steps(model).contains { !$0.2 } }

    static func steps(_ model: VaultModel) -> [(String, String, Bool, (String, () -> Void)?)] {
        let s = model.status
        let master = s.keys.contains { $0.name == Sources.bitwardenMaster && $0.stored }
        return [
            ("Choose where passwords come from", "Keychain only, Bitwarden Free or Premium.", model.sourceChosen, ("Preferences", { model.section = .preferences })),
            ("Sign in to the Bitwarden CLI", "brew install bitwarden-cli, then sign in once in Terminal.", s.source == "keychain" || model.bwSignedIn, ("Sign in…", { model.bitwardenSignIn() })),
            ("Store your Bitwarden master password", "Touch ID unlocks Bitwarden from then on.", s.source == "keychain" || master, ("Add", { model.add(Sources.bitwardenMaster) })),
            ("Run the first check", "Six reports, computed on this device.", s.health != nil, ("Check now", { model.check(force: true) })),
        ]
    }

    var body: some View {
        let steps = Self.steps(model)
        if steps.contains(where: { !$0.2 }) {
            Text("Get started").font(.system(size: 13, weight: .semibold))
            Card {
                ForEach(Array(steps.enumerated()), id: \.offset) { i, st in
                    if i > 0 { Divider().padding(.leading, 46) }
                    HStack(spacing: 12) {
                        Image(systemName: st.2 ? "checkmark.circle.fill" : "\(i + 1).circle").font(.system(size: 18)).foregroundStyle(st.2 ? Color.green : Color.accentColor)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(st.0).font(.system(size: 13, weight: .medium))
                            Text(st.1).font(.system(size: 11)).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if !st.2, let b = st.3 { Pill(title: b.0, icon: "arrow.right", prominent: true, action: b.1) }
                    }
                    .padding(.horizontal, 12).padding(.vertical, 9)
                }
            }
        }
    }
}
