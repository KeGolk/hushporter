import AppKit
import SwiftUI
import UniformTypeIdentifiers
import VaultCore

// The four import panels (import spec section 5; samples OK'd 2026-10-28): choose, one step per file source, review
// with the one Touch ID, done and cleanup. They draw counts and app names only, never a title, username, URL or value.

enum ImportLook {
    static let width: CGFloat = 520
    static let browser = Color(red: 0x0A / 255, green: 0x6B / 255, blue: 0xDB / 255)
    static let manager = Color(red: 0x78 / 255, green: 0x56 / 255, blue: 0xD6 / 255)
    /// Green and amber that keep 4.5:1 on the panel in both appearances.
    static let good = adaptive(light: 0x1B6B30, dark: 0x30D158)
    static let warn = adaptive(light: 0xB25E00, dark: 0xFF9F0A)

    static func adaptive(light: Int, dark: Int) -> Color {
        func c(_ v: Int) -> NSColor { NSColor(srgbRed: CGFloat(v >> 16 & 255) / 255, green: CGFloat(v >> 8 & 255) / 255, blue: CGFloat(v & 255) / 255, alpha: 1) }
        return Color(nsColor: NSColor(name: nil) { $0.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? c(dark) : c(light) })
    }
}

/// One row of the choose panel.
struct ImportChoice: Identifiable, Equatable {
    enum Kind: Equatable { case browser, manager }
    var id: String { app }
    var app: String
    var detail: String
    var direct: Bool
    var kind: Kind
    var on: Bool
    /// A source we found but cannot read right now (a browser still writing its store): shown, not tickable.
    var blocked = false
}

struct SourceGlyph: View {
    let kind: ImportChoice.Kind?
    var size: CGFloat = 30
    var body: some View {
        let tint = kind == .browser ? ImportLook.browser : kind == .manager ? ImportLook.manager : Color.primary
        RoundedRectangle(cornerRadius: size * 0.27, style: .continuous)
            .fill(tint.opacity(kind == nil ? 0.07 : 0.14))
            .frame(width: size, height: size)
            .overlay(Image(systemName: kind == .browser ? "globe" : kind == .manager ? "key.horizontal" : "doc")
                .font(.system(size: size * 0.5, weight: .regular)).foregroundStyle(kind == nil ? Color.secondary : tint))
            .accessibilityHidden(true)
    }
}

/// Title and subtitle under the tile, as every approval panel has them.
struct ImportHeading: View {
    let title: String
    let subtitle: String
    var body: some View {
        VStack(spacing: 6) {
            Text(title).font(.system(size: 17, weight: .semibold)).multilineTextAlignment(.center)
            Text(subtitle).font(.system(size: 13)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.horizontal, 12)
        }
        .padding(.top, 20)
    }
}

struct SectionLabel: View {
    let text: String
    var body: some View {
        Text(text.uppercased()).font(.system(size: 11, weight: .semibold)).kerning(0.4).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 4).padding(.bottom, 6)
    }
}

struct MethodBadge: View {
    let direct: Bool
    var body: some View {
        Text(direct ? "Direct" : "File").font(.system(size: 11, weight: .semibold))
            .padding(.horizontal, 8).padding(.vertical, 3)
            .foregroundStyle(direct ? ImportLook.good : Color.primary.opacity(0.8))
            .background(Capsule().fill(direct ? ImportLook.good.opacity(0.14) : Color.primary.opacity(0.07)))
    }
}

/// A small capsule for an action inside a card row ("Open Passwords", "Choose File").
struct RowButton: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 12, weight: .medium)).padding(.horizontal, 14).frame(height: 28)
            .background(Capsule().fill(Color.primary.opacity(0.08))).opacity(configuration.isPressed ? 0.8 : 1).contentShape(Capsule())
    }
}

/// A small line under a card, with its symbol.
struct FootNote: View {
    let symbol: String
    let text: String
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: symbol).font(.system(size: 12)).foregroundStyle(.secondary).accessibilityHidden(true)
            Text(text).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 6)
    }
}

// MARK: 1. Choose

struct ImportChooseView: View {
    @State var choices: [ImportChoice]
    /// The picked apps, one per line, plus `+file` for "Another app or a file"; nil cancels.
    let finish: (String?) -> Void

    private var picked: [ImportChoice] { choices.filter { $0.on && !$0.blocked } }

    var body: some View {
        VStack(spacing: 0) {
            BrandTile()
            ImportHeading(title: "Bring your passwords to Hushporter",
                          subtitle: "Found on this Mac. Everything stays on it, and Claude only ever sees the counts.")
            SectionLabel(text: "Found on this Mac").padding(.top, 22)
            DetailCard {
                ForEach(Array(choices.enumerated()), id: \.element.id) { i, c in
                    if i > 0 { Divider().padding(.leading, 14) }
                    row(i, c)
                }
            }
            Button { finish("+file") } label: {
                HStack(spacing: 12) {
                    SourceGlyph(kind: nil)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Another app or a file").font(.system(size: 13, weight: .medium))
                        Text("Any CSV with a header row, or another app's export").font(.system(size: 12)).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: "chevron.right").font(.system(size: 11, weight: .semibold)).foregroundStyle(.tertiary)
                }
                .padding(.horizontal, 14).frame(minHeight: 50).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.primary.opacity(0.045)))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.07)))
            .padding(.top, 12)
            Text("Nothing is deleted from the other apps. Passkeys saved in Apple Passwords come over once the AutoFill update is out.")
                .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 6).padding(.top, 14)
            Spacer(minLength: 24)
            HStack(spacing: 12) {
                Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                Button(picked.isEmpty ? "Continue" : "Continue with \(picked.count)") { finish(picked.map(\.app).joined(separator: "\n")) }
                    .buttonStyle(CapsuleButton(prominent: true)).keyboardShortcut(.defaultAction).disabled(picked.isEmpty)
                    .opacity(picked.isEmpty ? 0.45 : 1)
            }
        }
        .padding(.horizontal, 32).padding(.top, 36).padding(.bottom, 28)
    }

    private func row(_ i: Int, _ c: ImportChoice) -> some View {
        HStack(spacing: 12) {
            Toggle(c.app, isOn: Binding(get: { choices[i].on && !c.blocked }, set: { choices[i].on = $0 }))
                .toggleStyle(.checkbox).labelsHidden().disabled(c.blocked)
                .accessibilityLabel("\(c.app), \(c.direct ? "read directly" : "from an export file"), \(c.detail)")
            SourceGlyph(kind: c.kind)
            VStack(alignment: .leading, spacing: 2) {
                Text(c.app).font(.system(size: 13, weight: .medium))
                Text(c.detail).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            MethodBadge(direct: c.direct)
        }
        .padding(.horizontal, 14).frame(minHeight: 50)
        .contentShape(Rectangle())
        .onTapGesture { if !c.blocked { choices[i].on.toggle() } }
        .opacity(c.blocked ? 0.6 : 1)
    }
}

// MARK: 2. One step per file source

/// What the guide says for one app. Steps are the app's own menu names, so they read as on screen.
struct ImportGuide {
    var app: String
    var kind: ImportChoice.Kind?
    var subtitle: String
    var openLabel: String?
    var bundleIDs: [String] = []
    var steps: [String]
    /// The formats a file for this app may have; empty takes any export we read.
    var expect: Set<ImportFormat> = []
    var title: String { kind == nil ? "Choose an export file" : "Export from \(app)" }

    static let saveStep = "In the save sheet press Command Shift G, then Command V and Return."
    static let pickUp = "Click Save. Hushporter picks the file up by itself."

    static func of(_ app: String) -> ImportGuide {
        switch app {
        case "Apple Passwords":
            return .init(app: app, kind: .manager, subtitle: "Apple only lets other apps take passwords as a file for now. Four steps, about a minute.",
                         openLabel: "Open Passwords", bundleIDs: ["com.apple.Passwords"],
                         steps: ["Open the Passwords app", "Choose File, then Export All Passwords to File, then Export Passwords.", saveStep, pickUp],
                         expect: [.appleCSV])
        case "Firefox":
            return .init(app: app, kind: .browser, subtitle: "Firefox gives other apps its passwords as a file. Four steps, about a minute.",
                         openLabel: "Open Firefox", bundleIDs: ["org.mozilla.firefox"],
                         steps: ["Open Firefox and go to about:logins", "Click the three dots at the top right, then Export Passwords, then Export.", saveStep, pickUp],
                         expect: [.firefoxCSV])
        case "Bitwarden":
            return .init(app: app, kind: .manager, subtitle: "Export with a password, so the file is encrypted while it exists. You type that password here next.",
                         openLabel: "Open Bitwarden", bundleIDs: ["com.bitwarden.desktop"],
                         steps: ["Open Bitwarden", "Choose File, then Export vault. Pick .json (Encrypted), then Password protected, and set a file password.", saveStep, pickUp],
                         expect: [.bitwardenJSON, .bitwardenCSV])
        case "1Password":
            return .init(app: app, kind: .manager, subtitle: "1Password exports a 1PUX file, which keeps one-time codes, notes and attachments.",
                         openLabel: "Open 1Password", bundleIDs: ["com.1password.1password"],
                         steps: ["Open 1Password", "Choose File, then Export, then your account. Pick 1PUX.", saveStep, pickUp], expect: [.onePUX])
        default:
            return .init(app: app, kind: nil, subtitle: "Export from your app as CSV with a header row, or choose a Bitwarden, 1Password or browser export.",
                         steps: ["In your app, export the passwords as CSV.", saveStep, pickUp])
        }
    }
}

struct ImportGuideView: View {
    let guide: ImportGuide
    let index: Int
    let total: Int
    let folder: URL
    let fileVaultOff: Bool
    /// Looks at a file that arrived (in the helper): nil if it is the export we wait for, else why not.
    let check: (URL) -> String?
    /// The export's path, or nil to skip this app.
    let finish: (String?) -> Void
    /// false only in snapshots: no clipboard write and no folder watch.
    var live = true

    @State private var found: URL?
    @State private var note: String?
    @State private var watcher: DispatchSourceFileSystemObject?
    @State private var seen: Set<String> = []
    @State private var dropping = false

    var body: some View {
        VStack(spacing: 0) {
            if total > 1 {
                HStack(spacing: 6) {
                    ForEach(0..<total, id: \.self) { i in
                        Capsule().fill(i < index ? ImportLook.good : i == index ? ImportLook.browser : Color.primary.opacity(0.18))
                            .frame(width: i == index ? 18 : 6, height: 6)
                    }
                }
                .padding(.bottom, 20)
                .accessibilityElement().accessibilityLabel("Source \(index + 1) of \(total)")
            }
            SourceGlyph(kind: guide.kind, size: 64)
            ImportHeading(title: guide.title, subtitle: guide.subtitle)
            if fileVaultOff {
                FootNote(symbol: "exclamationmark.triangle.fill",
                         text: "FileVault is off, so a deleted export can be recovered from this disk. Turn FileVault on before you export.")
                    .padding(.top, 14)
                Button("Open FileVault settings") {
                    NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?FileVault")!)
                }
                .buttonStyle(.plain).font(.system(size: 12, weight: .medium)).foregroundStyle(Color.accentColor)
                .frame(maxWidth: .infinity, alignment: .leading).padding(.leading, 28).padding(.top, 4)
            }
            DetailCard {
                ForEach(Array(guide.steps.enumerated()), id: \.offset) { i, step in
                    if i > 0 { Divider().padding(.leading, 14) }
                    stepRow(i, step)
                }
            }
            .padding(.top, 22)
            dropZone.padding(.top, 14)
            FootNote(symbol: "lock",
                     text: "The file is plain text. Hushporter reads it in a locked-down helper and deletes it the moment the import is done. Agents are blocked from opening it.")
                .padding(.top, 12)
            Spacer(minLength: 24)
            HStack(spacing: 12) {
                Button(guide.kind == nil ? "Skip" : "Skip \(guide.app)") { stop(); finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                Button("Continue") { stop(); finish(found?.path) }.buttonStyle(CapsuleButton(prominent: true))
                    .keyboardShortcut(.defaultAction).disabled(found == nil).opacity(found == nil ? 0.45 : 1)
            }
        }
        .padding(.horizontal, 32).padding(.top, 36).padding(.bottom, 28)
        .onAppear { if live { copyPath(); watch() } }
        .onDisappear(perform: stop)
    }

    private func stepRow(_ i: Int, _ step: String) -> some View {
        HStack(alignment: i == 0 && guide.openLabel != nil ? .center : .top, spacing: 12) {
            Text("\(i + 1)").font(.system(size: 12, weight: .semibold))
                .foregroundStyle(i == 0 ? Color.white : Color.primary)
                .frame(width: 22, height: 22).background(Circle().fill(i == 0 ? ImportLook.browser : Color.primary.opacity(0.1)))
            VStack(alignment: .leading, spacing: 6) {
                Text(step).font(.system(size: 13)).fixedSize(horizontal: false, vertical: true)
                if step == ImportGuide.saveStep {
                    Text("We copied the path of the Hushporter import folder. It is not synced to iCloud, not backed up and not indexed by Spotlight.")
                        .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
            if i == 0, let label = guide.openLabel { Button(label, action: openApp).buttonStyle(RowButton()) }
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
    }

    private var dropZone: some View {
        HStack(spacing: 14) {
            if found != nil {
                Image(systemName: "checkmark.circle.fill").font(.system(size: 22)).foregroundStyle(ImportLook.good)
            } else {
                ProgressView().controlSize(.small).frame(width: 22, height: 22)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(found.map { "Found \($0.lastPathComponent)" } ?? "Waiting for the file").font(.system(size: 13, weight: .medium))
                Text(note ?? (found != nil ? "Ready to read. Nothing is saved until you approve." : "Saved somewhere else? Drop it here."))
                    .font(.system(size: 12)).foregroundStyle(note != nil ? Color.red : Color.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Button("Choose File…", action: choose).buttonStyle(RowButton())
        }
        .padding(.horizontal, 16).padding(.vertical, 18)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(ImportLook.browser.opacity(dropping ? 0.14 : 0.06)))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous)
            .strokeBorder(ImportLook.browser.opacity(found != nil ? 0.25 : 0.55), style: StrokeStyle(lineWidth: 1.5, dash: found != nil ? [] : [5, 4])))
        .onDrop(of: [UTType.fileURL], isTargeted: $dropping) { providers in
            guard let p = providers.first else { return false }
            _ = p.loadObject(ofClass: URL.self) { url, _ in
                guard let url else { return }
                DispatchQueue.main.async { take(url) }
            }
            return true
        }
    }

    private func copyPath() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(folder.path, forType: .string)
    }

    private func openApp() {
        if guide.app == "Firefox", let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "org.mozilla.firefox"), let u = URL(string: "about:logins") {
            NSWorkspace.shared.open([u], withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration())
            return
        }
        for id in guide.bundleIDs {
            if let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) {
                NSWorkspace.shared.openApplication(at: app, configuration: NSWorkspace.OpenConfiguration())
                return
            }
        }
        note = "\(guide.app) is not installed on this Mac."
    }

    private func choose() {
        PanelGuard.check("an open panel")
        let p = NSOpenPanel()
        p.canChooseFiles = true; p.canChooseDirectories = false; p.allowsMultipleSelection = false
        p.directoryURL = folder
        p.message = "Choose the \(guide.kind == nil ? "export" : guide.app + " export") file"
        if p.runModal() == .OK, let u = p.url { take(u) }
    }

    /// Takes a file that arrived or was chosen. A file that is not this app's export is shredded at once: it may
    /// still be someone's passwords.
    private func take(_ url: URL) {
        if let why = check(url) {
            // Only in our folder: a file dropped from elsewhere may be the user's own, so it is left where it is.
            if ImportFolder.isInside(url, folder) { _ = ImportFolder.shred(url, folder: folder) }
            note = why
            found = nil
            return
        }
        note = nil
        if let old = found, old != url, ImportFolder.isInside(old, folder) { _ = ImportFolder.shred(old, folder: folder) }
        found = url
    }

    /// Watches our own folder (a vnode source: no Files and Folders permission) and takes a new regular file once its
    /// size holds still for half a second, so a save in progress is not read half written.
    private func watch() {
        let fd = open(folder.path, O_EVTONLY)
        guard fd >= 0 else { return }
        seen = Set((try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? [])
        let src = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .rename], queue: .main)
        src.setEventHandler { MainActor.assumeIsolated { scan() } }
        src.setCancelHandler { close(fd) }
        src.resume()
        watcher = src
    }

    private func scan() {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        for name in names where !seen.contains(name) && !name.hasPrefix(".") {
            let u = folder.appendingPathComponent(name)
            guard let size = (try? u.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])).flatMap({ $0.isRegularFile == true ? $0.fileSize : nil }) else { continue }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                MainActor.assumeIsolated {
                    guard !seen.contains(name), (try? u.resourceValues(forKeys: [.fileSizeKey]))?.fileSize == size, size > 0 else { return }
                    seen.insert(name)
                    take(u)
                }
            }
        }
    }

    private func stop() { watcher?.cancel(); watcher = nil }
}

/// A Bitwarden export protected with a password: the password is typed here, in a secure field, and goes to the
/// helper with the file. It is never logged or shown.
struct ImportPasswordView: View {
    let finish: (String?) -> Void
    @State private var text = ""
    @FocusState private var focused: Bool
    var body: some View {
        VStack(spacing: 0) {
            SourceGlyph(kind: .manager, size: 64)
            ImportHeading(title: "This Bitwarden export has a password",
                          subtitle: "Type the file password you set when you exported. It opens the file in the helper and is not kept.")
            SecureField("File password", text: $text).focused($focused).field(focused: focused).onSubmit(submit)
                .accessibilityLabel("File password").padding(.top, 20)
            HStack(spacing: 12) {
                Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                Button("Open", action: submit).buttonStyle(CapsuleButton(prominent: true)).keyboardShortcut(.defaultAction)
            }
            .padding(.top, 16)
        }
        .padding(.horizontal, 32).padding(.top, 36).padding(.bottom, 28)
        .onAppear { focused = true }
    }
    private func submit() { if !text.isEmpty { finish(text) } }
}

// MARK: 3. Review and Touch ID

/// Everything the review panel says, worked out from the counts before it shows.
struct ImportReviewInfo {
    var total: Int
    var from: String
    var becomes: String
    var duplicates: String
    var health: String
    var notInFiles: String?
    var pending: [String] = []
    var apiKeyNames: [String] = []
    var wouldChange = 0
    /// Browsers whose Safe Storage key macOS will ask for after the touch.
    var keychainAsks: [String] = []

    var title: String {
        if pending.isEmpty { return "Import \(total.formatted()) item\(total == 1 ? "" : "s") into your vault?" }
        return total == 0 ? "Import your \(ImportText.list(pending)) vault?" : "Import \(total.formatted()) items and your \(ImportText.list(pending)) vault?"
    }
}

struct ImportReviewView: View {
    let info: ImportReviewInfo
    /// false only in snapshots, which must never start a Touch ID.
    var touch = true
    /// "import" with ",keys" and ",replace" when those are on; "back" returns to the choose panel; nil cancels.
    let finish: (String?) -> Void

    @State private var agents = false
    @State private var replace = false

    var body: some View {
        VStack(spacing: 0) {
            BrandTile()
            ImportHeading(title: info.title, subtitle: "Read and checked on this Mac. Nothing is saved until you touch the sensor.")
            DetailCard {
                DetailRow(label: "From") { value(info.from) }
                Divider().padding(.leading, 14)
                DetailRow(label: "Becomes") { value(info.becomes) }
                Divider().padding(.leading, 14)
                DetailRow(label: "Duplicates") { value(info.duplicates) }
                Divider().padding(.leading, 14)
                DetailRow(label: "Health") { value(info.health) }
                if let n = info.notInFiles {
                    Divider().padding(.leading, 14)
                    DetailRow(label: "Not in files") { value(n) }
                }
            }
            .padding(.top, 22)
            if !info.apiKeyNames.isEmpty {
                switchCard(title: "Let agents use the \(info.apiKeyNames.count) API key\(info.apiKeyNames.count == 1 ? "" : "s")",
                           detail: "\(ImportText.names(info.apiKeyNames)). Off: they are kept as items only. On: agents can use them through the gate, and each still needs your approval before its first use.",
                           on: $agents)
                    .padding(.top, 12)
            }
            if info.wouldChange > 0 {
                switchCard(title: "Replace \(info.wouldChange) password\(info.wouldChange == 1 ? "" : "s") you already have",
                           detail: "Off: your vault keeps its password and the imported one goes to the item's history. On: the imported one becomes current.",
                           on: $replace)
                    .padding(.top, 12)
            }
            if !info.keychainAsks.isEmpty {
                FootNote(symbol: "info.circle",
                         text: "For \(ImportText.list(info.keychainAsks)), macOS then asks once to let Hushporter read each browser's Safe Storage key. Click Allow, not Always Allow.")
                    .padding(.top, 12)
            }
            if !info.pending.isEmpty {
                FootNote(symbol: "clock", text: "\(ImportText.list(info.pending)) is read after the touch, so it is not counted yet. The done panel shows what came over.")
                    .padding(.top, 8)
            }
            Spacer(minLength: 24)
            if touch {
                TouchApproval(reason: "import passwords into your vault") { _ in finish(answer) }
            } else {
                HStack(spacing: 14) {
                    Image(systemName: "touchid").font(.system(size: 34)).foregroundStyle(Color(red: 0.83, green: 0.13, blue: 0.31)).frame(width: 44, height: 44)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Touch ID to approve").font(.system(size: 13, weight: .semibold))
                        Text("Rest your finger on the sensor").font(.system(size: 11)).foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
                .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.accentColor.opacity(0.08)))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.accentColor.opacity(0.25)))
            }
            HStack(spacing: 12) {
                Button("Back") { finish("back") }.buttonStyle(CapsuleButton())
                Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
            }
            .padding(.top, 12)
        }
        .padding(.horizontal, 32).padding(.top, 36).padding(.bottom, 28)
    }

    private var answer: String { "import" + (agents ? ",keys" : "") + (replace ? ",replace" : "") }

    private func value(_ s: String) -> some View {
        Text(s).font(.system(size: 13)).fixedSize(horizontal: false, vertical: true)
    }

    private func switchCard(title: String, detail: String, on: Binding<Bool>) -> some View {
        Toggle(isOn: on) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.system(size: 13, weight: .medium))
                Text(detail).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .toggleStyle(.switch).controlSize(.small)
        .padding(.horizontal, 14).padding(.vertical, 12)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.primary.opacity(0.045)))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.07)))
    }
}

// MARK: 4. Done and cleanup

struct ImportDoneInfo {
    struct Line: Identifiable {
        var id = UUID()
        var ok: Bool
        var text: String
        /// A link under the line, and what it does.
        var action: (label: String, run: () -> Void)?
    }
    var imported: Int
    var cleanup: [Line]
    var browsers: [String] = []
    var weak: Int?
    var reused = 0
    var keysOn = 0
}

struct ImportDoneView: View {
    let info: ImportDoneInfo
    /// "done" or "more".
    let finish: (String?) -> Void

    var body: some View {
        VStack(spacing: 0) {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(LinearGradient(colors: [Color(red: 0.20, green: 0.66, blue: 0.33), Color(red: 0.12, green: 0.48, blue: 0.22)], startPoint: .top, endPoint: .bottom))
                .frame(width: 64, height: 64)
                .shadow(color: Color(red: 0.12, green: 0.48, blue: 0.22).opacity(0.3), radius: 10, y: 4)
                .overlay(Image(systemName: "checkmark").font(.system(size: 28, weight: .bold)).foregroundStyle(.white))
                .accessibilityHidden(true)
            ImportHeading(title: info.imported == 1 ? "1 item is in your vault" : "\(info.imported.formatted()) items are in your vault",
                          subtitle: info.keysOn > 0
                            ? "Stored encrypted on this Mac. Agents can ask for the \(info.keysOn) API key\(info.keysOn == 1 ? "" : "s") you allowed, and nothing else."
                            : "Stored encrypted on this Mac. No agent can use any of them.")
            if !info.cleanup.isEmpty {
                SectionLabel(text: "Cleanup").padding(.top, 22)
                DetailCard {
                    ForEach(Array(info.cleanup.enumerated()), id: \.element.id) { i, line in
                        if i > 0 { Divider().padding(.leading, 14) }
                        cleanupRow(line)
                    }
                }
            }
            SectionLabel(text: "When you are ready").padding(.top, 18)
            DetailCard {
                if !info.browsers.isEmpty {
                    readyRow("Turn off password saving in \(ImportText.list(info.browsers))", button: "Show me") {
                        for b in info.browsers { ImportText.openPasswordSettings(b) }
                    }
                    Divider().padding(.leading, 14)
                }
                if let weak = info.weak, weak + info.reused > 0 {
                    readyRow("Change the \(ImportText.health(weak: weak, reused: info.reused)) passwords at their sites", button: nil, action: nil)
                    Divider().padding(.leading, 14)
                }
                readyRow("The old copies stay in the other apps. Hushporter never deletes them for you.", button: nil, action: nil, quiet: true)
            }
            Spacer(minLength: 24)
            HStack(spacing: 12) {
                Button("Import more") { finish("more") }.buttonStyle(CapsuleButton())
                Button("Done") { finish("done") }.buttonStyle(CapsuleButton(prominent: true)).keyboardShortcut(.defaultAction)
            }
        }
        .padding(.horizontal, 32).padding(.top, 36).padding(.bottom, 28)
    }

    private func cleanupRow(_ line: ImportDoneInfo.Line) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: line.ok ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                .font(.system(size: 16)).foregroundStyle(line.ok ? ImportLook.good : ImportLook.warn).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text(line.text).font(.system(size: 13)).fixedSize(horizontal: false, vertical: true)
                if let a = line.action {
                    Button(a.label, action: a.run).buttonStyle(.plain).font(.system(size: 12, weight: .medium)).foregroundStyle(Color.accentColor)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14).padding(.vertical, 11)
    }

    private func readyRow(_ text: String, button: String?, action: (() -> Void)?, quiet: Bool = false) -> some View {
        HStack(spacing: 12) {
            Text(text).font(.system(size: 13)).foregroundStyle(quiet ? Color.secondary : Color.primary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            if let button, let action { Button(button, action: action).buttonStyle(RowButton()) }
        }
        .padding(.horizontal, 14).frame(minHeight: 44).padding(.vertical, 4)
    }
}

/// Plain-word lists and counts for the panels.
enum ImportText {
    /// "Chrome", "Chrome and Brave", "Chrome, Brave and Bitwarden".
    static func list(_ xs: [String]) -> String {
        switch xs.count {
        case 0: return ""
        case 1: return xs[0]
        default: return xs.dropLast().joined(separator: ", ") + " and " + xs.last!
        }
    }

    /// "GITHUB_TOKEN, CF_API_TOKEN and 29 more".
    static func names(_ xs: [String]) -> String {
        xs.count <= 3 ? list(xs) : xs.prefix(2).joined(separator: ", ") + " and \(xs.count - 2) more"
    }

    static func health(weak: Int, reused: Int) -> String {
        [weak > 0 ? "\(weak) weak" : nil, reused > 0 ? "\(reused) reused" : nil].compactMap { $0 }.joined(separator: " and ")
    }

    static func typeName(_ t: ItemType, _ n: Int) -> String {
        let one: String, many: String
        switch t {
        case .login: (one, many) = ("login", "logins")
        case .password: (one, many) = ("password", "passwords")
        case .note: (one, many) = ("note", "notes")
        case .card: (one, many) = ("card", "cards")
        case .identity: (one, many) = ("identity", "identities")
        case .identityDocument: (one, many) = ("ID document", "ID documents")
        case .bankAccount: (one, many) = ("bank account", "bank accounts")
        case .wifi: (one, many) = ("Wi-Fi network", "Wi-Fi networks")
        case .softwareLicence: (one, many) = ("software licence", "software licences")
        case .sshKey: (one, many) = ("SSH key", "SSH keys")
        case .apiCredential: (one, many) = ("API key", "API keys")
        case .server: (one, many) = ("server", "servers")
        case .database: (one, many) = ("database", "databases")
        case .emailAccount: (one, many) = ("email account", "email accounts")
        case .document: (one, many) = ("document", "documents")
        }
        return "\(n.formatted()) \(n == 1 ? one : many)"
    }

    /// Chromium browsers open their password settings from a chrome:// address [verify per browser on the Mac].
    static let browserApps: [String: String] = [
        "Chrome": "com.google.Chrome", "Brave": "com.brave.Browser", "Edge": "com.microsoft.edgemac", "Vivaldi": "com.vivaldi.Vivaldi",
        "Arc": "company.thebrowser.Browser", "Opera": "com.operasoftware.Opera", "Chromium": "org.chromium.Chromium",
    ]

    static func openPasswordSettings(_ browser: String) {
        guard let id = browserApps[browser], let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id),
              let u = URL(string: "chrome://password-manager/settings") else { return }
        NSWorkspace.shared.open([u], withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration())
    }
}

// MARK: snapshots

extension Snapshot {
    /// `snapshot DIR --demo`: the four import panels with the sample's made-up counts, to compare with the samples.
    static func importPanels(_ dir: String, dark: Bool) {
        let tag = dark ? "dark" : "light"
        func card<V: View>(_ v: V) -> some View {
            v.frame(width: ImportLook.width).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        }
        let choices = [
            ImportChoice(app: "Chrome", detail: "342 logins", direct: true, kind: .browser, on: true),
            ImportChoice(app: "Brave", detail: "58 logins", direct: true, kind: .browser, on: true),
            ImportChoice(app: "Bitwarden", detail: "Already linked: read directly, with no file", direct: true, kind: .manager, on: true),
            ImportChoice(app: "Apple Passwords", detail: "One export, we guide you through it", direct: false, kind: .manager, on: true),
            ImportChoice(app: "1Password", detail: "A 1PUX export, we guide you through it", direct: false, kind: .manager, on: false),
            ImportChoice(app: "Firefox", detail: "One export from about:logins", direct: false, kind: .browser, on: false),
        ]
        writeHosted(card(ImportChooseView(choices: choices, finish: { _ in })), dark: dark, to: "\(dir)/import-1-choose-\(tag).png")
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("hp-snapshot-import")
        writeHosted(card(ImportGuideView(guide: .of("Apple Passwords"), index: 2, total: 4, folder: folder, fileVaultOff: false,
                                         check: { _ in nil }, finish: { _ in }, live: false)), dark: dark, to: "\(dir)/import-2-guide-\(tag).png")
        let info = ImportReviewInfo(total: 1034, from: "Chrome 342, Brave 58, Bitwarden 611, Apple Passwords 412",
                                    becomes: "963 logins (64 with one-time codes, 9 with passkeys), 31 notes, 31 API keys, 4 cards, 3 SSH keys, 2 identities",
                                    duplicates: "389 merged: same site and username. 17 had another password: the newest is kept, the rest go to its history.",
                                    health: "63 weak and 41 reused. Browser passwords are checked after the touch.",
                                    notInFiles: "Apple's Wi-Fi passwords, Sign in with Apple and shared groups you did not create, and Chrome and Brave passkeys. Apple and the browsers do not export these.",
                                    apiKeyNames: ["GITHUB_TOKEN", "CF_API_TOKEN"] + (1...29).map { "KEY_\($0)" }, keychainAsks: ["Chrome", "Brave"])
        writeHosted(card(ImportReviewView(info: info, touch: false, finish: { _ in })), dark: dark, to: "\(dir)/import-3-review-\(tag).png")
        let done = ImportDoneInfo(imported: 1034, cleanup: [
            .init(ok: true, text: "The Apple Passwords export is deleted. It never left the import folder."),
            .init(ok: true, text: "Chrome, Brave and Bitwarden were read directly. No file was made for them."),
            .init(ok: false, text: "A Time Machine snapshot from 20:00 may still hold the file. macOS removes it within 24 hours.",
                  action: (label: "Remove that snapshot now (asks for your Mac password)", run: {})),
        ], browsers: ["Chrome", "Brave"], weak: 63, reused: 41)
        writeHosted(card(ImportDoneView(info: done, finish: { _ in })), dark: dark, to: "\(dir)/import-4-done-\(tag).png")
    }
}
