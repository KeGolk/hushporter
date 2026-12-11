import AppKit
import SwiftUI
import VaultCore

// Recovery UI (spec sections 3 and 4), built from the approved round B sample. The views take their data from a model or
// from `BackupCardInfo`; the kit setup model talks to a `KitEngine`, so the same views draw from the vault in the app and from
// made-up data in `hushporter snapshot DIR --recovery`.

let kitBlue: [Color] = [Color(red: 0.36, green: 0.52, blue: 1.0), Color(red: 0.20, green: 0.33, blue: 0.86)]
let kitViolet: [Color] = [Color(red: 0.62, green: 0.45, blue: 1.0), Color(red: 0.42, green: 0.27, blue: 0.86)]
let kitGreen: [Color] = [Color(red: 0.30, green: 0.78, blue: 0.55), Color(red: 0.12, green: 0.58, blue: 0.40)]

// MARK: the kit setup model

/// What the kit setup needs from outside the views. The live one reads and writes the vault; the sample one does not.
@MainActor
protocol KitEngine: AnyObject {
    /// zxcvbn 0 to 4, run on this device. Never sent anywhere.
    func score(_ passphrase: String) -> Int
    /// Keys from passphrase and a new secret, with rounds measured on this device (off the main thread).
    func makeState(passphrase: String) async throws -> RecoveryState
    /// A folder the person picks.
    func pickPlace() -> BackupSettings.Place?
    /// An external disk that is mounted now, if any.
    func suggestedDisk() -> BackupSettings.Place?
    func printKit(_ data: KitPrintData)
    /// Saves the kit and the places, runs the first backup, and says in one line how it went.
    func finish(state: RecoveryState, settings: BackupSettings) async throws -> String
}

/// What the paper kit shows. Places only: the passphrase itself is never drawn or printed.
struct KitPrintData: Equatable {
    var groups: [String]
    var vaultID: VaultID
    var madeOn: String
    var backupPlaces: [String]
    var kitPlace: String
    var passphrasePlace: String
    var sample = false
}

@MainActor
final class KitSetupModel: ObservableObject {
    enum Step: Int { case explain = 1, passphrase, places, code, confirm, done }

    @Published var step: Step
    @Published var first = ""
    @Published var second = ""
    @Published var working = false
    @Published var note: String?
    @Published var places: [BackupSettings.Place]
    @Published var kitPlace: String
    @Published var passphrasePlace: String
    @Published var g2 = ""
    @Published var g5 = ""
    @Published var holding = false
    @Published var doneLine = ""
    /// Draws the Touch ID box without starting an evaluation (snapshots).
    var sample = false
    /// Showing the kit again (`recovery kit`): only the code step, no confirm.
    var reshow = false
    /// Snapshot switches: the code drawn as if the control were held, and the typed groups drawn in the clear.
    var sampleHeld = false
    var sampleReveal = false
    private(set) var secret: RecoveryCode.Secret?
    private(set) var vaultID: VaultID?
    private var state: RecoveryState?
    let engine: KitEngine
    let finish: (String?) -> Void
    var madeOn = DateFormatter.localizedString(from: Date(), dateStyle: .long, timeStyle: .none)

    init(engine: KitEngine, step: Step = .explain, places: [BackupSettings.Place] = [], kitPlace: String = "", passphrasePlace: String = "",
         finish: @escaping (String?) -> Void = { _ in }) {
        self.engine = engine; self.step = step; self.places = places; self.kitPlace = kitPlace; self.passphrasePlace = passphrasePlace; self.finish = finish
    }

    /// For snapshots and for showing the kit again: the code and ID are given.
    func set(secret: RecoveryCode.Secret, vaultID: VaultID) { self.secret = secret; self.vaultID = vaultID }

    var groups: [String] { secret.map(RecoveryCode.groups) ?? [] }
    var score: Int { engine.score(first) }
    var long: Bool { first.count >= PassphrasePolicy.minLength }
    var strong: Bool { long && score >= PassphrasePolicy.minScore }
    var matches: Bool { !second.isEmpty && first == second }
    var canContinuePassphrase: Bool { strong && matches && !working }
    var okG2: Bool { secret.map { RecoveryCode.groupMatches(g2, index: 2, of: $0) } ?? false }
    var okG5: Bool { secret.map { RecoveryCode.groupMatches(g5, index: 5, of: $0) } ?? false }
    /// Red only once a whole group has been typed and does not match.
    func wrong(_ text: String, _ ok: Bool) -> Bool { text.filter { $0.isLetter || $0.isNumber }.count >= 5 && !ok }
    var printData: KitPrintData {
        KitPrintData(groups: groups, vaultID: vaultID ?? VaultID(bytes: Data(count: 8))!, madeOn: madeOn, backupPlaces: places.map(\.label),
                     kitPlace: kitPlace, passphrasePlace: passphrasePlace, sample: sample)
    }

    func touchDone() { step = .passphrase }

    func continuePassphrase() {
        guard canContinuePassphrase else { return }
        working = true; note = nil
        let pass = first
        Task {
            do {
                let st = try await engine.makeState(passphrase: pass)
                state = st; secret = RecoveryCode.Secret(bytes: st.secret); vaultID = st.vaultID
                first = ""; second = ""
                working = false; step = .places
            } catch { working = false; note = "\(error)" }
        }
    }

    func addPlace() {
        guard places.count < BackupSettings.maxPlaces, let p = engine.pickPlace(), !places.contains(where: { $0.path == p.path }) else { return }
        places.append(p)
    }
    func useDisk() { if let d = engine.suggestedDisk(), places.count < BackupSettings.maxPlaces, !places.contains(where: { $0.path == d.path }) { places.append(d) } }
    func removePlace(_ p: BackupSettings.Place) { places.removeAll { $0.path == p.path } }

    func goBack() { if let s = Step(rawValue: step.rawValue - 1), s.rawValue >= Step.passphrase.rawValue { step = s } }

    func printKit() { engine.printKit(printData) }

    func finishSetup() {
        guard let state, okG2, okG5, !working else { return }
        working = true; note = nil
        var s = BackupSettings()
        s.places = places
        s.kitPlace = kitPlace.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        s.passphrasePlace = passphrasePlace.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        g2 = ""; g5 = ""
        Task {
            do { doneLine = try await engine.finish(state: state, settings: s); working = false; step = .done }
            catch { working = false; note = "\(error)" }
        }
    }
}

private extension String { var nilIfEmpty: String? { isEmpty ? nil : self } }

// MARK: kit setup views

/// The same frame as the approval panels: icon tile, small step label, title, one line, then the content and buttons.
struct KitShell<Content: View, Foot: View>: View {
    let symbol: String
    var tint: [Color] = kitBlue
    let step: String
    let title: String
    let subtitle: String
    @ViewBuilder var content: Content
    @ViewBuilder var foot: Foot

    var body: some View {
        VStack(spacing: 0) {
            IconTile(symbol: symbol, colors: tint).padding(.top, 26)
            Text(step.uppercased()).font(.system(size: 10, weight: .semibold)).tracking(0.4).foregroundStyle(.secondary).padding(.top, 14)
            Text(title).font(.system(size: 15, weight: .semibold)).multilineTextAlignment(.center).padding(.top, 6).padding(.horizontal, 28)
            Text(subtitle).font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.horizontal, 28)
            content.padding(.horizontal, 20).padding(.top, 18)
            foot.padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 20)
        }
    }
}

/// The Touch ID box as the approval panels draw it, with a still glyph: a sample must not start an evaluation.
struct TouchBox: View {
    let label: String
    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: "touchid").font(.system(size: 30)).foregroundStyle(Color.pink.opacity(0.85)).frame(width: 44, height: 44)
            VStack(alignment: .leading, spacing: 2) {
                Text(label).font(.system(size: 13, weight: .semibold))
                Text("Rest your finger on the sensor").font(.system(size: 11)).foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.accentColor.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.accentColor.opacity(0.25)))
    }
}

private struct ExplainRow: View {
    let symbol: String, title: String, line: String
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: symbol).font(.system(size: 15)).foregroundStyle(.secondary).frame(width: 24, height: 20)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 13, weight: .medium))
                Text(line).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
    }
}

/// Four segments and a word. Flat colour, no gradient. The passphrase itself is never drawn.
struct StrengthMeter: View {
    let score: Int   // zxcvbn 0 to 4
    private var word: String { ["Too easy to guess", "Weak", "Fair", "Good", "Strong"][min(max(score, 0), 4)] }
    private var color: Color { score <= 1 ? .red : score == 2 ? .orange : .green }
    var body: some View {
        HStack(spacing: 10) {
            HStack(spacing: 4) {
                ForEach(0..<4, id: \.self) { i in Capsule().fill(i < max(score, 1) ? color : Color.primary.opacity(0.10)).frame(height: 4) }
            }
            Text(word).font(.system(size: 11, weight: .medium)).foregroundStyle(color).frame(width: 104, alignment: .trailing)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Passphrase strength: \(word)")
    }
}

private struct CheckLine: View {
    let ok: Bool, text: String
    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: ok ? "checkmark.circle.fill" : "circle").font(.system(size: 11)).foregroundStyle(ok ? Color.green : Color.secondary.opacity(0.7))
            Text(text).font(.system(size: 11)).foregroundStyle(ok ? Color.primary : Color.secondary)
            Spacer(minLength: 0)
        }
    }
}

private struct TopIconLabel: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) { configuration.icon; configuration.title.fixedSize(horizontal: false, vertical: true) }
    }
}

/// The code in two rows of three groups, `H1` in front of the first row, the group number under each group. Its text is
/// never an accessibility element: the label says only whether it is shown.
struct CodeGrid: View {
    let groups: [String]
    let shown: Bool
    var font: CGFloat = 20
    var ink: Color = .primary
    var soft: Color = .secondary
    var spacing: CGFloat = 18

    var body: some View {
        VStack(spacing: font * 0.5) {
            ForEach(0..<2, id: \.self) { row in
                HStack(alignment: .top, spacing: spacing) {
                    Text(row == 0 ? "H1" : "").font(.system(size: font, weight: .semibold, design: .monospaced)).foregroundStyle(soft)
                        .frame(width: font * 1.25, alignment: .leading)
                    ForEach(0..<3, id: \.self) { col in
                        let i = row * 3 + col
                        VStack(spacing: 2) {
                            Text(verbatim: shown && i < groups.count ? groups[i] : "•••••").font(.system(size: font, weight: .semibold, design: .monospaced)).foregroundStyle(shown ? ink : soft)
                            Text("\(i + 1)").font(.system(size: max(9, font * 0.5), design: .monospaced)).foregroundStyle(soft)
                        }
                    }
                }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(shown ? "Recovery code shown" : "Recovery code hidden")
    }
}

/// H6 hold to see, as the value rows do it: shown only while the pointer is down on the control.
private struct HoldToShow: View {
    @Binding var holding: Bool
    var forced = false
    var body: some View {
        let on = holding || forced
        Label(on ? "Release to hide" : "Hold to show", systemImage: on ? "eye.fill" : "eye")
            .font(.system(size: 12, weight: .medium))
            .padding(.horizontal, 14).frame(height: 30)
            .background(Capsule().fill(on ? Color.accentColor.opacity(0.18) : Color.primary.opacity(0.08)))
            .contentShape(Capsule())
            .gesture(DragGesture(minimumDistance: 0).onChanged { _ in holding = true }.onEnded { _ in holding = false })
            .accessibilityAddTraits(.isButton)
            .help("Hold to show the code; it hides when you let go")
    }
}

/// One group typed from the paper: dots by default, an eye to show it. It is a `RevealField`: the typing goes into a
/// SecureField, and the shown text is drawn by a label that is not in the accessibility tree.
struct GroupField: View {
    let label: String
    @Binding var text: String
    let ok: Bool
    let bad: Bool
    @State private var shown: Bool
    init(label: String, text: Binding<String>, ok: Bool, bad: Bool, shown: Bool = false) {
        self.label = label; _text = text; self.ok = ok; self.bad = bad; _shown = State(initialValue: shown)
    }
    var body: some View {
        HStack(spacing: 12) {
            Text(label).font(.system(size: 12)).foregroundStyle(.secondary).frame(width: 60, alignment: .leading)
            HStack(spacing: 6) {
                RevealField(placeholder: "", text: $text, reveal: shown, label: label, font: .monospacedSystemFont(ofSize: 15, weight: .medium))
                    .textFieldStyle(.plain).font(.system(size: 15, weight: .medium, design: .monospaced))
                Image(systemName: shown ? "eye.slash" : "eye").font(.system(size: 13)).foregroundStyle(.secondary).frame(width: 24, height: 24)
                    .contentShape(Rectangle()).onTapGesture { shown.toggle() }
                    .accessibilityAddTraits(.isButton).accessibilityLabel(shown ? "Hide \(label)" : "Show \(label)")
            }
            .padding(.leading, 12).padding(.trailing, 6).frame(height: 34)
            .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(Color.primary.opacity(0.05)))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(bad ? Color.red.opacity(0.7) : Color.primary.opacity(0.12), lineWidth: bad ? 1.5 : 1))
            Image(systemName: ok ? "checkmark.circle.fill" : bad ? "xmark.circle.fill" : "circle")
                .foregroundStyle(ok ? Color.green : bad ? Color.red : Color.secondary.opacity(0.5)).font(.system(size: 16))
        }
    }
}

struct KitSetupView: View {
    @ObservedObject var model: KitSetupModel
    @FocusState private var focused: Int?

    var body: some View {
        switch model.step {
        case .explain: explain
        case .passphrase: passphrase
        case .places: places
        case .code: code
        case .confirm: confirm
        case .done: done
        }
    }

    private var explain: some View {
        KitShell(symbol: "lock.doc.fill", step: "Recovery kit · 1 of 5", title: "Set up your recovery kit",
                 subtitle: "Backups then run on their own. This takes about two minutes.") {
            DetailCard {
                ExplainRow(symbol: "key.horizontal", title: "Two things open a backup", line: "Your passphrase, and the code on the printed kit. Neither works alone.")
                Divider().padding(.leading, 50)
                ExplainRow(symbol: "hand.raised", title: "Hushporter cannot recover either", line: "If both are lost, the backups stay shut. Nobody can reset them.")
                Divider().padding(.leading, 50)
                ExplainRow(symbol: "printer", title: "Keep the kit on paper, away from this device", line: "Print it once. Do not save it as a file or take a photo of it.")
            }
        } foot: {
            VStack(spacing: 10) {
                if model.sample { TouchBox(label: "Touch ID to continue") }
                else { TouchApproval(reason: "set up your recovery kit", label: "Touch ID to continue") { _ in model.touchDone() } }
                Button("Cancel") { model.finish(nil) }.buttonStyle(CapsuleButton())
            }
        }
    }

    private var passphrase: some View {
        KitShell(symbol: "key.horizontal.fill", tint: kitViolet, step: "Recovery kit · 2 of 5", title: "Choose a passphrase",
                 subtitle: "Four or more words that do not belong together work well. You type it, with the kit code, to open a backup.") {
            VStack(spacing: 8) {
                SecureField("Passphrase", text: $model.first).focused($focused, equals: 0).field(focused: focused == 0).onSubmit { focused = 1 }
                SecureField("Again", text: $model.second).focused($focused, equals: 1).field(focused: focused == 1).onSubmit { model.continuePassphrase() }
                StrengthMeter(score: model.first.isEmpty ? 0 : model.score).padding(.top, 6)
                VStack(spacing: 4) {
                    CheckLine(ok: model.long, text: "12 characters or more")
                    CheckLine(ok: model.strong, text: "Hard to guess (checked on this device, never sent)")
                    CheckLine(ok: model.matches, text: "The two match")
                }
                .padding(.top, 4)
                if let n = model.note { Text(verbatim: n).font(.system(size: 11)).foregroundStyle(.red) }
            }
            .onAppear { focused = 0 }
        } foot: {
            HStack(spacing: 10) {
                Button("Cancel") { model.finish(nil) }.buttonStyle(CapsuleButton())
                Button(model.working ? "Making your keys…" : "Continue") { model.continuePassphrase() }
                    .buttonStyle(CapsuleButton(prominent: true)).opacity(model.canContinuePassphrase ? 1 : 0.4).disabled(!model.canContinuePassphrase)
            }
        }
    }

    private struct PlaceLine: View {
        let symbol: String, text: String
        var remove: (() -> Void)?
        var body: some View {
            HStack(spacing: 10) {
                Image(systemName: symbol).font(.system(size: 13)).foregroundStyle(.secondary).frame(width: 20)
                Text(text).font(.system(size: 13)).lineLimit(1)
                Spacer(minLength: 0)
                if let remove { Button("Remove", action: remove).buttonStyle(.plain).font(.system(size: 11)).foregroundStyle(.secondary) }
            }
            .padding(.horizontal, 14).padding(.vertical, 8)
        }
    }

    private struct PlaceField: View {
        let label: String, hint: String
        @Binding var text: String
        var body: some View {
            VStack(alignment: .leading, spacing: 6) {
                Text(label).font(.system(size: 12, weight: .medium))
                TextField("", text: $text).textFieldStyle(.plain).field(focused: false).accessibilityLabel(label)
                Text(hint).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
        }
    }

    private func symbol(_ p: BackupSettings.Place) -> String {
        p.path.hasPrefix("/Volumes/") ? "externaldrive.fill" : p.path.contains("Mobile Documents") ? "icloud.fill" : "folder.fill"
    }

    private var places: some View {
        KitShell(symbol: "mappin.and.ellipse", tint: kitViolet, step: "Recovery kit · 3 of 5", title: "Where things will be kept",
                 subtitle: "These go on the printed kit, so you can find everything later. Write the place, never the secret.") {
            DetailCard {
                VStack(alignment: .leading, spacing: 0) {
                    Text("BACKUPS GO TO").font(.system(size: 10, weight: .semibold)).tracking(0.4).foregroundStyle(.secondary)
                        .padding(.horizontal, 14).padding(.top, 10).padding(.bottom, 2)
                    ForEach(model.places, id: \.path) { p in PlaceLine(symbol: symbol(p), text: p.label) { model.removePlace(p) } }
                    if model.places.isEmpty { Text("None yet. Backups start when you add one.").font(.system(size: 12)).foregroundStyle(.secondary).padding(.horizontal, 14).padding(.vertical, 8) }
                    HStack(spacing: 8) {
                        if model.places.count < BackupSettings.maxPlaces {
                            Pill(title: "Add a folder…", icon: "plus") { model.addPlace() }
                            if model.engine.suggestedDisk() != nil { Pill(title: "Use the external disk", icon: "externaldrive") { model.useDisk() } }
                        }
                    }
                    .padding(.horizontal, 14).padding(.vertical, 8)
                }
                Divider().padding(.leading, 14)
                PlaceField(label: "Where the printed kit is kept", hint: "For example a safe, a drawer or a bank box. Not on this device.", text: $model.kitPlace)
                Divider().padding(.leading, 14)
                PlaceField(label: "Where my passphrase is kept", hint: "The place only. The passphrase never goes on paper with the code.", text: $model.passphrasePlace)
            }
        } foot: {
            HStack(spacing: 10) {
                Button("Cancel") { model.finish(nil) }.buttonStyle(CapsuleButton())
                Button("Continue") { model.step = .code }.buttonStyle(CapsuleButton(prominent: true))
            }
        }
    }

    private var code: some View {
        KitShell(symbol: "doc.text.fill", step: "Recovery kit · 4 of 5", title: model.reshow ? "Your recovery kit" : "Print your recovery kit",
                 subtitle: "The code shows only while you hold the button, and hides the moment you let go.") {
            VStack(spacing: 10) {
                DetailCard {
                    DetailRow(label: "Vault ID") {
                        Text(verbatim: model.vaultID?.display ?? "").font(.system(size: 12, weight: .medium, design: .monospaced))
                    }
                    Divider().padding(.leading, 14)
                    VStack(spacing: 14) {
                        HStack { Text("Recovery code").font(.system(size: 12)).foregroundStyle(.secondary); Spacer() }
                        CodeGrid(groups: model.groups, shown: model.holding || model.sampleHeld)
                        HoldToShow(holding: $model.holding, forced: model.sampleHeld)
                    }
                    .padding(.horizontal, 14).padding(.top, 10).padding(.bottom, 14)
                }
                Label("If you save a PDF from the print window, keep it off this device and out of cloud folders.", systemImage: "info.circle")
                    .font(.system(size: 11)).foregroundStyle(.secondary).labelStyle(TopIconLabel())
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 2)
            }
        } foot: {
            VStack(spacing: 10) {
                Button { model.printKit() } label: { Label("Print…", systemImage: "printer") }.buttonStyle(CapsuleButton(prominent: true))
                HStack(spacing: 10) {
                    if model.reshow { Button("Done") { model.finish(nil) }.buttonStyle(CapsuleButton()) }
                    else {
                        Button("Back") { model.goBack() }.buttonStyle(CapsuleButton())
                        Button("I printed it, continue") { model.step = .confirm }.buttonStyle(CapsuleButton())
                    }
                }
            }
        }
    }

    private var confirm: some View {
        let bad2 = model.wrong(model.g2, model.okG2), bad5 = model.wrong(model.g5, model.okG5)
        return KitShell(symbol: "checkmark.seal.fill", tint: kitGreen, step: "Recovery kit · 5 of 5", title: "Check the paper",
                        subtitle: "Type groups 2 and 5 from the printed kit. This proves the print is whole and you can read it.") {
            VStack(alignment: .leading, spacing: 10) {
                GroupField(label: "Group 2", text: $model.g2, ok: model.okG2, bad: bad2, shown: model.sampleReveal)
                GroupField(label: "Group 5", text: $model.g5, ok: model.okG5, bad: bad5, shown: model.sampleReveal)
                if bad2 || bad5 {
                    Label("\(bad2 ? "Group 2" : "Group 5") does not match. Look at the paper again, or print the kit once more.", systemImage: "exclamationmark.triangle.fill")
                        .font(.system(size: 11)).foregroundStyle(.red).labelStyle(TopIconLabel())
                } else if model.okG2 && model.okG5 {
                    Text("Both match. Click the eye to see what you typed.").font(.system(size: 11)).foregroundStyle(.secondary)
                }
                if let n = model.note { Text(verbatim: n).font(.system(size: 11)).foregroundStyle(.red) }
            }
        } foot: {
            HStack(spacing: 10) {
                Button("Back") { model.goBack() }.buttonStyle(CapsuleButton())
                Button(model.working ? "Backing up…" : "Continue") { model.finishSetup() }
                    .buttonStyle(CapsuleButton(prominent: true)).opacity(model.okG2 && model.okG5 ? 1 : 0.4).disabled(!(model.okG2 && model.okG5) || model.working)
            }
        }
    }

    private var done: some View {
        KitShell(symbol: "checkmark.circle.fill", tint: kitGreen, step: "Recovery kit · done", title: model.doneLine,
                 subtitle: "Backups now run on their own. Keep the paper kit away from this device, and run a restore drill when it asks.") {
            EmptyView()
        } foot: {
            Button("Done") { model.finish("done") }.buttonStyle(CapsuleButton(prominent: true)).keyboardShortcut(.defaultAction)
        }
    }
}

// MARK: the live engine

@MainActor
final class LiveKitEngine: KitEngine {
    private var scorer: JSValueBox?
    final class JSValueBox { let fn: Any?; init(_ f: Any?) { fn = f } }

    func score(_ passphrase: String) -> Int { Strength.score(passphrase) ?? 0 }

    func makeState(passphrase: String) async throws -> RecoveryState {
        try await Task.detached(priority: .userInitiated) {
            let rounds = RecoveryKeys.calibratedRounds()
            return try RecoverySetup.create(passphrase: passphrase, score: { Strength.score($0) ?? 0 }, rounds: rounds)
        }.value
    }

    func pickPlace() -> BackupSettings.Place? {
        PanelGuard.check("an open panel")
        let p = NSOpenPanel()
        p.canChooseDirectories = true; p.canChooseFiles = false; p.canCreateDirectories = true; p.allowsMultipleSelection = false
        p.prompt = "Use this folder"; p.message = "Where should backups go? They are sealed, so any folder is safe, a cloud folder included."
        guard p.runModal() == .OK, let u = p.url else { return nil }
        let external = u.path.hasPrefix("/Volumes/")
        return .init(path: u.path, volumeUUID: external ? DiskPlace.volumeUUID(of: u.path) : nil,
                     name: external ? u.pathComponents.dropFirst(2).first : (u.path.contains("Mobile Documents") ? "iCloud Drive" : nil))
    }

    func suggestedDisk() -> BackupSettings.Place? {
        let vols = (try? FileManager.default.contentsOfDirectory(at: URL(fileURLWithPath: "/Volumes"), includingPropertiesForKeys: [.volumeIsInternalKey, .volumeIsLocalKey])) ?? []
        for v in vols {
            let r = try? v.resourceValues(forKeys: [.volumeIsInternalKey, .volumeIsLocalKey])
            if r?.volumeIsInternal == false, r?.volumeIsLocal == true, FileManager.default.isWritableFile(atPath: v.path) {
                return .init(path: v.path, volumeUUID: DiskPlace.volumeUUID(of: v.path), name: v.lastPathComponent)
            }
        }
        return nil
    }

    func printKit(_ data: KitPrintData) {
        // From memory: nothing is written by us. macOS's own "Save as PDF" stays the person's choice.
        let view = NSHostingView(rootView: PrintedKitPage(data: data, width: 595, height: 842))
        view.frame = NSRect(x: 0, y: 0, width: 595, height: 842)
        let info = NSPrintInfo.shared.copy() as! NSPrintInfo
        info.topMargin = 0; info.bottomMargin = 0; info.leftMargin = 0; info.rightMargin = 0
        info.horizontalPagination = .fit; info.verticalPagination = .fit
        PanelGuard.check("the print panel")
        let op = NSPrintOperation(view: view, printInfo: info)
        op.showsPrintPanel = true
        op.showsProgressPanel = false
        if let w = PanelHost.shown { op.runModal(for: w, delegate: nil, didRun: nil, contextInfo: nil) } else { op.run() }
    }

    func finish(state: RecoveryState, settings: BackupSettings) async throws -> String {
        let v = RecoveryEnv.vault()
        guard RecoveryEnv.recovery(v) == nil else { throw KeychainVault.Refused(description: "a recovery kit already exists; use hushporter recovery kit") }
        var st = state
        st.kitConfirmed = Date()
        try v.putAccount(VaultItems.recoveryAccount, try st.encoded())
        try RecoveryEnv.saveSettings(settings, v)
        v.audit("recovery kit set up")
        guard !settings.places.isEmpty else { return "Kit saved. No backup place yet" }
        guard RecoveryEnv.mayWrite else { return "Kit saved. The installed build makes the first backup" }
        let (report, rec) = try BackupJob.run(vault: v, recovery: st, settings: settings, record: RecoveryEnv.record(v), folders: RecoveryEnv.folders(settings), mode: .now, appVersion: appVersion)
        try RecoveryEnv.saveRecord(rec, v)
        return report.wroteAny ? "Backed up just now" : "Kit saved. " + (report.lines().first ?? "No backup was written")
    }
}

/// The kit setup and "show kit again", as panels run by the commands.
@MainActor
enum RecoveryKit {
    static func setup() {
        let v = RecoveryEnv.vault()
        guard RecoveryEnv.recovery(v) == nil else { fail("a recovery kit is already set up; hushporter recovery kit shows it again", code: 65) }
        let engine = LiveKitEngine()
        _ = PanelHost.run(width: 440) { finish in
            KitSetupView(model: KitSetupModel(engine: engine, kitPlace: "", passphrasePlace: "", finish: finish))
        }
    }

    /// Touch ID first, then the code step alone: hold to see, no copy, print again.
    static func showAgain() {
        let v = RecoveryEnv.vault()
        guard let st = RecoveryEnv.recovery(v), let secret = RecoveryCode.Secret(bytes: st.secret) else { fail("no recovery kit yet: hushporter recovery setup", code: 66) }
        guard RecoveryEnv.confirm(symbol: "doc.text.fill", title: "Show your recovery kit?", subtitle: "The code shows only while you hold the button.",
                                  rows: [("Vault ID", st.vaultID.display)], action: "Show with Touch ID", reason: "show your recovery kit") else { fail("cancelled", code: 77) }
        let s = RecoveryEnv.settings(v)
        let model = KitSetupModel(engine: LiveKitEngine(), step: .code, places: s?.places ?? [], kitPlace: s?.kitPlace ?? "", passphrasePlace: s?.passphrasePlace ?? "")
        model.reshow = true
        model.set(secret: secret, vaultID: st.vaultID)
        model.madeOn = DateFormatter.localizedString(from: st.created, dateStyle: .long, timeStyle: .none)
        _ = PanelHost.run(width: 440) { finish in KitSetupView(model: KitSetupModel.rebound(model, finish: finish)) }
    }
}

extension KitSetupModel {
    /// The same model with the panel's `finish` hooked in.
    static func rebound(_ m: KitSetupModel, finish: @escaping (String?) -> Void) -> KitSetupModel {
        let n = KitSetupModel(engine: m.engine, step: m.step, places: m.places, kitPlace: m.kitPlace, passphrasePlace: m.passphrasePlace, finish: finish)
        n.reshow = m.reshow; n.madeOn = m.madeOn
        if let s = m.secret, let id = m.vaultID { n.set(secret: s, vaultID: id) }
        return n
    }
}

// MARK: the printed kit

/// The kit on paper. Black on white with no tints, so a photocopy keeps every line. Sizes are points on the page.
struct PrintedKitPage: View {
    let data: KitPrintData
    var width: CGFloat = 595
    var height: CGFloat = 842

    /// Letter is 50 pt shorter than A4: the gaps close up a little so the footer still fits.
    private var tight: Bool { height < 800 }
    private var gap: CGFloat { tight ? 13 : 20 }
    private let ink = Color.black
    private let soft = Color(white: 0.28)
    private let hair = Color(white: 0.45)

    private func label(_ s: String) -> some View { Text(s.uppercased()).font(.system(size: 9.5, weight: .semibold)).tracking(0.8).foregroundStyle(soft) }
    private func mono(_ s: String, _ size: CGFloat = 11.5) -> some View { Text(verbatim: s).font(.system(size: size, weight: .medium, design: .monospaced)).foregroundStyle(ink) }
    private func place(_ s: String) -> String { s.isEmpty ? "Not written down" : s }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 12) {
                MarkWithDot(size: 34, ink: ink, dot: nil)
                VStack(alignment: .leading, spacing: 1) {
                    Text("Hushporter").font(.system(size: 19, weight: .semibold))
                    Text("Recovery kit").font(.system(size: 12)).foregroundStyle(soft)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 1) {
                    Text("Made \(data.madeOn)").font(.system(size: 11)).foregroundStyle(soft)
                    Text("Version 1").font(.system(size: 11)).foregroundStyle(soft)
                }
            }
            Rectangle().fill(ink).frame(height: 1.2).padding(.top, 14)
            Text("Keep this page on paper, away from the device it protects. Anyone who holds this page and your passphrase can open every backup. Without the page, nobody can: not you, and not Hushporter.")
                .font(.system(size: 12)).foregroundStyle(ink).lineSpacing(3).fixedSize(horizontal: false, vertical: true).padding(.top, 14)
            label("Recovery code").padding(.top, gap)
            VStack(spacing: 0) {
                CodeGrid(groups: data.groups, shown: true, font: 28, ink: ink, soft: soft, spacing: 22)
                    .padding(.vertical, tight ? 11 : 18).frame(maxWidth: .infinity)
            }
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(ink, lineWidth: 1.2))
            .padding(.top, 6)
            Text("The code never holds the letters I, L, O or U. A character that looks like one of them is the number 1 or 0. Dashes and spaces do not matter.")
                .font(.system(size: 10.5)).foregroundStyle(soft).lineSpacing(2).fixedSize(horizontal: false, vertical: true).padding(.top, 6)
            HStack(alignment: .top, spacing: 28) {
                VStack(alignment: .leading, spacing: 5) {
                    label("Vault ID")
                    mono(data.vaultID.display, 15)
                    Text("Backup file names end in -\(data.vaultID.short).hpbackup").font(.system(size: 10)).foregroundStyle(soft).fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: .leading, spacing: 5) {
                    label("Backups go to")
                    if data.backupPlaces.isEmpty { Text("Not chosen yet").font(.system(size: 12)).foregroundStyle(ink) }
                    ForEach(data.backupPlaces, id: \.self) { Text($0).font(.system(size: 12)).foregroundStyle(ink) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.top, tight ? 12 : 18)
            HStack(alignment: .top, spacing: 28) {
                VStack(alignment: .leading, spacing: 5) {
                    label("This kit is kept")
                    Text(place(data.kitPlace)).font(.system(size: 12)).foregroundStyle(ink)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: .leading, spacing: 5) {
                    label("Where my passphrase is kept")
                    Text(place(data.passphrasePlace)).font(.system(size: 12)).foregroundStyle(ink)
                    Text("The passphrase is not on this page.").font(.system(size: 10)).foregroundStyle(soft)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.top, gap)
            label("To restore").padding(.top, gap)
            VStack(alignment: .leading, spacing: 7) {
                step(1, "Install Hushporter on a device that supports restoring this backup.")
                step(2, "Open Terminal and run") { mono("hushporter restore FILE") }
                step(3, "Use a backup from a place above for FILE. Type the passphrase and the code when asked.")
            }
            .padding(.top, 7)
            VStack(alignment: .leading, spacing: 4) {
                Text("If this device is lost or stolen").font(.system(size: 12, weight: .semibold))
                Text("On macOS, use Find My to lock or erase it. On a device that supports restoring this backup, run").font(.system(size: 11.5)).foregroundStyle(ink)
                mono("hushporter incident FILE")
                Text("and follow the list. It puts the keys that cost money or reach the most first.").font(.system(size: 11.5)).foregroundStyle(ink)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(ink, lineWidth: 1))
            .padding(.top, gap)
            Spacer(minLength: 10)
            Rectangle().fill(hair).frame(height: 0.8)
            VStack(alignment: .leading, spacing: 3) {
                Text("Hushporter recovery kit · vault \(data.vaultID.display) · made \(data.madeOn)").font(.system(size: 9)).foregroundStyle(soft)
                if data.sample { Text("SAMPLE: made-up code and vault ID. This page opens nothing.").font(.system(size: 9, weight: .semibold)).foregroundStyle(ink) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 6)
        }
        .padding(.horizontal, 56).padding(.top, tight ? 38 : 50).padding(.bottom, tight ? 26 : 34)
        .frame(width: width, height: height, alignment: .topLeading)
        .background(Color.white)
        .environment(\.colorScheme, .light)
    }

    private func step(_ n: Int, _ text: String) -> some View { step(n, text) { EmptyView() } }
    private func step<Extra: View>(_ n: Int, _ text: String, @ViewBuilder extra: () -> Extra) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text("\(n)").font(.system(size: 11, weight: .semibold)).foregroundStyle(ink).frame(width: 18, height: 18).overlay(Circle().strokeBorder(ink, lineWidth: 1))
            Text(text).font(.system(size: 12)).foregroundStyle(ink).fixedSize(horizontal: false, vertical: true)
            extra()
            Spacer(minLength: 0)
        }
    }
}

// MARK: the mark with its dot

/// The menu bar mark at any size, with the coloured dot of option A. `dot` nil draws the mark alone, at full size. The mark never
/// changes size or place: the dot sits over its top-right corner, with a gap ring in the bar colour.
struct MarkWithDot: View {
    var size: CGFloat
    var ink: Color
    var dot: Color?
    var ring: Color = .clear
    var open = false
    var body: some View {
        Canvas { ctx, sz in
            let s = sz.width / 100
            let t = BrandMark.fit(CGRect(origin: .zero, size: sz))
            ctx.fill(Path(BrandMark.brackets(stroke: 9, in: t)), with: .color(ink))
            ctx.fill(Path(BrandMark.bar(open: open, in: t)), with: .color(ink))
            if let dot {
                let c = CGPoint(x: 87 * s, y: 13 * s)
                func disc(_ r: CGFloat) -> Path { Path(ellipseIn: CGRect(x: c.x - r * s, y: c.y - r * s, width: 2 * r * s, height: 2 * r * s)) }
                ctx.fill(disc(12 + 5), with: .color(ring))
                ctx.fill(disc(12), with: .color(dot))
            }
        }
        .frame(width: size, height: size)
    }
}

extension BrandMark {
    /// The menu bar image with the dot. Not a template (a template would tint the dot), so the mark is drawn in the menu bar's
    /// own text colour at draw time; the ring is cut out of the mark so it reads on any bar.
    static func menuBarImage(open: Bool, dot: BackupStatus.Dot, description: String) -> NSImage {
        guard dot != .none else { return menuBarImage(open: open, description: description) }
        let img = NSImage(size: NSSize(width: 18, height: 18), flipped: true) { r in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            let t = fit(r)
            ctx.setFillColor(NSColor.labelColor.cgColor)
            ctx.addPath(brackets(stroke: 9, in: t)); ctx.addPath(bar(open: open, in: t)); ctx.fillPath()
            let s = r.width / 100
            let c = CGPoint(x: 87 * s, y: 13 * s)
            ctx.setBlendMode(.clear)
            ctx.fillEllipse(in: CGRect(x: c.x - 17 * s, y: c.y - 17 * s, width: 34 * s, height: 34 * s))
            ctx.setBlendMode(.normal)
            ctx.setFillColor((dot == .red ? NSColor.systemRed : NSColor.systemOrange).cgColor)
            ctx.fillEllipse(in: CGRect(x: c.x - 12 * s, y: c.y - 12 * s, width: 24 * s, height: 24 * s))
            return true
        }
        img.isTemplate = false
        img.accessibilityDescription = description
        return img
    }
}

// MARK: Preferences, Backups card

/// Everything the card shows, as plain values built from the vault's settings, state and kit (or from made-up ones for a sample).
struct BackupCardInfo: Codable, Equatable {
    struct PlaceLine: Codable, Equatable {
        var path: String, name: String, kind: String
        var chip: String, tone: String, detail: String
        var symbol: String { kind == "external" ? "externaldrive.fill" : kind == "icloud" ? "icloud.fill" : "folder.fill" }
    }
    var state: String
    var summary: String
    var summaryBad: Bool
    var places: [PlaceLine]
    var onChange: Bool
    var drillDays: Int
    var drillLine: String
    var drillDue: Bool
    var kitMade: Bool
    var kitLine: String

    static func make(settings: BackupSettings?, record: BackupStateRecord?, recovery: RecoveryState?, status: BackupStatus, now: Date,
                     present: (BackupSettings.Place) -> Bool) -> BackupCardInfo {
        let rec = record ?? BackupStateRecord()
        let s = settings ?? BackupSettings()
        let ago = status.last.map { Age.phrase(from: $0, to: now) }
        let summary: String
        switch status.state {
        case "ok": summary = "Backed up \(ago ?? "just now"), to \(status.places) place\(status.places == 1 ? "" : "s"). Encrypted to your recovery kit."
        case "failing": summary = "Failing: \(status.detail ?? "see below")." + (ago.map { " Last good backup \($0)." } ?? "")
        case "waiting": summary = "Waiting for disk \(status.detail ?? "")." + (ago.map { " Last backup \($0)." } ?? "")
        case "late": summary = (ago.map { "Last backup \($0). " } ?? "") + "Backups run after a change and at least weekly."
        default: summary = recovery == nil ? "Off. Your keys exist only on this device, so losing or wiping the device loses them." : "Kit made, no backup place yet. Add a place so backups can run."
        }
        let lines: [PlaceLine] = s.places.map { p in
            let st = rec.places[p.path] ?? .init()
            let kind = p.path.hasPrefix("/Volumes/") ? "external" : p.path.contains("Mobile Documents") ? "icloud" : "folder"
            let here = present(p)
            var chip = "No backup yet", tone = "plain", detail = "Nothing written here yet."
            let provider = kind == "icloud" ? "iCloud" : "the folder's host"
            if let f = st.failure { chip = "Failing"; tone = "bad"; detail = "\(f.prefix(1).uppercased() + f.dropFirst()). Older backups here are untouched." }
            else if !here {
                let away = (st.absentSince ?? now)
                let long = now.timeIntervalSince(away) >= BackupSchedule.diskGrace
                chip = long ? "Away" : "Waiting for disk"; tone = long ? "bad" : "warn"
                detail = "Not connected since \(DateFormatter.localizedString(from: away, dateStyle: .medium, timeStyle: .none)). It becomes an error after 3 days."
            } else if let l = st.lastSuccess {
                chip = "Backed up \(Age.phrase(from: l, to: now))"; tone = "ok"
                detail = (st.files.isEmpty ? "" : "\(st.files.count) backup\(st.files.count == 1 ? "" : "s") kept. ") + (kind == "external" ? "The disk is matched by its ID, not its name." : "The files are sealed, so \(provider) cannot read them.")
            }
            return PlaceLine(path: p.path, name: p.label, kind: kind, chip: chip, tone: tone, detail: detail)
        }
        let drillAge = rec.lastDrill.map { Age.phrase(from: $0, to: now) }
        let drillTail = "It opens the newest backup with your passphrase and code, and restores nothing."
        let drillLine = status.drillDue
            ? (drillAge.map { "Due. Last drill \($0). " } ?? "Due. Never run. ") + drillTail
            : "Last drill \(drillAge ?? ""), \(rec.lastDrillPassed == false ? "failed" : "passed"). " + drillTail
        let kitLine = recovery.map { r in "Made \(DateFormatter.localizedString(from: r.created, dateStyle: .medium, timeStyle: .none).trimmingCharacters(in: CharacterSet(charactersIn: ". "))). Showing it again needs Touch ID, and the code shows only while you hold the button." }
            ?? "Not made yet. It holds the code that opens your backups, printed once."
        return BackupCardInfo(state: status.state, summary: summary, summaryBad: status.state == "failing", places: lines, onChange: s.cadence == .onChange,
                              drillDays: s.drillDays ?? 0, drillLine: drillLine, drillDue: status.drillDue, kitMade: recovery != nil, kitLine: kitLine)
    }
}

struct BackupPlaceRow: View {
    let line: BackupCardInfo.PlaceLine
    var remove: () -> Void = {}
    private var tint: Color { ["ok": .green, "warn": .orange, "bad": .red][line.tone] ?? .secondary }
    var body: some View {
        HStack(spacing: 12) {
            ZStack {
                Circle().fill(Color.primary.opacity(0.08)).frame(width: 30, height: 30)
                Image(systemName: line.symbol).font(.system(size: 13)).foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(line.name).font(.system(size: 13, weight: .medium))
                    Text(line.path).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.head)
                }
                Text(line.detail).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            Chip(text: line.chip, tint: tint)
            Button("Remove", action: remove).buttonStyle(.plain).font(.system(size: 11)).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 14).padding(.vertical, 9)
    }
}

/// The Backups card, in place of "Vault keys" in "Export and backup".
struct BackupsCard: View {
    let info: BackupCardInfo
    var setUp: () -> Void = {}
    var restore: () -> Void = {}
    var backUpNow: () -> Void = {}
    var addPlace: () -> Void = {}
    var removePlace: (String) -> Void = { _ in }
    var setCadence: (Bool) -> Void = { _ in }
    var setDrill: (Int) -> Void = { _ in }
    var drillNow: () -> Void = {}
    var showKit: () -> Void = {}

    var body: some View {
        let off = info.state == "off"
        Card {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Backups").font(.system(size: 13, weight: .medium))
                    Text(info.summary).font(.system(size: 11)).foregroundStyle(info.summaryBad ? Color.red : Color.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                if off && !info.kitMade { Pill(title: "Set up backups…", icon: "lock.doc", prominent: true, action: setUp) }
                else {
                    Pill(title: "Restore…", icon: "arrow.counterclockwise", action: restore)
                    Pill(title: "Back up now", icon: "externaldrive", prominent: true, action: backUpNow)
                }
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            if info.kitMade {
                ForEach(Array(info.places.enumerated()), id: \.element.path) { i, l in
                    Divider().padding(.leading, i == 0 ? 14 : 56)
                    BackupPlaceRow(line: l) { removePlace(l.path) }
                }
                Divider().padding(.leading, 14)
                PrefRow(title: "Places", line: "Two is best, and one of them should be an external disk.") {
                    if info.places.count < BackupSettings.maxPlaces { Pill(title: "Add a place…", icon: "plus", action: addPlace) }
                }
                Divider().padding(.leading, 14)
                PrefRow(title: "How often", line: "15 minutes after the vault changes, and at least once a week when it does not.") {
                    Segments(items: [(true, "On change"), (false, "Daily")], selected: info.onChange) { setCadence($0) }
                }
                Divider().padding(.leading, 14)
                PrefRow(title: "Keep", line: "The 14 newest, and the newest of each month for a year. Hushporter deletes only its own files.") {
                    Text("14 + 12 months").font(.system(size: 12, weight: .medium)).foregroundStyle(.secondary)
                }
                Divider().padding(.leading, 14)
                PrefRow(title: "Restore drill", line: info.drillLine) {
                    HStack(spacing: 8) {
                        Segments(items: [(0, "Off"), (30, "30 days"), (90, "90 days")], selected: info.drillDays) { setDrill($0) }
                        Pill(title: "Drill now", icon: "checkmark.shield", prominent: info.drillDue, action: drillNow)
                    }
                }
            }
            Divider().padding(.leading, 14)
            PrefRow(title: "Recovery kit", line: info.kitLine) {
                if info.kitMade { Pill(title: "Show kit…", icon: "doc.text", action: showKit) }
            }
        }
    }
}

// MARK: menu line and Overview rows

struct BackupMenuLine: View {
    let status: BackupStatus
    let now: Date
    var open: () -> Void = {}
    private var symbol: String {
        switch status.state { case "ok": "externaldrive.fill"; case "waiting": "clock.fill"; case "late": "exclamationmark.triangle.fill"; case "failing": "xmark.octagon.fill"; default: "externaldrive.badge.plus" }
    }
    private var tint: Color { status.state == "failing" ? .red : (status.state == "waiting" || status.state == "late") ? .orange : .secondary }
    var body: some View {
        Button(action: open) {
            HStack(spacing: 8) {
                Image(systemName: symbol).font(.system(size: 12)).foregroundStyle(tint).frame(width: 16)
                Text(status.line(now: now)).font(.system(size: 12, weight: status.state == "failing" ? .medium : .regular))
                    .foregroundStyle(status.state == "failing" ? Color.red : status.state == "ok" ? Color.secondary : Color.primary).lineLimit(1)
                Spacer(minLength: 4)
                Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold)).foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 10).padding(.vertical, 8)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.05)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

/// The finding rows on the Overview: off, failing, late, and a drill that is due. Worst first.
struct BackupFindings: View {
    let status: BackupStatus
    let now: Date
    var openBackups: () -> Void = {}
    var backUpNow: () -> Void = {}
    var drill: () -> Void = {}

    var body: some View {
        let ago = status.last.map { Age.phrase(from: $0, to: now) } ?? ""
        switch status.state {
        case "off":
            Banner(icon: "externaldrive.badge.plus", tint: .orange, text: "No backups yet. If this device is lost or wiped, your keys and rules are gone.", action: ("Set up", openBackups))
        case "failing":
            Banner(icon: "xmark.octagon.fill", tint: .red, text: "Backup failing: \(status.detail ?? "see Backups")." + (ago.isEmpty ? "" : " The last good backup was \(ago)."), action: ("Backups", openBackups))
        case "late":
            Banner(icon: "exclamationmark.triangle.fill", tint: .orange, text: "Last backup was \(ago.isEmpty ? "a long time ago" : ago). Backups run after a change and at least weekly.", action: ("Back up now", backUpNow))
        default: EmptyView()
        }
        if status.drillDue && status.state != "off" {
            Banner(icon: "checkmark.shield.fill", tint: .blue, text: "Restore drill due. It checks that your passphrase and kit still open a backup.", action: ("Run drill", drill))
        }
    }
}
