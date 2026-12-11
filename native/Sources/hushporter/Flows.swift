import SwiftUI
import VaultCore

/// A panel whose prominent action asks for Touch ID before it counts. Claude cannot press it for you: computer use can
/// click a button, it cannot give a fingerprint or your Mac password.
struct ApprovalShell<Card: View>: View {
    let symbol: String
    let tint: [Color]
    let title: String
    let subtitle: String
    /// An "Always for X" tick box, off by default: a program that can print its input (grep, cat) should not keep a key
    /// on one tap; nil for approvals that hold only once.
    var always: String? = nil
    var destructive = false
    /// A picture for `hushporter snapshot` or the a11y dump: a still Touch ID box, so no evaluation can start.
    var sample = false
    let reason: String
    let finish: (String?) -> Void
    @ViewBuilder var card: Card
    @State private var remember = false

    var body: some View {
        VStack(spacing: 0) {
            IconTile(symbol: symbol, colors: tint).padding(.top, 26)
            Text(verbatim: Display.safe(title)).font(.system(size: 15, weight: .semibold)).multilineTextAlignment(.center)
                .padding(.top, 16).padding(.horizontal, 28)
            Text(verbatim: Display.safe(subtitle)).font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.horizontal, 28)
            card.padding(.horizontal, 20).padding(.top, 18)
            if let always {
                Toggle(always, isOn: $remember).toggleStyle(.checkbox).font(.system(size: 12))
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 22).padding(.top, 12)
            }
            Group {
                if sample { TouchBox(label: "Touch ID to approve") }
                else { TouchApproval(reason: reason, destructive: destructive) { _ in finish(always == nil ? "ok" : (remember ? "always" : "once")) } }
            }
            .padding(.horizontal, 20).padding(.top, 14)
            Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                .padding(.horizontal, 20).padding(.top, 10).padding(.bottom, 20)
        }
    }
}

private let blue: [Color] = [Color(red: 0.36, green: 0.52, blue: 1.0), Color(red: 0.20, green: 0.33, blue: 0.86)]
private let violet: [Color] = [Color(red: 0.62, green: 0.45, blue: 1.0), Color(red: 0.42, green: 0.27, blue: 0.86)]
private let red: [Color] = [Color(red: 1.0, green: 0.42, blue: 0.40), Color(red: 0.84, green: 0.20, blue: 0.20)]
private let green: [Color] = [Color(red: 0.30, green: 0.78, blue: 0.55), Color(red: 0.12, green: 0.58, blue: 0.40)]

private func mono(_ s: String) -> some View {
    Text(verbatim: Display.safe(s)).font(.system(size: 12, design: .monospaced)).fixedSize(horizontal: false, vertical: true).lineLimit(5)
}

private func programName(_ p: String) -> String { (p as NSString).lastPathComponent }

@MainActor
enum UnlockFlow {
    static func present(reason command: String, keys: [String], program: String, claudeRan: String?) -> Bool {
        let hours = Store.policy().settings.unlockHours
        let span = hours == hours.rounded() ? "\(Int(hours)) hours" : String(format: "%.1f hours", hours)
        return PanelHost.run(width: 400) { finish in
            view(span: span, command: command, keys: keys, program: program, claudeRan: claudeRan, finish: finish)
        } != nil
    }

    /// The panel itself, so `snapshot --audit` draws the very same view.
    static func view(span: String, command: String, keys: [String], program: String, claudeRan: String?, sample: Bool = false,
                     finish: @escaping (String?) -> Void) -> some View {
        ApprovalShell(symbol: "lock.open.fill", tint: blue, title: "Unlock your vault for Claude?",
                      subtitle: "Unlocks for \(span), or until your Mac locks or sleeps. Claude uses keys by name and never sees their values.",
                      sample: sample, reason: "unlock your vault for \(span)", finish: finish) {
            DetailCard {
                DetailRow(label: "For") { mono(command) }
                Divider().padding(.leading, 14)
                DetailRow(label: "Keys") { Text(verbatim: keys.joined(separator: ", ")).font(.system(size: 12, weight: .medium, design: .monospaced)) }
                Divider().padding(.leading, 14)
                DetailRow(label: "Program") { mono(program) }
                if let claudeRan, claudeRan != command {
                    Divider().padding(.leading, 14)
                    DetailRow(label: "Claude ran") { mono(claudeRan) }
                }
            }
        }
    }
}

@MainActor
enum ApproveFlow {
    enum Answer { case cancelled, once, always }

    static func present(keys: [String], program: String, command: String, claudeRan: String?, policy: Policy, changed: String? = nil, agentSays: String? = nil) -> Answer {
        let alwaysOK = keys.allSatisfy { policy.keys[$0]?.mode == .automatic }
        let answer = PanelHost.run(width: 420) { finish in
            view(keys: keys, program: program, command: command, claudeRan: claudeRan, alwaysOK: alwaysOK, changed: changed, agentSays: agentSays, finish: finish)
        }
        // The panel says "ok" when it has no tick box (a key that asks every time): that touch approves once.
        switch RunAnswer(panel: answer) {
        case .always: return .always
        case .once: return .once
        case .cancelled: return .cancelled
        }
    }

    /// The panel itself, so `snapshot --audit` draws the very same view.
    static func view(keys: [String], program: String, command: String, claudeRan: String?, alwaysOK: Bool, changed: String?, agentSays: String?,
                     sample: Bool = false, finish: @escaping (String?) -> Void) -> some View {
        let name = programName(program)
        let keyList = keys.joined(separator: ", ")
        return ApprovalShell(symbol: "key.horizontal.fill", tint: violet, title: "Give \(keyList) to \(name)?",
                      subtitle: changed != nil ? "\(name) is not the file you approved. Allow only if you updated it yourself."
                              : alwaysOK ? "The key goes into the program, never to Claude."
                                         : "This key asks every time. It goes into the program, never to Claude.",
            always: alwaysOK ? "Always allow for \(name)" : nil,
            sample: sample, reason: "give \(keyList) to \(name)", finish: finish) {
            DetailCard {
                DetailRow(label: "Command") { mono(command) }
                Divider().padding(.leading, 14)
                DetailRow(label: "Program") {
                    HStack(spacing: 5) {
                        Image(systemName: changed == nil ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(changed == nil ? .green : .orange)
                        mono(program)
                    }
                }
                if let changed {
                    Divider().padding(.leading, 14)
                    DetailRow(label: "Changed") { mono(changed) }
                }
                if let claudeRan, claudeRan != command {
                    Divider().padding(.leading, 14)
                    DetailRow(label: "Claude ran") { mono(claudeRan) }
                }
                if let agentSays {
                    Divider().padding(.leading, 14)
                    DetailRow(label: "Agent says") { mono(agentSays) }
                }
            }
        }
    }
}

/// Add or replace a key: pasted into a secure field, then Touch ID in the same panel saves it.
struct AddKeyView: View {
    let name: String
    let replacing: Bool
    let finish: (String?) -> Void
    @State private var value = ""
    @State private var askEveryTime = false
    @State private var confirming = false
    @State private var note: String?
    @State private var warning: String?
    @FocusState private var focused: Bool

    /// S17: what the agent said when it asked for this key, shown under the title.
    var agentSays: String?

    /// `warning` preset is for `snapshot --demo` only.
    init(name: String, replacing: Bool, agentSays: String? = nil, warning: String? = nil, finish: @escaping (String?) -> Void) {
        self.name = name; self.replacing = replacing; self.agentSays = agentSays; self.finish = finish; _warning = State(initialValue: warning)
    }

    var body: some View {
        VStack(spacing: 0) {
            IconTile(symbol: "plus.rectangle.on.rectangle", colors: green).padding(.top, 26)
            Text(replacing ? "Replace \(name)?" : "Add \(name) to your vault").font(.system(size: 15, weight: .semibold))
                .multilineTextAlignment(.center).padding(.top, 16).padding(.horizontal, 28)
            Text("Paste the value. It is stored in your keychain, readable only by Hushporter, and Claude only ever sees the name.")
                .font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.horizontal, 28)
            if let agentSays {
                Text(verbatim: "Agent says: " + Display.safe(agentSays)).font(.system(size: 12)).multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true).padding(.top, 8).padding(.horizontal, 28)
            }
            SecureField("Value", text: $value).focused($focused).field(focused: focused).onSubmit(next)
                .disabled(confirming).onChange(of: value) { warning = nil }
                .padding(.horizontal, 20).padding(.top, 18)
                .accessibilityLabel("Value of \(name)")
            Toggle(isOn: $askEveryTime) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("Ask every time").font(.system(size: 12, weight: .medium))
                    Text("For keys that spend money, delete data or deploy").font(.system(size: 11)).foregroundStyle(.secondary)
                }
            }
            .toggleStyle(.switch).controlSize(.small).padding(.horizontal, 22).padding(.top, 14)
            if let note { Text(note).font(.system(size: 11)).foregroundStyle(.red).padding(.top, 8) }
            if let warning {
                Label(warning, systemImage: "exclamationmark.triangle.fill").font(.system(size: 11)).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true).padding(.horizontal, 22).padding(.top, 10)
            }
            if confirming {
                TouchApproval(reason: "save \(name) in your vault") { _ in finish((askEveryTime ? "ask\n" : "auto\n") + value) }
                    .padding(.horizontal, 20).padding(.top, 14)
                Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                    .padding(.horizontal, 20).padding(.top, 10).padding(.bottom, 20)
            } else {
                HStack(spacing: 10) {
                    Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                    Button(warning == nil ? "Save" : "Save anyway", action: next).buttonStyle(CapsuleButton(prominent: true)).keyboardShortcut(.defaultAction)
                }
                .padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 20)
            }
        }
        .onAppear { focused = true }
    }

    private func next() {
        guard !value.isEmpty else { note = "Paste a value first."; return }
        // M8: a short value is not a key, and scrubbing it would hit ordinary text. The Mac password may be short.
        guard name == MacPassword.account || !KeyShape.tooShort(value) else {
            note = "Too short: keys are at least \(KeyShape.minLength) characters."; return
        }
        note = nil
        // S36: one warning, then a second Save goes ahead. Editing the value clears it.
        if warning == nil, let w = KeyShape.warning(name: name, value: value) { warning = w; return }
        // L5: the Mac and Bitwarden passwords are never scrubbed (that would answer guesses), so they need no warning.
        if warning == nil, ![MacPassword.account, Sources.bitwardenMaster].contains(name),
           KeyShape.guessable(value, score: value.count < 16 ? nil : Strength.score(value)) {
            warning = KeyShape.guessableWarning; return
        }
        confirming = true
    }
}

/// A yes or no that needs Touch ID for yes: migrations and deletions.
@MainActor
enum ConfirmFlow {
    static func present(symbol: String, title: String, subtitle: String, rows: [(String, String)], action: String, reason: String,
                        destructive: Bool = false, operationDetails: String? = nil) -> Bool {
        #if DEBUG
        // Unattended tests in a throwaway VM (N4) only; compiled out of the installed build.
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_CONFIRM"] == "yes" { return true }
        // Samples: render the panel in light and dark to DIR instead of showing it, and answer no.
        if let dir = ProcessInfo.processInfo.environment["HUSHPORTER_SNAPSHOT_CONFIRM"] {
            for dark in [false, true] {
                Snapshot.writeHosted(view(symbol: symbol, title: title, subtitle: subtitle, rows: rows, reason: reason, destructive: destructive, operationDetails: operationDetails, sample: true, finish: { _ in })
                    .frame(width: 400).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                                     dark: dark, to: "\(dir)/confirm-\(dark ? "dark" : "light").png")
            }
            return false
        }
        #endif
        return PanelHost.run(width: 400) { finish in
            view(symbol: symbol, title: title, subtitle: subtitle, rows: rows, reason: reason, destructive: destructive, operationDetails: operationDetails, finish: finish)
        } != nil
    }

    static func view(symbol: String, title: String, subtitle: String, rows: [(String, String)], reason: String,
                     destructive: Bool = false, operationDetails: String? = nil, sample: Bool = false, finish: @escaping (String?) -> Void) -> some View {
        ApprovalShell(symbol: symbol, tint: destructive ? red : blue, title: title, subtitle: subtitle,
            destructive: destructive, sample: sample, reason: reason, finish: finish) {
            DetailCard {
                ForEach(Array(rows.enumerated()), id: \.offset) { i, r in
                    if i > 0 { Divider().padding(.leading, 14) }
                    DetailRow(label: r.0) { mono(r.1) }
                }
                if let operationDetails { OperationDetails(text: operationDetails) }
            }
        }
    }
}

private struct OperationDetails: View {
    let text: String
    @State private var showing = false
    var body: some View {
        Button("Review exact requests") { showing = true }.padding(8).popover(isPresented: $showing) {
            ScrollView { Text(verbatim:text).font(.system(size:12,design:.monospaced)).frame(maxWidth:.infinity,alignment:.leading).padding() }
                .frame(width:520,height:360)
        }
    }
}
