import AppKit
import SwiftUI
import VaultCore

/// S35: what the window may do with a value. Show and Copy need Touch ID in the row itself (TouchApproval, async, no
/// nested wait). After Touch ID the value is armed for 30 s and drawn only while the user holds the Hold to see
/// button (H6: a screenshot taken by an agent while it was merely "shown" would put it in the model). It lives only in
/// this process's memory and only in this window, and goes when the window closes, the vault locks or the Mac sleeps.
@MainActor
@Observable
final class ValueReveal {
    /// RT-13 (2): the value sits in mlocked pages, zeroed when it is hidden (Done, 30 s, lock, sleep, quit). The
    /// String drawn from it while held is made per frame and dropped.
    struct Shown { let name: String; let secret: LockedSecret; let until: Date; var value: String { secret.string() } }
    struct Copied { let name: String; let change: Int; let until: Date }

    static let showFor: TimeInterval = 30
    static let clearAfter: TimeInterval = 60
    static let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")

    var shown: Shown?
    var copied: Copied?
    private var hideTask: Task<Void, Never>?
    private var clearTask: Task<Void, Never>?

    func show(_ name: String, _ value: String) {
        shown?.secret.wipe()
        shown = Shown(name: name, secret: LockedSecret(value), until: Date().addingTimeInterval(Self.showFor))
        Audit.log(.init(kind: "show", key: name, outcome: "allowed", reason: "armed in the window for \(Int(Self.showFor)) s, drawn only while held"))
        hideTask?.cancel()
        hideTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(Self.showFor))
            guard !Task.isCancelled else { return }
            self?.hide()
        }
    }

    func hide() { shown?.secret.wipe(); shown = nil; hideTask?.cancel(); hideTask = nil }

    /// Concealed, so clipboard managers that follow nspasteboard.org skip it. Cleared after 60 s, but only if the
    /// clipboard still holds our item: something the user copied since is left alone.
    func copy(_ name: String, _ value: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.declareTypes([.string, Self.concealed], owner: nil)
        pb.setString(value, forType: .string)
        pb.setData(Data(), forType: Self.concealed)
        copied = Copied(name: name, change: pb.changeCount, until: Date().addingTimeInterval(Self.clearAfter))
        Audit.log(.init(kind: "copy", key: name, outcome: "allowed", reason: "clipboard, cleared after \(Int(Self.clearAfter)) s"))
        clearTask?.cancel()
        clearTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(Self.clearAfter))
            guard !Task.isCancelled else { return }
            self?.clearClipboard()
        }
    }

    func clearClipboard() {
        if let c = copied, NSPasteboard.general.changeCount == c.change { NSPasteboard.general.clearContents() }
        copied = nil
        clearTask?.cancel(); clearTask = nil
    }

    /// Lock, sleep, quit: nothing stays visible and our clipboard item goes.
    func dropAll() { hide(); clearClipboard() }
}

struct KeyValueRow: View {
    @Bindable var model: VaultModel
    let key: Status.Key

    enum Step: Equatable { case idle, approving(Action), editing, removing }
    enum Action: Equatable { case show, copy, save, remove }

    @State private var step: Step = .idle
    @State private var draft = ""
    @State private var reveal = false
    @State private var warning: String?
    @State private var note: String?
    @FocusState private var focused: Bool

    /// `snapshot --demo` only: a step and a fake value to draw, so the look can be reviewed without a vault.
    var demo: (step: Step, value: String?, copied: Bool)?
    /// `snapshot --demo` only: draw the armed value as if the button were held.
    var demoHolding = false
    @State private var holding = false

    private var r: ValueReveal { model.reveal }
    /// Armed: Touch ID passed, the value is in memory for 30 s. Drawn only while held.
    private var armedValue: String? { demo?.value ?? (r.shown?.name == key.name ? r.shown?.value : nil) }
    private var shownValue: String? { (holding || demoHolding) ? armedValue : nil }
    private var isCopied: Bool { demo?.copied ?? (r.copied?.name == key.name) }
    private var current: Step { demo?.step ?? step }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(L("Value")).font(.system(size: 11, weight: .semibold)).foregroundStyle(.secondary)
            switch current {
            case .editing, .approving(.save): editLine
            default: valueLine
            }
            footer
        }
        .onDisappear { if r.shown?.name == key.name { r.hide() }; if step == .editing { cancel() } }
    }

    var valueLine: some View {
        HStack(spacing: 8) {
            Group {
                if let v = shownValue {
                    Text(verbatim: v).textSelection(.disabled)
                } else {
                    Text(String(repeating: "•", count: 24)).foregroundStyle(.secondary)
                }
            }
            .font(.system(size: 13, design: .monospaced)).lineLimit(1).truncationMode(.middle)
            .padding(.horizontal, 10).frame(height: 30).frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.primary.opacity(0.05)))
            .accessibilityLabel(shownValue == nil ? "Value hidden" : "Value shown")
            if armedValue != nil {
                HoldPill(holding: $holding, forced: demoHolding)
                Pill(title: "Done", icon: "eye.slash") { holding = false; r.hide() }
            } else {
                Pill(title: L("Show"), icon: "eye") { begin(.show) }
            }
            Pill(title: L(isCopied ? "Copied" : "Copy"), icon: isCopied ? "checkmark" : "doc.on.doc") { begin(.copy) }
            Pill(title: L("Edit"), icon: "pencil") { r.hide(); draft = ""; warning = nil; note = nil; step = .editing }
            Pill(title: L("Remove"), icon: "trash") { r.hide(); step = .removing }
        }
    }

    var editLine: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                HStack {
                    Group {
                        // The snapshot renderer cannot draw AppKit fields: the demo draws what a typed value looks like.
                        if demo != nil { Text(String(repeating: "•", count: 30)).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading) }
                        else { RevealField(placeholder: "New value", text: $draft, reveal: reveal, label: "New value of \(key.name)") }
                    }
                    .textFieldStyle(.plain).font(.system(size: 13, design: .monospaced)).focused($focused)
                    .onSubmit(save).onChange(of: draft) { warning = nil; note = nil }
                    .disabled(current == .approving(.save))
                    Button { reveal.toggle() } label: { Image(systemName: reveal ? "eye.slash" : "eye").foregroundStyle(.secondary) }
                        .buttonStyle(.plain).help(reveal ? "Hide what you typed" : "Show what you typed")
                }
                .padding(.horizontal, 10).frame(height: 30)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.accentColor, lineWidth: 1.5))
                Pill(title: "Cancel", icon: "xmark") { cancel() }
                if current != .approving(.save) {
                    Pill(title: warning == nil && demo == nil ? "Save" : "Save anyway", icon: "touchid", prominent: true, action: save)
                }
            }
            if let note { Label(note, systemImage: "xmark.octagon.fill").font(.system(size: 11)).foregroundStyle(.red) }
            if let warning = warning ?? (demo != nil ? KeyShape.warning(name: key.name, value: String(repeating: "x", count: 20)) : nil) {
                Label(warning, systemImage: "exclamationmark.triangle.fill").font(.system(size: 11)).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onAppear { focused = true }
    }

    @ViewBuilder var footer: some View {
        switch current {
        case .approving(let a):
            HStack(alignment: .top, spacing: 10) {
                Group {
                    // The demo draws the glyph's look without starting Touch ID.
                    if demo != nil { TouchLook() } else { TouchApproval(reason: reason(a)) { _ in approved(a) } }
                }
                .frame(maxWidth: 360)
                Pill(title: "Cancel", icon: "xmark") { cancel() }
            }
        case .removing:
            HStack(spacing: 8) {
                Image(systemName: "trash.fill").foregroundStyle(.red)
                Text("Remove \(key.name)? Programs that use it will need it added again.").font(.system(size: 12))
                Spacer()
                Pill(title: "Cancel", icon: "xmark") { cancel() }
                Pill(title: "Remove with Touch ID", icon: "touchid", prominent: true, tint: .red) { step = .approving(.remove) }
            }
            .padding(10).background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.red.opacity(0.08)))
        case .editing:
            Text("The new value replaces the old one after Touch ID. The eye shows what you typed.").font(.system(size: 11)).foregroundStyle(.secondary)
        case .idle:
            if let note {
                Label(note, systemImage: "xmark.octagon.fill").font(.system(size: 11)).foregroundStyle(.red)
            } else if armedValue != nil {
                countdown("Hold to see it, only while you hold. Ready for", until: demo != nil ? Date().addingTimeInterval(24) : r.shown?.until ?? Date(),
                          tail: "Close the window or lock the Mac and it goes at once.")
            } else if isCopied {
                countdown("Copied as concealed, so clipboard managers skip it. The clipboard is cleared in",
                          until: demo != nil ? Date().addingTimeInterval(52) : r.copied?.until ?? Date(), tail: "Claude cannot read the clipboard.")
            } else {
                Text(L("Show and Copy ask for Touch ID. Shown here only, never in Claude, the terminal or a log."))
                    .font(.system(size: 11)).foregroundStyle(.secondary)
            }
        }
    }

    func countdown(_ head: String, until: Date, tail: String) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { t in
            Label("\(head) \(max(0, Int(until.timeIntervalSince(t.date).rounded(.up)))) s. \(tail)", systemImage: "timer")
                .font(.system(size: 11)).foregroundStyle(.secondary)
        }
    }

    func reason(_ a: Action) -> String {
        switch a {
        case .show: return "show \(key.name) in this window"
        case .copy: return "copy \(key.name) to the clipboard for 60 seconds"
        case .save: return "save a new value for \(key.name)"
        case .remove: return "remove \(key.name) from your vault"
        }
    }

    func begin(_ a: Action) {
        guard key.stored else { model.add(key.name); return }
        note = nil
        step = .approving(a)
    }

    func cancel() { step = .idle; draft = ""; warning = nil; note = nil; reveal = false }

    func save() {
        guard !draft.isEmpty else { note = "Type or paste the new value first."; return }
        // The same checks as `add`: too short is refused, a shape that does not fit its name warns once.
        guard key.name == MacPassword.account || !KeyShape.tooShort(draft) else {
            note = "Too short: keys are at least \(KeyShape.minLength) characters."; return
        }
        if warning == nil, let w = KeyShape.warning(name: key.name, value: draft) { warning = w; return }
        step = .approving(.save)
    }

    func approved(_ a: Action) {
        switch a {
        case .show, .copy:
            let name = key.name
            step = .idle
            // A Bitwarden-linked key runs `bw`, which can take seconds: off the main thread, back with the value.
            let policy = Store.policy()
            DispatchQueue.global(qos: .userInitiated).async {
                let v = Sources.value(name, policy: policy)
                DispatchQueue.main.async {
                    MainActor.assumeIsolated {
                        guard let v else { note = "\(name) has no value stored."; return }
                        if a == .show { model.reveal.show(name, v) } else { model.reveal.copy(name, v) }
                    }
                }
            }
        case .save:
            do {
                try Store.put(key.name, draft)
                _ = try recordStored(key.name, replacing: key.stored, via: "window")
                cancel()
                model.refresh()
            } catch {
                note = "Could not save: \(error)"
                step = .editing
            }
        case .remove:
            removeKey(key.name, via: "the window")
            step = .idle
            model.selectedKey = nil
            model.refresh()
        }
    }
}

/// What TouchApproval looks like before a touch, for `snapshot --demo` only.
struct TouchLook: View {
    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: "touchid").font(.system(size: 30)).foregroundStyle(.pink).frame(width: 44, height: 44)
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
}

/// H6: press and hold to see. The value is drawn only while the pointer is down on this button.
private struct HoldPill: View {
    @Binding var holding: Bool
    var forced = false
    var body: some View {
        let on = holding || forced
        Label(on ? "Release to hide" : "Hold to see", systemImage: on ? "eye.fill" : "eye")
            .font(.system(size: 12, weight: .medium))
            .padding(.horizontal, 12).frame(height: 30)
            .background(Capsule().fill(on ? Color.accentColor.opacity(0.18) : Color.primary.opacity(0.06)))
            .contentShape(Capsule())
            .gesture(DragGesture(minimumDistance: 0).onChanged { _ in holding = true }.onEnded { _ in holding = false })
            .accessibilityAddTraits(.isButton)
            .help("Hold to see the value; it hides when you let go")
    }
}
