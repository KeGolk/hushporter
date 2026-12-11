import SwiftUI
import VaultCore

// M14: the Get Started card (spec m14, sections 3 to 5 and 8). The look is the one Ivan approved on the m14-sample
// branch. Everything is drawn from one plain value, `SetupState`, and every button calls a closure in `SetupActions`:
// the live window fills both from `SetupModel`, the snapshot fills them with made-up data and no-ops. Built from the
// shared parts in Theme.swift (DetailCard, CapsuleButton, BrandTile) and HealthUI.swift (Segments).

/// What the card draws.
struct SetupState {
    enum Call {
        case idle
        case waiting
        /// The first allowed use arrived: who used which key, with which host (nil when the key has none).
        case done(agent: String, host: String?)
    }

    var marks: [SetupStep: SetupMark] = [:]
    /// The short line at the right of a finished row.
    var doneLines: [SetupStep: String] = [:]
    /// What VoiceOver says for a finished row when the shown line is shortened (the connected agents).
    var spokenDoneLines: [SetupStep: String] = [:]
    var expanded: SetupStep?
    /// A line under an open step when its action failed.
    var failures: [SetupStep: String] = [:]
    var busy: Set<SetupStep> = []
    /// The step that just finished: its check mark bounces once.
    var justDone: SetupStep?
    /// This Mac has no Touch ID: the step says it approves with the Mac password.
    var passwordOnly = false

    var found: [SetupFileRow] = []
    var searching = false
    /// A search ran and found nothing.
    var searchedEmpty = false
    /// After a move: "Moved 12 keys. The files are unchanged."
    var movedLine: String?
    var canTrash = false
    var trashedLine: String?

    var agents: [SetupAgentFact] = []
    /// A hand snippet the person asked to see (the agent's name).
    var snippetFor: String?
    var call: Call = .idle
    var promptKey = "GITHUB_TOKEN"
    var prompt = ""
    var promptCopied = false
    var testLine: String?
    var lockHours = 8.0
    /// Set once every required step is done or skipped: the one-row end state.
    var endLine: String?
    var showsTile = true
    var showsFooter = true

    func mark(_ s: SetupStep) -> SetupMark { marks[s] ?? .open }
    var doneCount: Int { SetupStep.allCases.filter { mark($0) == .done }.count }
    /// The first step still open.
    var current: SetupStep? { SetupStep.allCases.first { mark($0) == .open } }
    var callIsDone: Bool { if case .done = call { return true }; return false }
    var callIsWaiting: Bool { if case .waiting = call { return true }; return false }
    var willAddCount: Int { agents.filter { $0.kind == .willAdd }.count }
    var modOff: Bool { agents.contains { $0.kind == .modOff } }

    /// The part of the state that comes from facts alone: marks, the done lines, the agents, the finished call and the end
    /// row. The live model and the snapshot both start here, so the sample cannot draw what the app would not.
    static func make(facts f: SetupFacts, hours: Double, now: Date) -> SetupState {
        var s = SetupState()
        let r = SetupGuide.evaluate(f)
        s.marks = r.marks
        for step in SetupStep.allCases where r.mark(step) == .done {
            s.doneLines[step] = SetupCopy.doneLine(step, facts: f, hours: hours, now: now)
        }
        s.spokenDoneLines[.agents] = SetupCopy.connectedSpoken(f.agents.filter { $0.kind == .connected }.map(\.name))
        s.agents = f.agents
        s.lockHours = hours
        if r.mark(.call) == .done, let c = f.record.firstCall {
            s.promptKey = c.key
            s.call = .done(agent: SetupGuide.agentName(program: c.program) ?? L("An agent"), host: c.host)
        }
        if r.ended { s.endLine = SetupCopy.endLine(f.record) }
        s.expanded = r.current
        return s
    }

    func rowLabel(_ s: SetupStep) -> String {
        SetupCopy.rowLabel(s, mark: mark(s), isCurrent: current == s, doneLine: spokenDoneLines[s] ?? doneLines[s])
    }
    var progressLabel: String { SetupCopy.progressSpoken(doneCount) }
}

/// What the buttons do. The snapshot leaves them all empty.
struct SetupActions {
    var expand: (SetupStep) -> Void = { _ in }
    var collapse: () -> Void = {}
    var skip: (SetupStep) -> Void = { _ in }
    var hideForNow: () -> Void = {}
    var dontShowAgain: () -> Void = {}
    var finish: () -> Void = {}
    var checkTouchID: () -> Void = {}
    var findKeys: () -> Void = {}
    var pickFolder: () -> Void = {}
    var toggleFile: (String) -> Void = { _ in }
    var moveKeys: () -> Void = {}
    var trashFiles: () -> Void = {}
    var addKey: () -> Void = {}
    var connectAgents: () -> Void = {}
    var enableMod: () -> Void = {}
    var showSnippet: (String?) -> Void = { _ in }
    var copySnippet: (String) -> Void = { _ in }
    var copyPrompt: () -> Void = {}
    var testFromHere: () -> Void = {}
    var openActivity: () -> Void = {}
    var backup: () -> Void = {}
    var pickHours: (Double) -> Void = { _ in }
    var keepHours: () -> Void = {}
    var importPasswords: () -> Void = {}
    var openHealth: () -> Void = {}
}

struct SetupCardView: View {
    let state: SetupState
    var actions = SetupActions()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        DetailCard {
            if let end = state.endLine {
                endRow(end)
            } else {
                header
                Divider()
                VStack(spacing: 0) { ForEach(SetupStep.allCases) { row($0) } }.padding(.vertical, 4)
                if state.showsFooter {
                    Divider()
                    footer
                }
            }
        }
        .animation(reduceMotion ? nil : .snappy(duration: 0.25), value: state.expanded)
        .accessibilityElement(children: .contain)
    }

    // MARK: header and end state

    var header: some View {
        HStack(spacing: 12) {
            if state.showsTile { BrandTile(size: 36, corner: 0.25, shadow: false) }
            VStack(alignment: .leading, spacing: 2) {
                Text(L(SetupCopy.header)).font(.system(size: 15, weight: .semibold)).accessibilityAddTraits(.isHeader)
                Text(L(SetupCopy.subhead)).font(.system(size: 12)).foregroundStyle(.secondary)
                    .lineLimit(2).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 12)
            HStack(spacing: 8) {
                Text(SetupCopy.progress(state.doneCount)).font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary).fixedSize()
                SetupProgressBar(state: state)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(state.progressLabel)
            Menu {
                Button(L("Hide for now")) { actions.hideForNow() }
                Button(L("Don't show again")) { actions.dontShowAgain() }
            } label: {
                Image(systemName: "ellipsis.circle").font(.system(size: 16)).foregroundStyle(.secondary).frame(width: 24, height: 24).contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .accessibilityLabel(L("Setup options"))
        }
        .padding(16)
    }

    func endRow(_ line: String) -> some View {
        HStack(spacing: 12) {
            if state.showsTile { BrandTile(size: 36, corner: 0.25, shadow: false) }
            VStack(alignment: .leading, spacing: 2) {
                Text(L("You're set.")).font(.system(size: 15, weight: .semibold)).accessibilityAddTraits(.isHeader)
                Text(line).font(.system(size: 12)).foregroundStyle(.secondary)
            }
            Spacer(minLength: 12)
            Button { actions.finish() } label: { Text(L("Done")).frame(width: 84) }.buttonStyle(CapsuleButton()).fixedSize()
                .keyboardShortcut(.defaultAction)
        }
        .padding(16)
    }

    var footer: some View {
        HStack(spacing: 6) {
            Text(L("Also:")).foregroundStyle(.secondary)
            Button(L("Import passwords from another app")) { actions.importPasswords() }.buttonStyle(.plain).foregroundStyle(Color.accentColor)
            Text("·").foregroundStyle(.secondary).accessibilityHidden(true)
            Button(L("Check your logins' health")) { actions.openHealth() }.buttonStyle(.plain).foregroundStyle(Color.accentColor)
            Spacer()
        }
        .font(.system(size: 12)).padding(.horizontal, 16).padding(.vertical, 12)
    }

    // MARK: rows

    @ViewBuilder func row(_ s: SetupStep) -> some View {
        if state.expanded == s { expanded(s) } else { collapsed(s) }
    }

    func collapsed(_ s: SetupStep) -> some View {
        let m = state.mark(s)
        return Button { actions.expand(s) } label: {
            HStack(spacing: 12) {
                glyph(s)
                Text(L(s.titleKey)).font(.system(size: 13, weight: m == .done ? .regular : .medium))
                    .foregroundStyle(m == .done ? Color.secondary : Color.primary).lineLimit(1).layoutPriority(1)
                Spacer(minLength: 12)
                if m == .done, let l = state.doneLines[s] { Text(verbatim: l).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail) }
                if m == .skipped { Text(L("Skipped")).font(.system(size: 11)).foregroundStyle(.secondary) }
                Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
            }
            .padding(.horizontal, 16).frame(height: 40).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(state.rowLabel(s))
        .accessibilityAddTraits(.isButton)
    }

    func expanded(_ s: SetupStep) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Button { actions.collapse() } label: {
                HStack(spacing: 12) {
                    glyph(s)
                    Text(L(s.titleKey)).font(.system(size: 13, weight: .semibold))
                    Spacer(minLength: 12)
                    Image(systemName: "chevron.down").font(.system(size: 10, weight: .semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
                }
                .frame(height: 32).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(state.rowLabel(s))
            .accessibilityAddTraits(.isButton)

            VStack(alignment: .leading, spacing: 10) {
                Text(L(stepLine(s))).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if let f = state.failures[s] { Text(verbatim: f).font(.system(size: 12, weight: .medium)).foregroundStyle(Color.orange).fixedSize(horizontal: false, vertical: true) }
                content(s)
                buttons(s)
            }
            .padding(.leading, 32).padding(.bottom, 4)
        }
        .padding(.horizontal, 8).padding(.top, 4).padding(.bottom, 8)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.accentColor.opacity(0.06)))
        .padding(.horizontal, 8).padding(.vertical, 2)
        .onExitCommand { actions.collapse() }
    }

    func stepLine(_ s: SetupStep) -> String { s == .touchID && state.passwordOnly ? "This Mac approves with your Mac password" : s.lineKey }

    /// 20 pt: done check, current number in an accent disc, open number in a ring, skipped minus.
    @ViewBuilder func glyph(_ s: SetupStep) -> some View {
        switch state.mark(s) {
        case .done:
            DoneCheck(bounce: state.justDone == s && !reduceMotion).accessibilityHidden(true)
        case .skipped:
            Image(systemName: "minus.circle").font(.system(size: 20, weight: .light)).foregroundStyle(.tertiary).frame(width: 20, height: 20).accessibilityHidden(true)
        case .open:
            if state.current == s {
                Circle().fill(Color.accentColor).frame(width: 20, height: 20)
                    .overlay(Text(verbatim: "\(s.rawValue)").font(.system(size: 11, weight: .bold)).foregroundStyle(.white)).accessibilityHidden(true)
            } else {
                Circle().strokeBorder(.tertiary, lineWidth: 1.5).frame(width: 20, height: 20)
                    .overlay(Text(verbatim: "\(s.rawValue)").font(.system(size: 11)).foregroundStyle(.secondary)).accessibilityHidden(true)
            }
        }
    }

    // MARK: what each open step shows

    @ViewBuilder func content(_ s: SetupStep) -> some View {
        switch s {
        case .touchID, .backup: EmptyView()
        case .keys: keysContent
        case .agents: agentsContent
        case .call: callContent
        case .locks:
            HStack(spacing: 14) {
                Segments(items: [1.0, 2, 4, 8, 12].map { ($0, L("%1$@ h", "\(Int($0))")) }, selected: state.lockHours) { actions.pickHours($0) }
                    .accessibilityElement(children: .contain).accessibilityLabel(L("Stay unlocked for"))
                Button(L("Keep %1$@ h", "\(Int(state.lockHours))")) { actions.keepHours() }.buttonStyle(.plain)
                    .font(.system(size: 12, weight: .medium)).foregroundStyle(Color.accentColor)
            }
        }
    }

    @ViewBuilder var keysContent: some View {
        if let line = state.movedLine {
            Text(verbatim: line).font(.system(size: 12, weight: .medium)).foregroundStyle(Color.green)
            if let t = state.trashedLine { Text(verbatim: t).font(.system(size: 12)).foregroundStyle(.secondary) }
        } else if state.searching {
            HStack(spacing: 8) { ProgressView().controlSize(.small).accessibilityLabel(L("Looking…")); Text(L("Looking…")).font(.system(size: 12)) }
        } else if !state.found.isEmpty {
            foundList
        } else if state.searchedEmpty {
            Text(L("No keys found in plain files. Pick a folder to look in.")).font(.system(size: 12))
        }
    }

    var foundList: some View {
        VStack(spacing: 0) {
            ForEach(Array(state.found.enumerated()), id: \.element.id) { i, f in
                if i > 0 { Divider() }
                Button { actions.toggleFile(f.display) } label: {
                    HStack(spacing: 10) {
                        checkbox(f.checked)
                        Text(verbatim: f.display).font(.system(size: 12, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 12)
                        Text(verbatim: SetupCopy.fileDetail(f)).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1).fixedSize()
                    }
                    .frame(height: 28).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("\(f.display), \(SetupCopy.fileDetail(f))")
                .accessibilityValue(f.checked ? L("selected") : L("not selected"))
                .accessibilityAddTraits(.isButton)
            }
        }
        .padding(.horizontal, 10)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.primary.opacity(0.05)))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.primary.opacity(0.07)))
    }

    /// Drawn by hand: ImageRenderer (snapshots) cannot draw a Toggle, and it looks the same live.
    func checkbox(_ on: Bool) -> some View {
        RoundedRectangle(cornerRadius: 4, style: .continuous)
            .fill(on ? Color.accentColor : Color.clear)
            .overlay(RoundedRectangle(cornerRadius: 4, style: .continuous).strokeBorder(on ? Color.clear : Color.primary.opacity(0.35), lineWidth: 1.2))
            .overlay(Image(systemName: "checkmark").font(.system(size: 9, weight: .bold)).foregroundStyle(.white).opacity(on ? 1 : 0))
            .frame(width: 16, height: 16).accessibilityHidden(true)
    }

    @ViewBuilder var agentsContent: some View {
        if state.agents.isEmpty {
            Text(L("No agents found on this device. Install one, then come back here.")).font(.system(size: 12))
        } else {
            ChipFlow(spacing: 6) { ForEach(state.agents) { chip($0) } }
            if let name = state.snippetFor, let a = state.agents.first(where: { $0.name == name }), let snippet = a.snippet {
                VStack(alignment: .leading, spacing: 6) {
                    Text(L("Add this to %1$@'s settings:", a.name)).font(.system(size: 12)).foregroundStyle(.secondary)
                    Text(verbatim: snippet).font(.system(size: 11, design: .monospaced)).fixedSize(horizontal: false, vertical: true)
                        .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.primary.opacity(0.05)))
                    Button(L("Copy")) { actions.copySnippet(snippet) }.buttonStyle(.plain)
                        .font(.system(size: 12, weight: .medium)).foregroundStyle(Color.accentColor)
                }
            }
        }
    }

    @ViewBuilder func chip(_ a: SetupAgentFact) -> some View {
        let capsule = HStack(spacing: 6) {
            switch a.kind {
            case .connected: Circle().fill(Color.green).frame(width: 7, height: 7)
            case .willAdd: Circle().strokeBorder(Color.secondary, lineWidth: 1.2).frame(width: 7, height: 7)
            case .byHand, .modOff: Circle().fill(Color.orange).frame(width: 7, height: 7)
            }
            Text(verbatim: SetupCopy.chipShown(a)).font(.system(size: 12)).lineLimit(1)
        }
        .padding(.horizontal, 10).frame(height: 24)
        .background(Capsule().fill(Color.primary.opacity(0.06)))
        if a.kind == .byHand {
            Button { actions.showSnippet(state.snippetFor == a.name ? nil : a.name) } label: { capsule }.buttonStyle(.plain)
                .accessibilityLabel(SetupCopy.chipSpoken(a))
        } else {
            capsule.accessibilityElement(children: .ignore).accessibilityLabel(SetupCopy.chipSpoken(a))
        }
    }

    @ViewBuilder var callContent: some View {
        switch state.call {
        case .idle:
            if let t = state.testLine { Text(verbatim: t).font(.system(size: 12, design: .monospaced)) }
        case .waiting:
            HStack(spacing: 8) {
                Text(verbatim: state.prompt).font(.system(size: 12, design: .monospaced)).textSelection(.disabled)
                Spacer(minLength: 12)
                if state.promptCopied { Text(L("Copied")).font(.system(size: 11)).foregroundStyle(.secondary) }
            }
            .padding(.horizontal, 10).padding(.vertical, 8)
            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.primary.opacity(0.05)))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.primary.opacity(0.07)))
            .accessibilityElement(children: .ignore).accessibilityLabel(L("Prompt copied: %1$@", state.prompt))
            HStack(spacing: 8) {
                ProgressView().controlSize(.small).accessibilityLabel(L("Waiting"))
                Text(L("Waiting for your agent. Paste the prompt in Claude Code.")).font(.system(size: 12))
            }
            if let t = state.testLine { Text(verbatim: t).font(.system(size: 12, design: .monospaced)) }
        case .done(let agent, let host):
            VStack(alignment: .leading, spacing: 6) {
                let mono = Font.system(size: 12, design: .monospaced)
                let lead = L("%1$@ used", agent), withWord = L("with"), kept = L("The value stayed in your keychain.")
                if let host {
                    // One line when it fits. Otherwise the host moves to its own line; it is never cut, and wraps only if it
                    // is wider than the card itself (Ivan's review fix 2: a long host must not break at its hyphen).
                    ViewThatFits(in: .horizontal) {
                        (Text(verbatim: "\(lead) ") + Text(verbatim: state.promptKey).font(mono) + Text(verbatim: " \(withWord) ") + Text(verbatim: host).font(mono)
                            + Text(verbatim: ". \(kept)")).lineLimit(1)
                        VStack(alignment: .leading, spacing: 2) {
                            (Text(verbatim: "\(lead) ") + Text(verbatim: state.promptKey).font(mono) + Text(verbatim: " \(withWord)")).lineLimit(1)
                            (Text(verbatim: host).font(mono) + Text(verbatim: ".")).fixedSize(horizontal: false, vertical: true)
                            Text(verbatim: kept)
                        }
                    }
                    .font(.system(size: 12))
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("\(lead) \(state.promptKey) \(withWord) \(host). \(kept)")
                } else {
                    ViewThatFits(in: .horizontal) {
                        (Text(verbatim: "\(lead) ") + Text(verbatim: state.promptKey).font(mono) + Text(verbatim: ". \(kept)")).lineLimit(1)
                        VStack(alignment: .leading, spacing: 2) {
                            (Text(verbatim: "\(lead) ") + Text(verbatim: state.promptKey).font(mono) + Text(verbatim: ".")).lineLimit(1)
                            Text(verbatim: kept)
                        }
                    }
                    .font(.system(size: 12))
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("\(lead) \(state.promptKey). \(kept)")
                }
                Button(L("See it in Activity")) { actions.openActivity() }.buttonStyle(.plain).font(.system(size: 12, weight: .medium)).foregroundStyle(Color.accentColor)
            }
        }
    }

    // MARK: buttons

    @ViewBuilder func buttons(_ s: SetupStep) -> some View {
        let busy = state.busy.contains(s)
        HStack(spacing: 16) {
            switch s {
            case .touchID:
                primary(L("Check Touch ID"), busy: busy) { actions.checkTouchID() }
            case .keys:
                if state.movedLine != nil {
                    if state.canTrash { quiet(L("Delete the files…")) { actions.trashFiles() } }
                } else if state.found.isEmpty {
                    primary(L("Find keys in files…"), busy: busy) { actions.findKeys() }
                    quiet(L("Look in another folder…")) { actions.pickFolder() }
                    quiet(L("Add a key")) { actions.addKey() }
                } else {
                    primary(SetupCopy.moveButton(SetupFiles.total(state.found)), busy: busy) { actions.moveKeys() }
                        .disabled(SetupFiles.total(state.found) == 0)
                    quiet(L("Look in another folder…")) { actions.pickFolder() }
                    quiet(L("Add a key")) { actions.addKey() }
                }
            case .agents:
                if state.willAddCount > 0 { primary(SetupCopy.connectButton(state.willAddCount), busy: busy) { actions.connectAgents() } }
                else if state.modOff { primary(L("Turn on the Claude Code mod"), busy: busy) { actions.enableMod() } }
            case .call:
                if !state.callIsDone {
                    primary(state.callIsWaiting ? L("Copy again") : L("Copy a prompt to try"), prominent: !state.callIsWaiting) { actions.copyPrompt() }
                    quiet(L("Test from here"), busy: busy) { actions.testFromHere() }
                }
            case .backup:
                primary(L("Back up…"), busy: busy) { actions.backup() }
            case .locks:
                EmptyView()
            }
            if s.skippable, state.mark(s) == .open, !(s == .call && state.callIsDone) { quiet(L("Skip for now")) { actions.skip(s) } }
        }
    }

    /// The step's one filled button: sized to its text, at least 140 wide, 32 high. Return runs it while this row is open.
    func primary(_ title: String, prominent: Bool = true, busy: Bool = false, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if busy { ProgressView().controlSize(.small).accessibilityHidden(true) }
                Text(verbatim: title)
            }
            .padding(.horizontal, 18).frame(minWidth: 140)
        }
        .buttonStyle(CapsuleButton(prominent: prominent)).fixedSize()
        .disabled(busy)
        .keyboardShortcut(prominent ? .defaultAction : nil)
    }

    func quiet(_ title: String, busy: Bool = false, _ action: @escaping () -> Void) -> some View {
        Button(action: action) { Text(verbatim: title).frame(minHeight: 24) }
            .buttonStyle(.plain).font(.system(size: 12, weight: .medium)).foregroundStyle(.secondary).disabled(busy)
    }
}

/// The check of a finished step. It bounces once when the step has only just finished.
struct DoneCheck: View {
    let bounce: Bool
    @State private var tick = 0
    var body: some View {
        Image(systemName: "checkmark.circle.fill").font(.system(size: 20)).foregroundStyle(Color.green).frame(width: 20, height: 20)
            .symbolEffect(.bounce, options: .nonRepeating, value: tick)
            .onAppear { if bounce { tick += 1 } }
    }
}

/// Six segments, 84 x 4, 3 pt gaps: done green, the current step accent, open faint, skipped a little darker.
struct SetupProgressBar: View {
    let state: SetupState
    var body: some View {
        HStack(spacing: 3) {
            ForEach(SetupStep.allCases) { s in
                RoundedRectangle(cornerRadius: 2, style: .continuous).fill(color(s)).frame(width: (84 - 15) / 6, height: 4)
            }
        }
    }
    func color(_ s: SetupStep) -> Color {
        switch state.mark(s) {
        case .done: return .green
        case .skipped: return Color.primary.opacity(0.25)
        case .open: return state.current == s ? Color.accentColor : Color.primary.opacity(0.1)
        }
    }
}

/// Left to right, wrapping to the next line when full.
struct ChipFlow: Layout {
    var spacing: CGFloat = 6
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(width: proposal.width ?? .infinity, subviews).size
    }
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let a = arrange(width: bounds.width, subviews)
        for (i, p) in a.points.enumerated() { subviews[i].place(at: CGPoint(x: bounds.minX + p.x, y: bounds.minY + p.y), proposal: .unspecified) }
    }
    private func arrange(width: CGFloat, _ subviews: Subviews) -> (size: CGSize, points: [CGPoint]) {
        var x: CGFloat = 0, y: CGFloat = 0, rowH: CGFloat = 0, maxX: CGFloat = 0
        var points: [CGPoint] = []
        for v in subviews {
            let s = v.sizeThatFits(.unspecified)
            if x > 0, x + s.width > width { x = 0; y += rowH + spacing; rowH = 0 }
            points.append(CGPoint(x: x, y: y))
            x += s.width + spacing; rowH = max(rowH, s.height); maxX = max(maxX, x - spacing)
        }
        return (CGSize(width: maxX, height: y + rowH), points)
    }
}
