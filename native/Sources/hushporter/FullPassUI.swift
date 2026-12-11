import AppKit
import SwiftUI
import VaultCore

/// Pass step 3 in the menu bar app: the full pass's hooks (kernel ancestry, the keychain journal and sealed copies,
/// Preferences), its start panel, the menu block, the summary with Done and Undo. Samples OK'd with the design note
/// (docs/specs/pass-step3-note.md, `hushporter snapshot DIR --full-pass`).
enum FullPassKeeper {
    static func install() {
        PassKeeper.shared.full = .init(
            allowed: { Store.policy().settings.fullPasses == true },
            chain: { Array(Proc.ancestors(of: $0).dropFirst()) },
            startTime: { Proc.startTime($0) },
            ask: { span, asker, root in askOnMain(span: span, asker: asker, root: root) },
            rule: { Store.policy().keys[$0] },
            names: { Set(Store.policy().keys.keys).union(Keychain.allAccounts().filter { KeyName.isValid($0) }) },
            value: { Keychain.read($0) },
            writeTomb: { a, v in try Keychain.write(a, v, label: "hushporter: sealed by a full pass") },
            deleteTomb: { _ = Keychain.delete($0) },
            readTomb: { Keychain.read($0) },
            saveJournal: { j in try? Keychain.write(FullPassJournal.account, JSONEncoder.iso.encode(j), label: "hushporter: full pass journal") },
            loadJournal: { Keychain.read(FullPassJournal.account).flatMap { try? JSONDecoder.iso.decode(FullPassJournal.self, from: $0) } },
            clearJournal: { _ = Keychain.delete(FullPassJournal.account) },
            summary: { j in PanelHost.onMain { FullPassSummaryPanel.present(j) } },
            undo: { try undo($0) })
    }

    /// One key back as it was before the pass's first change to it: its rule (or none), and its value kept, deleted,
    /// or restored from the sealed copy. The value goes keychain to keychain inside this process.
    static func undo(_ s: FullPassJournal.UndoStep) throws {
        var p = Store.policy()
        switch s.value {
        case .keep: break
        case .delete: _ = Keychain.delete(s.key)
        case .restore(let t):
            guard let v = Keychain.read(t) else { throw Keychain.Failure.message("the sealed copy of \(s.key) is missing") }
            try Keychain.write(s.key, v)
        }
        p.keys[s.key] = s.rule
        try Store.save(p)
        Audit.log(.init(kind: "rule", key: s.key, outcome: "allowed", reason: "put back by Undo after a full pass"))
    }

    private final class Box: @unchecked Sendable { var answer: UsePass.Span? }

    /// The start panel on the main run loop, waited for here on the socket's connection thread.
    static func askOnMain(span: UsePass.Span, asker: PassAsker, root: FullPass.RootID) -> UsePass.Span? {
        let box = Box(), done = DispatchSemaphore(value: 0)
        let path = Proc.realPath(root.pid)
        let marked = Store.policy().keys.filter { $0.value.alwaysAsk == true }.map(\.key).sorted()
        PanelHost.onMain {
            box.answer = FullPassStartPanel.present(span: span, chain: asker.chain, root: root, path: path, alwaysAsk: marked)
            done.signal()
        }
        guard done.wait(timeout: .now() + 90) == .success else { return nil }
        return box.answer
    }

    /// The agent as the panels name it: a known agent by its product name, anything else by its program's name.
    static func agentName(_ binary: String) -> String {
        ["claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI", "cursor-agent": "Cursor", "aider": "Aider"][binary]
            ?? Display.safe(binary)
    }
}

let fullTint: [Color] = [Color(red: 1.0, green: 0.62, blue: 0.28), Color(red: 0.88, green: 0.40, blue: 0.12)]

/// One line of a "covers" or "never covers" list.
struct ScopeLine: View {
    let yes: Bool, text: String
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: yes ? "checkmark" : "xmark").font(.system(size: 10, weight: .bold))
                .foregroundStyle(yes ? Color.green : Color.secondary).frame(width: 12)
            Text(verbatim: text).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
        }
    }
}

@MainActor
enum FullPassStartPanel {
    static func present(span: UsePass.Span, chain: [String], root: FullPass.RootID, path: String?, alwaysAsk: [String]) -> UsePass.Span? {
        let watch = TouchWatch()
        let answer = PanelHost.run(width: 440, timeout: 60, touchWatch: (watch, TouchTiming.arm + 3)) { finish in
            FullPassStartView(span: span, chain: chain, root: root, path: path, alwaysAsk: alwaysAsk, watch: watch, finish: finish)
        }
        return answer.flatMap(UsePass.Span.init(fullArgument:))
    }
}

/// "Give Claude Code a full pass?": asked for by an agent, covers vault changes too, at most an hour.
struct FullPassStartView: View {
    @State var span: UsePass.Span
    let chain: [String]
    let root: FullPass.RootID
    /// The agent's real path, from the kernel: its name alone could be anything.
    let path: String?
    let alwaysAsk: [String]
    var watch = TouchWatch()
    var sample = false
    let finish: (String?) -> Void

    private var spanWord: String { span == .quarter ? "15 min" : span == .halfHour ? "30 min" : "1 hour" }
    private var agent: String { FullPassKeeper.agentName(root.name) }

    var body: some View {
        VStack(spacing: 0) {
            IconTile(symbol: "person.badge.key.fill", colors: fullTint).padding(.top, 26)
            Text(verbatim: "Give \(agent) a full pass?").font(.system(size: 15, weight: .semibold)).padding(.top, 16)
            Text(verbatim: "For \(spanWord) this agent can use your keys, add and forget keys, and change rules without asking. Values still never reach it.")
                .font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.horizontal, 28)

            DetailCard(labels: ["Agent", "How long", "Covers", "Never covers"]) {
                DetailRow(label: "Agent") {
                    VStack(alignment: .leading, spacing: 3) {
                        // Up to the agent: the shells and our own binary below it say nothing.
                        PassChain(names: chain.lastIndex(of: root.name).map { Array(chain[...$0]) } ?? chain)
                        Text(verbatim: "pid \(root.pid)").font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                        if let path {
                            Text(verbatim: Display.safe(path)).font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                                .lineLimit(2).truncationMode(.middle).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                Divider().padding(.leading, 14)
                DetailRow(label: "How long") {
                    Picker("", selection: $span) {
                        Text(verbatim: "15 min").tag(UsePass.Span.quarter)
                        Text(verbatim: "30 min").tag(UsePass.Span.halfHour)
                        Text(verbatim: "1 hour").tag(UsePass.Span.hour)
                    }
                    .labelsHidden().pickerStyle(.segmented).controlSize(.small).fixedSize()
                }
                Divider().padding(.leading, 14)
                DetailRow(label: "Covers") {
                    VStack(alignment: .leading, spacing: 4) {
                        ScopeLine(yes: true, text: "Use of your keys, as their rules allow")
                        ScopeLine(yes: true, text: "Add and replace keys")
                        ScopeLine(yes: true, text: "Forget keys")
                        ScopeLine(yes: true, text: "Change rules (sending an existing key somewhere new still asks)")
                    }
                }
                Divider().padding(.leading, 14)
                DetailRow(label: "Never covers") {
                    VStack(alignment: .leading, spacing: 4) {
                        ScopeLine(yes: false, text: "Show or export a value")
                        ScopeLine(yes: false, text: "Install or update Hushporter")
                        ScopeLine(yes: false, text: "Keys marked always ask")
                        ForEach(alwaysAsk.prefix(4), id: \.self) { k in
                            Text(verbatim: k).font(.system(size: 11, design: .monospaced))
                                .padding(.horizontal, 5).padding(.vertical, 1)
                                .background(Capsule().fill(Color.primary.opacity(0.07))).padding(.leading, 18)
                        }
                    }
                }
            }
            .padding(.horizontal, 20).padding(.top, 18)

            VStack(alignment: .leading, spacing: 8) {
                Label { Text(verbatim: "This agent can change the rules that guard your keys.") } icon: { Image(systemName: "exclamationmark.triangle.fill") }
                    .font(.system(size: 12, weight: .medium)).foregroundStyle(.orange)
                Text(verbatim: "Up to \(FullPass.changeBudget) vault changes. Ends when the agent stops, the Mac locks or sleeps, or you end it from the menu bar.")
                    .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text(verbatim: "Local mode, outside Stand-in.").font(.system(size: 11)).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 22).padding(.top, 12)

            Group {
                if sample { TouchBox(label: "Touch ID to give a full pass for \(spanWord)") }
                else {
                    TouchApproval(reason: "give \(agent) a full pass for \(spanWord)", label: "Touch ID to give a full pass for \(spanWord)",
                                  armAfter: TouchTiming.arm, watch: watch, refuseTooFast: true) { _ in finish(span.rawValue) }
                }
            }
            .padding(.horizontal, 20).padding(.top, 14)
            Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                .padding(.horizontal, 20).padding(.top, 10).padding(.bottom, 20)
        }
    }
}

/// The menu's first block while a full pass runs: orange, and counts vault changes rather than requests.
struct FullPassMenuBlock: View {
    let pass: UsePass
    let now: Date
    var changes = 0
    let end: () -> Void

    var body: some View {
        let m = Int(ceil(pass.left(at: now) / 60))
        let spent = changes >= FullPass.changeBudget
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous).fill(fullTint[1].opacity(0.18)).frame(width: 34, height: 34)
                    Image(systemName: "person.badge.key.fill").font(.system(size: 14, weight: .semibold)).foregroundStyle(fullTint[1])
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text(verbatim: "Full pass: " + FullPassKeeper.agentName(pass.full?.name ?? "")).font(.system(size: 14, weight: .semibold))
                    Text(verbatim: (m >= 60 ? "\(m / 60) h \(m % 60) min left" : "\(max(m, 1)) min left") + ". Keys, adds, forgets, rules.")
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                }
                Spacer()
            }
            VStack(alignment: .leading, spacing: 4) {
                ProgressView(value: Double(min(changes, FullPass.changeBudget)), total: Double(FullPass.changeBudget))
                    .progressViewStyle(.linear).tint(fullTint[1])
                Text(verbatim: spent ? "Vault changes used: each one asks again" : "\(changes) of \(FullPass.changeBudget) vault changes used")
                    .font(.system(size: 11)).foregroundStyle(spent ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
            }
            Button("End Pass", action: end).buttonStyle(CapsuleButton(prominent: true, tint: fullTint[1])).controlSize(.small)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(fullTint[1].opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(fullTint[1].opacity(0.28)))
    }
}

@MainActor
enum FullPassSummaryPanel {
    /// Shows what the full pass changed. Done keeps it all; Undo (Touch ID) puts each key back. Closed either way, the
    /// journal and its sealed copies go. Unanswered (the panel timed out), it all stays and shows again at the next start.
    static func present(_ j: FullPassJournal) {
        let watch = TouchWatch()
        let answer = PanelHost.run(width: 440, timeout: 86_400, touchWatch: (watch, TouchTiming.arm + 3)) { finish in
            FullPassSummaryView(journal: j, watch: watch, finish: finish)
        }
        guard let answer else { return }
        do { try PassKeeper.shared.closeSummary(undo: answer == "undo") }
        catch {
            Audit.log(.init(kind: "pass", outcome: "refused", reason: "full pass Undo refused: the journal is not wholly this pass's; nothing was put back",
                            pass: j.pass))
        }
    }
}

struct FullPassSummaryView: View {
    let journal: FullPassJournal
    var watch = TouchWatch()
    var sample = false
    let finish: (String?) -> Void
    @State private var undoing = false

    static func line(_ e: FullPassJournal.Entry) -> (icon: String, text: String) {
        let you = e.byPerson ? " (you approved)" : ""
        switch e.kind {
        case .added: return ("plus.circle", "Added \(e.key)" + you)
        case .replaced: return ("arrow.triangle.2.circlepath", "Replaced the value of \(e.key)" + you)
        case .forgot: return ("minus.circle", "Forgot \(e.key)" + you)
        case .rule: return ("slider.horizontal.3", "Changed rule for \(e.key): \(Display.safe(e.what))" + you)
        }
    }

    private var span: String {
        let f = DateFormatter(); f.dateFormat = "HH:mm"
        return "from \(f.string(from: journal.started)) to \(f.string(from: journal.ended ?? journal.started))"
    }

    var body: some View {
        let agent = FullPassKeeper.agentName(journal.agent)
        VStack(spacing: 0) {
            IconTile(symbol: "person.badge.key.fill", colors: [Color(white: 0.62), Color(white: 0.42)]).padding(.top, 26)
            Text(verbatim: "Full pass ended (\(journal.ending ?? "Hushporter quit"))").font(.system(size: 15, weight: .semibold))
                .multilineTextAlignment(.center).padding(.top, 16).padding(.horizontal, 28)
            Text(verbatim: "\(agent) had a full pass \(span). This is everything it changed.")
                .font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.horizontal, 28)
            DetailCard {
                ScrollView {
                    VStack(spacing: 0) {
                        ForEach(Array(journal.entries.sorted { $0.seq < $1.seq }.enumerated()), id: \.offset) { i, e in
                            if i > 0 { Divider().padding(.leading, 40) }
                            let l = Self.line(e)
                            HStack(spacing: 10) {
                                Image(systemName: l.icon).font(.system(size: 13)).foregroundStyle(.secondary).frame(width: 18)
                                Text(verbatim: l.text).font(.system(size: 12, design: .monospaced)).lineLimit(2).truncationMode(.middle)
                                Spacer()
                            }
                            .padding(.horizontal, 14).padding(.vertical, 9)
                        }
                        Divider().padding(.leading, 40)
                        HStack(spacing: 10) {
                            Image(systemName: "arrow.up.arrow.down").font(.system(size: 13)).foregroundStyle(.secondary).frame(width: 18)
                            Text(verbatim: "\(journal.requests) requests, \(journal.writes) writes").font(.system(size: 12))
                            Spacer()
                        }
                        .padding(.horizontal, 14).padding(.vertical, 9)
                    }
                }
                .frame(maxHeight: 280)
            }
            .padding(.horizontal, 20).padding(.top, 18)
            Label { Text(verbatim: "Forgotten keys and replaced values are kept sealed until you close this.") } icon: { Image(systemName: "lock.fill") }
                .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 22).padding(.top, 10)
            if undoing && !sample {
                TouchApproval(reason: "undo what the full pass changed", label: "Touch ID to put \(Set(journal.entries.map(\.key)).count) keys back",
                              armAfter: TouchTiming.arm, watch: watch, refuseTooFast: true) { _ in finish("undo") }
                    .padding(.horizontal, 20).padding(.top, 14)
                Button("Back") { undoing = false }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                    .padding(.horizontal, 20).padding(.top, 10).padding(.bottom, 20)
            } else {
                Button("Done") { finish("done") }.buttonStyle(CapsuleButton(prominent: true)).keyboardShortcut(.defaultAction)
                    .padding(.horizontal, 20).padding(.top, 16)
                Button { undoing = true } label: { Label("Undo…", systemImage: "arrow.uturn.backward") }
                    .buttonStyle(CapsuleButton()).padding(.horizontal, 20).padding(.top, 10).padding(.bottom, 20)
            }
        }
    }
}

/// `hushporter snapshot DIR --full-pass`: the step 3 start panel, menu block and summary from made-up data, light and
/// dark. Nothing here reads the vault, starts Touch ID or talks to the socket.
@MainActor
enum FullPassSnapshot {
    static func run(_ dir: String) -> Never {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        func panel<V: View>(_ v: V, width: CGFloat) -> some View {
            v.frame(width: width).background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(Color(nsColor: .windowBackgroundColor)))
        }
        let root = FullPass.RootID(pid: 48213, start: 1, name: "claude")
        let now = Date()
        let pass = UsePass(id: "3f9c0a7e51d2b864", span: .hour, started: now.addingTimeInterval(-8 * 60), asker: "Terminal > zsh > claude > hushporter",
                           priorUnlock: nil, writes: true, full: root)
        var j = FullPassJournal(pass: pass.id, agent: "claude", started: now.addingTimeInterval(-60 * 60))
        j.ended = now; j.ending = PassBook.Ending.time.rawValue; j.requests = 212; j.writes = 4
        func e(_ n: Int, _ k: FullPassJournal.Entry.Kind, _ key: String, _ what: String, person: Bool = false) -> FullPassJournal.Entry {
            .init(seq: n, pass: pass.id, kind: k, key: key, what: what, ruleBefore: nil, hadValue: k != .added, tombstone: nil, byPerson: person)
        }
        j.entries = [e(1, .added, "HP_LIVE_TEST", "added"), e(2, .rule, "HP_LIVE_TEST", "approve on"),
                     e(3, .rule, "GITHUB_TOKEN", "hosts api.github.com uploads.github.com", person: true), e(4, .forgot, "HP_LIVE_TEST", "forgotten")]
        for dark in [false, true] {
            let tag = dark ? "dark" : "light"
            Snapshot.writeHosted(panel(FullPassStartView(span: .hour, chain: ["Terminal", "zsh", "claude", "zsh", "hushporter"], root: root,
                                                         path: "/Users/you/.local/share/claude/versions/2.4.1/claude", alwaysAsk: ["PAYMENTS_LIVE_KEY"],
                                                         sample: true) { _ in }, width: 440), dark: dark, to: "\(dir)/full-start-\(tag).png")
            Snapshot.writeHosted(panel(FullPassMenuBlock(pass: pass, now: now, changes: 3) {}.padding(14), width: 320), dark: dark, to: "\(dir)/full-menu-\(tag).png")
            Snapshot.writeHosted(panel(FullPassSummaryView(journal: j, sample: true) { _ in }, width: 440), dark: dark, to: "\(dir)/full-summary-\(tag).png")
            let marks = HStack(spacing: 18) {
                ForEach([false, true], id: \.self) { full in
                    Image(nsImage: BrandMark.passMenuBarImage(open: true, dot: .none, left: 0.6, full: full, description: "")).renderingMode(.template)
                        .resizable().interpolation(.high).frame(width: 72, height: 72)
                }
            }.padding(16)
            Snapshot.writeHosted(panel(marks, width: 220), dark: dark, to: "\(dir)/full-mark-\(tag).png")
        }
        exit(0)
    }
}
