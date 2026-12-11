import SwiftUI
import VaultCore

// `hushporter snapshot DIR --setup [--lang en|sr-Cyrl|sr-Latn]` renders the Get Started card from made-up state: every
// step active, empty, mid-way, done, and the stress cards. No VaultModel (its init reads the vault), no keychain, no agent
// config, no network, no file of the user's is read. Every name, path and count below is invented. The states are built
// by the same `SetupState.make` the app uses, so a sample cannot draw what the app would not.

/// The window around the card, drawn from made-up data. VaultWindowView needs a VaultModel, which reads the vault on
/// creation, so the sample redraws the sidebar, header and tiles from the same parts (SidebarRow, Pill, Tile).
struct SetupSampleWindow: View {
    let state: SetupState
    var keys = 0
    var locked = true

    var body: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(VaultModel.Section.allCases) { s in
                    if s == .preferences { Spacer() }
                    SidebarRow(icon: s.icon, title: s.rawValue, badge: s == .keys ? "\(keys)" : nil, selected: s == .overview)
                }
            }
            .padding(10).padding(.top, 34).frame(width: 206)
            .frame(maxHeight: .infinity, alignment: .top)
            .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(Color.primary.opacity(0.05)))
            .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(Color.primary.opacity(0.06)))
            .padding(8)

            VStack(alignment: .leading, spacing: 16) {
                header
                SetupCardView(state: state)
                HStack(spacing: 10) {
                    Tile(value: "\(keys)", label: "Keys", icon: "key.horizontal.fill", tint: .accentColor)
                    Tile(value: "0", label: "Automatic", icon: "bolt.fill", tint: .green)
                    Tile(value: "0", label: "Uses today", icon: "chart.bar.fill", tint: .purple)
                    Tile(value: "–", label: "Logins to fix", icon: "heart.text.square.fill", tint: .orange)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 22).padding(.vertical, 26)
        }
        .frame(width: 980, height: 760, alignment: .topLeading)
    }

    var header: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Vault").font(.system(size: 22, weight: .bold))
                Text("Claude uses keys by name. Values stay in your keychain.").font(.system(size: 12)).foregroundStyle(.secondary)
            }
            Spacer()
            Pill(title: "Check now", icon: "arrow.clockwise") {}
            HStack(spacing: 6) {
                Circle().fill(locked ? Color.secondary : Color.green).frame(width: 7, height: 7)
                Text(locked ? "Locked" : "Unlocked · 8 h").font(.system(size: 12, weight: .medium))
            }
            .padding(.horizontal, 10).padding(.vertical, 5)
            .background(Capsule().fill((locked ? Color.secondary : Color.green).opacity(0.12)))
            HStack(spacing: 5) {
                Image(systemName: "touchid").font(.system(size: 11))
                Text("Unlock").font(.system(size: 12, weight: .medium))
            }
            .padding(.horizontal, 12).padding(.vertical, 5)
            .background(Capsule().fill(Color.primary.opacity(0.08)))
        }
    }
}

@MainActor
enum SetupSample {
    static let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    static let now = t0.addingTimeInterval(20 * 60)

    // MARK: made-up facts

    static func record(touch: Bool = false, call: Bool = false, backup: Bool = false, locks: Bool = false, skipped: [SetupStep] = [],
                       key: String = "GITHUB_TOKEN", host: String? = "api.github.com") -> SetupRecord {
        SetupRecord(startedAt: t0, touchCheckedAt: touch ? t0.addingTimeInterval(60) : nil,
                    firstCallAt: call ? t0.addingTimeInterval(4 * 60) : nil,
                    firstCall: call ? SetupFirstCall(key: key, program: "claude", host: host) : nil,
                    backupAt: backup ? now : nil, locksChosenAt: locks ? now : nil, skipped: skipped.map(\.rawValue))
    }

    static func agent(_ n: String, _ k: SetupAgentKind) -> SetupAgentFact {
        SetupAgentFact(name: n, kind: k, snippet: k == .byHand ? "{\"context_servers\":{\"hushporter\":{\"args\":[],\"command\":\"/usr/local/libexec/hushporter/hushporter-mcp\"}}}" : nil)
    }

    static let twoConnected = [agent("Claude Code", .connected), agent("Cursor", .connected)]

    static func state(_ f: SetupFacts, expanded: SetupStep?, hours: Double = 8) -> SetupState {
        var s = SetupState.make(facts: f, hours: hours, now: now)
        s.expanded = expanded
        return s
    }

    static var fresh: SetupState { state(SetupFacts(record: record()), expanded: .touchID) }

    static var keys: SetupState {
        var s = state(SetupFacts(record: record(touch: true)), expanded: .keys)
        s.found = [
            .init(display: "~/.secrets", keys: 9, files: 4, paths: []),
            .init(display: "~/Projects/site/.env", keys: 3, files: 1, paths: []),
            .init(display: "~/Projects/personal/client-portal/services/billing-worker/config/.env.production", keys: 5, files: 1, paths: [], checked: false),
        ]
        return s
    }

    static var keysMoved: SetupState {
        var s = state(SetupFacts(record: record(touch: true), storedKeys: 12), expanded: .keys)
        s.movedLine = SetupCopy.moved(12)
        s.canTrash = true
        return s
    }

    static var midway: SetupState {
        state(SetupFacts(record: record(touch: true), storedKeys: 12,
                         agents: [agent("Claude Code", .modOff), agent("Cursor", .willAdd), agent("Codex", .willAdd), agent("Zed", .byHand)]),
              expanded: .agents)
    }

    static var agents: SetupState {
        state(SetupFacts(record: record(touch: true), storedKeys: 12,
                         agents: [agent("Claude Code", .willAdd), agent("Cursor", .willAdd), agent("Codex", .willAdd), agent("Zed", .byHand)]),
              expanded: .agents)
    }

    /// The agents step as the a11y list reads it: Claude Code already connected, Cursor and Codex to add, Zed by hand.
    static var agentsMixed: SetupState {
        state(SetupFacts(record: record(touch: true), storedKeys: 12,
                         agents: [agent("Claude Code", .connected), agent("Cursor", .willAdd), agent("Codex", .willAdd), agent("Zed", .byHand)]),
              expanded: .agents)
    }

    static var callWait: SetupState {
        var s = state(SetupFacts(record: record(touch: true), storedKeys: 12, agents: twoConnected), expanded: .call)
        s.call = .waiting
        s.prompt = SetupGuide.prompt(key: "GITHUB_TOKEN", host: "api.github.com")
        s.promptCopied = true
        return s
    }

    static var callDone: SetupState {
        state(SetupFacts(record: record(touch: true, call: true), storedKeys: 12, agents: twoConnected), expanded: .call)
    }

    static var backup: SetupState {
        state(SetupFacts(record: record(touch: true, call: true), storedKeys: 12, agents: twoConnected), expanded: .backup)
    }

    static var locks: SetupState {
        state(SetupFacts(record: record(touch: true, call: true, backup: true), storedKeys: 12, agents: twoConnected), expanded: .locks)
    }

    static var end: SetupState {
        state(SetupFacts(record: record(touch: true, call: true, backup: true, locks: true), storedKeys: 12, agents: twoConnected), expanded: nil)
    }

    static var endSkippedCall: SetupState {
        state(SetupFacts(record: record(touch: true, backup: true, locks: true, skipped: [.call]), storedKeys: 12, agents: twoConnected), expanded: nil)
    }

    /// Edge cases, each a state the card can reach, with its own caption.
    static var stress: [(String, SetupState)] {
        // 1. Touch ID was cancelled: the step stays open and says so.
        var a = state(SetupFacts(record: record()), expanded: .touchID)
        a.failures = [.touchID: L("Not approved. Try again when ready.")]
        // 2. Claude Code plus the seven agents AgentConnect knows, in one wrapping row; step 4 skipped.
        let eight = [agent("Claude Code", .connected), agent("Gemini CLI", .connected), agent("Claude Desktop", .willAdd), agent("Cursor", .willAdd),
                     agent("Codex", .willAdd), agent("VS Code", .willAdd), agent("Windsurf", .willAdd), agent("Zed", .byHand)]
        let b = state(SetupFacts(record: record(touch: true, skipped: [.call]), storedKeys: 40, agents: eight), expanded: .agents)
        // 3. A 40-character key name and a long host in the protected-call line; the row line for step 3 names two, then "and 4 more".
        let longKey = "GOOGLE_APPLICATION_CREDENTIALS_JSON_PROD"
        let six = ["Claude Code", "Claude Desktop", "Cursor", "Codex", "VS Code", "Gemini CLI"].map { agent($0, .connected) }
        let c = state(SetupFacts(record: record(touch: true, call: true, key: longKey, host: "us-central1-aiplatform.googleapis.com"), storedKeys: 40, agents: six),
                      expanded: .call)
        return [(L("Touch ID cancelled"), a), ("All eight agents, step 4 skipped", b), ("A 40-character key name, a long host, six agents connected", c)]
    }

    static var stress2: [(String, SetupState)] {
        // 4. Nothing found for any agent, and the Claude Code mod off.
        var d = state(SetupFacts(record: record(touch: true), storedKeys: 3, agents: []), expanded: .agents)
        d.agents = []
        let e = state(SetupFacts(record: record(touch: true), storedKeys: 3, agents: [agent("Claude Code", .modOff), agent("Cursor", .willAdd)]), expanded: .agents)
        // 5. A Mac with no Touch ID.
        var f = state(SetupFacts(record: record()), expanded: .touchID)
        f.passwordOnly = true
        // 6. A search that found nothing, and a failed move.
        var g = state(SetupFacts(record: record(touch: true)), expanded: .keys)
        g.searchedEmpty = true
        var h = keys
        h.failures = [.keys: L("Not moved. Nothing was changed.")]
        return [("No agents found", d), ("Claude Code mod off", e), ("A Mac with no Touch ID", f), ("Searched, nothing found", g), ("A move that was cancelled", h)]
    }

    // MARK: render

    static func run(_ dir: String, lang: String = "en") -> Never {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        Loc.use(setting: lang)
        let tag0 = lang == "en" ? "" : "-\(lang.lowercased())"
        let bg = Color(nsColor: .windowBackgroundColor)
        // The card as it sits in the 980-point window: 980 less the sidebar (8 + 206 + 8) and the 22 point margins.
        let cardWidth: CGFloat = 980 - 222 - 44
        func card(_ s: SetupState) -> some View { SetupCardView(state: s).frame(width: cardWidth).padding(12).background(bg) }
        func stack(_ cs: [(String, SetupState)]) -> some View {
            VStack(alignment: .leading, spacing: 18) {
                ForEach(Array(cs.enumerated()), id: \.offset) { _, c in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(verbatim: c.0).font(.system(size: 11)).foregroundStyle(.secondary).padding(.leading, 4)
                        SetupCardView(state: c.1).frame(width: cardWidth)
                    }
                }
            }.padding(12).background(bg)
        }
        func window(_ s: SetupState, keys: Int) -> some View {
            SetupSampleWindow(state: s, keys: keys).background(bg).clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
        }
        for dark in [false, true] {
            let tag = (dark ? "dark" : "light")
            func out(_ n: String) -> String { "\(dir)/\(n)\(tag0)-\(tag).png" }
            // Whole window: nothing done (empty) and mid-way.
            Snapshot.writeHosted(window(fresh, keys: 0), dark: dark, to: out("setup-1-empty-window"))
            Snapshot.writeHosted(window(midway, keys: 12), dark: dark, to: out("setup-2-midway-window"))
            for (n, s) in [("3-step1-touch", fresh), ("4-step2-keys", keys), ("5-step2-moved", keysMoved), ("6-step3-agents", agents),
                           ("7-step3-agents-mixed", agentsMixed), ("8-step4-wait", callWait), ("9-step4-done", callDone),
                           ("10-step5-backup", backup), ("11-step6-locks", locks), ("12-done", end), ("13-done-call-skipped", endSkippedCall)] {
                Snapshot.writeHosted(card(s), dark: dark, to: out("setup-\(n)"))
            }
            Snapshot.writeHosted(stack(stress), dark: dark, to: out("setup-14-stress-a"))
            Snapshot.writeHosted(stack(stress2), dark: dark, to: out("setup-15-stress-b"))
        }
        let labels = agentsLabels()
        try? labels.write(toFile: "\(dir)/setup-a11y\(tag0).txt", atomically: true, encoding: .utf8)
        print("\(dir)/setup-a11y\(tag0).txt")
        exit(0)
    }

    // MARK: accessibility list

    /// Every element of the agents step in reading order, as the card labels it. The strings come from the same
    /// `SetupCopy` functions the views pass to `.accessibilityLabel`.
    static func agentsLabels() -> String {
        let s = agentsMixed
        var lines: [(String, String)] = [
            ("heading", L(SetupCopy.header)),
            ("text", L(SetupCopy.subhead)),
            ("image", s.progressLabel),
            ("menu button", L("Setup options")),
        ]
        for step in SetupStep.allCases {
            lines.append(("button", s.rowLabel(step)))
            if s.expanded == step {
                lines.append(("text", L(step.lineKey)))
                for a in s.agents { lines.append((a.kind == .byHand ? "button" : "text", SetupCopy.chipSpoken(a))) }
                lines.append(("button", SetupCopy.connectButton(s.willAddCount)))
                lines.append(("button", L("Skip for now")))
            }
        }
        lines.append(("button", L("Import passwords from another app")))
        lines.append(("button", L("Check your logins' health")))
        let w = lines.map { $0.0.count }.max() ?? 0
        return lines.enumerated().map { i, l in
            String(format: "%2d  ", i + 1) + l.0.padding(toLength: w, withPad: " ", startingAt: 0) + "  " + l.1
        }.joined(separator: "\n") + "\n"
    }
}
