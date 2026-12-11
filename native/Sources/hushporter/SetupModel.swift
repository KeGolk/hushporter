import AppKit
import Foundation
import SwiftUI
import VaultCore

// M14: what the Get Started card does. The step logic is `SetupGuide` in VaultCore; this file gathers the facts from the
// window's status and runs the existing flows: the Touch ID panel (`setup touch`), `find`, `import FILE...`,
// `agents connect`, `check NAME`, `backup FILE` and `hours N`, each as a child process of this same binary, so no value
// ever comes into this process. Nothing here reads, shows or keeps a key value; it handles names, counts, hosts, dates.
// Nothing runs on window open except reading the status, the agents' config files (`AgentConnect.plan`) and the audit
// tail: no Touch ID, no scan, no network call.

/// A child process of this binary: its exit status and what it printed. Run off the main thread, so a button never waits.
enum SetupChild {
    /// `exe` nil (the default) is this build as the kernel sees it, never argv[0].
    static func capture(_ args: [String], exe: String? = nil) async -> (status: Int32, out: Data) {
        guard let exe = exe ?? SelfPath.executable else { return (-1, Data(SelfPath.refusal.utf8)) }
        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: exe)
                p.arguments = args
                let o = Pipe()
                p.standardOutput = o
                p.standardError = FileHandle.nullDevice
                p.standardInput = FileHandle.nullDevice
                guard (try? p.run()) != nil else { cont.resume(returning: (-1, Data())); return }
                let d = o.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                cont.resume(returning: (p.terminationStatus, d))
            }
        }
    }
}

@MainActor
@Observable
final class SetupModel {
    weak var model: VaultModel?

    // What the card shows beyond the facts.
    var agents: [SetupAgentFact] = []
    /// A row the person opened; nil follows the current step.
    var picked: SetupStep?
    var collapsedAll = false
    var found: [SetupFileRow] = []
    var folders: [String] = []
    var searching = false
    var searchedEmpty = false
    var movedLine: String?
    var movedPaths: [String] = []
    var trashedLine: String?
    var failures: [SetupStep: String] = [:]
    var busy: Set<SetupStep> = []
    var waitingForCall = false
    var promptCopied = false
    var testLine: String?
    var snippetFor: String?
    var justDone: SetupStep?
    /// "Hide for now": until the next launch of the app.
    var hiddenThisLaunch = false

    private var lastMarks: [SetupStep: SetupMark] = [:]

    var record: SetupRecord { model?.status.setup ?? SetupRecord() }

    var facts: SetupFacts {
        guard let m = model else { return SetupFacts() }
        return SetupFacts(record: record, vaultReadable: !m.unreadable, storedKeys: m.status.keys.filter(\.stored).count,
                          // A backup made by `backup` (audit line) or by the scheduled recovery backup (its record).
                          agents: agents, backupSeenAt: [m.status.backupSeenAt, m.status.lastBackupAt].compactMap { $0 }.max())
    }

    var result: SetupResult { SetupGuide.evaluate(facts) }
    var visible: Bool { result.shows && !hiddenThisLaunch }

    // MARK: the card's state

    /// The key and host the prompt and the test use: GITHUB_TOKEN when it is there, else the first key with a host.
    func promptTarget() -> (key: String, host: String?)? {
        guard let m = model else { return nil }
        let keys = m.status.keys.filter(\.stored)
        let pick = keys.first { $0.name == "GITHUB_TOKEN" && !$0.hosts.isEmpty } ?? keys.first { !$0.hosts.isEmpty } ?? keys.first
        return pick.map { ($0.name, $0.hosts.first) }
    }

    func state() -> SetupState {
        let f = facts
        var s = SetupState.make(facts: f, hours: model?.status.unlockHours ?? 8, now: model?.now ?? Date())
        s.expanded = collapsedAll ? nil : (picked ?? result.current)
        s.failures = failures
        s.busy = busy
        s.justDone = justDone
        s.passwordOnly = !Auth.hasBiometrics
        s.found = found
        s.searching = searching
        s.searchedEmpty = searchedEmpty
        s.movedLine = movedLine
        s.canTrash = !movedPaths.isEmpty && trashedLine == nil
        s.trashedLine = trashedLine
        s.snippetFor = snippetFor
        s.promptCopied = promptCopied
        s.testLine = testLine
        if !s.callIsDone {
            let target = promptTarget()
            s.promptKey = target?.key ?? "GITHUB_TOKEN"
            s.prompt = SetupGuide.prompt(key: s.promptKey, host: target?.host)
            s.call = waitingForCall ? .waiting : .idle
        }
        return s
    }

    var actions: SetupActions {
        var a = SetupActions()
        a.expand = { [weak self] s in self?.collapsedAll = false; self?.picked = s }
        a.collapse = { [weak self] in self?.collapsedAll = true; self?.picked = nil }
        a.skip = { [weak self] s in self?.skip(s) }
        a.hideForNow = { [weak self] in self?.hiddenThisLaunch = true }
        a.dontShowAgain = { [weak self] in self?.update { $0.hidden = true } }
        a.finish = { [weak self] in self?.update { $0.hidden = true; $0.finishedAt = Date() } }
        a.checkTouchID = { [weak self] in self?.checkTouchID() }
        a.findKeys = { [weak self] in self?.findKeys() }
        a.pickFolder = { [weak self] in self?.pickFolder() }
        a.toggleFile = { [weak self] d in
            guard let self, let i = self.found.firstIndex(where: { $0.display == d }) else { return }
            self.found[i].checked.toggle()
        }
        a.moveKeys = { [weak self] in self?.moveKeys() }
        a.trashFiles = { [weak self] in self?.trashFiles() }
        a.addKey = { [weak self] in self?.model?.section = .keys }
        a.connectAgents = { [weak self] in self?.connectAgents() }
        a.enableMod = { [weak self] in self?.enableMod() }
        a.showSnippet = { [weak self] n in self?.snippetFor = n }
        a.copySnippet = { snippet in
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(snippet, forType: .string)
        }
        a.copyPrompt = { [weak self] in self?.copyPrompt() }
        a.testFromHere = { [weak self] in self?.testFromHere() }
        a.openActivity = { [weak self] in self?.model?.section = .activity }
        a.backup = { [weak self] in self?.backup() }
        a.pickHours = { [weak self] h in self?.pickHours(h) }
        a.keepHours = { [weak self] in self?.keepHours() }
        a.importPasswords = { [weak self] in self?.model?.child(["import"]) }
        a.openHealth = { [weak self] in self?.model?.section = .health }
        return a
    }

    // MARK: memory (the policy; an agent cannot write it)

    /// Changes the stored record. Refused while the policy is unreadable (it must never be saved over the real one).
    func update(_ change: (inout SetupRecord) -> Void) {
        var p = Store.policy()
        guard !p.unreadable else { return }
        var r = p.settings.setup ?? SetupRecord()
        change(&r)
        guard r != p.settings.setup else { return }
        p.settings.setup = r
        try? Store.save(p)
        model?.refresh()
    }

    /// The first window open of a fresh install starts the clock. An install that already holds keys is not back-filled.
    func windowOpened() {
        let p = Store.policy()
        let keys = model?.status.keys.filter(\.stored).count ?? 1
        guard !p.unreadable, SetupGuide.shouldStart(record: p.settings.setup, storedKeys: keys) else { return }
        update { $0.startedAt = Date() }
    }

    /// Called after every status refresh: reads the agents' config files while the card shows, notes the first protected
    /// call, and lets a finished step bounce its check and the next step open.
    func afterRefresh() {
        guard let m = model, !m.unreadable else { return }
        if visible || record.startedAt != nil && record.firstCallAt == nil { reloadAgents() }
        noteFirstCall()
        let now = result.marks
        if let finished = SetupStep.allCases.first(where: { lastMarks[$0] != nil && lastMarks[$0] != .done && now[$0] == .done }) {
            failures[finished] = nil
            justDone = finished
            picked = finished
            let reduce = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
            DispatchQueue.main.asyncAfter(deadline: .now() + (reduce ? 0 : 0.4)) { [weak self] in
                guard let self, self.picked == finished else { return }
                self.picked = nil
                self.justDone = nil
            }
        }
        lastMarks = now
    }

    /// The earliest allowed use of a named key after setup started, from the audit tail the window already has.
    func noteFirstCall() {
        guard let m = model, let r = m.status.setup, r.startedAt != nil, r.firstCallAt == nil else { return }
        let calls = m.status.recent.filter { SetupGuide.isProtectedCall(kind: $0.kind, outcome: $0.outcome, key: $0.key) && $0.at >= r.startedAt! }
        guard let first = calls.min(by: { $0.at < $1.at }), let names = first.key else { return }
        let key = String(names.split(separator: ",").first ?? "")
        let host = m.status.keys.first { $0.name == key }?.hosts.first
        let call = SetupFirstCall(key: key, program: first.program.map { ($0 as NSString).lastPathComponent }, host: host)
        guard let next = SetupGuide.noting(call: call, at: first.at, in: r) else { return }
        update { $0 = next }
        waitingForCall = false
    }

    func reloadAgents() {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let server = (Handover.installed as NSString).deletingLastPathComponent + "/hushporter-mcp"
        var files: [String: String] = [:]
        for f in ["~/.claude/settings.json", "~/.claude/settings.local.json"] {
            if let t = try? String(contentsOfFile: (f as NSString).expandingTildeInPath, encoding: .utf8) { files[f] = t }
        }
        // ~/.claude.json can be large and holds nothing the card needs: only whether it exists.
        if FileManager.default.fileExists(atPath: home.appendingPathComponent(".claude.json").path) { files["~/.claude.json"] = "{}" }
        let next = SetupGuide.agentFacts(claude: SetupGuide.claudeCode(files: files), plan: AgentConnect.plan(home: home, server: server))
        if next != agents { agents = next }
    }

    // MARK: step 1

    func checkTouchID() {
        guard !busy.contains(.touchID) else { return }
        busy.insert(.touchID); failures[.touchID] = nil
        Task {
            // Our own panel in a child process: Touch ID runs in it, async, and this window keeps running.
            let r = await SetupChild.capture(["setup", "touch"])
            busy.remove(.touchID)
            if r.status == 0 { update { $0.touchCheckedAt = Date() } } else { failures[.touchID] = L("Not approved. Try again when ready.") }
        }
    }

    // MARK: step 2

    /// Names only come back: `find --json` never prints a value, and the files are read inside its sandboxed helper.
    func findKeys() {
        guard !searching else { return }
        let secrets = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".secrets").path
        var places = folders
        if FileManager.default.fileExists(atPath: secrets), !places.contains(secrets) { places.insert(secrets, at: 0) }
        searching = true; searchedEmpty = false; failures[.keys] = nil; movedLine = nil; trashedLine = nil
        guard !places.isEmpty else { searching = false; searchedEmpty = true; found = []; return }
        Task {
            let r = await SetupChild.capture(["find", "--json", "--folders"] + places)
            searching = false
            struct Out: Decodable { var findings: [SecretFinding] }
            guard let out = try? JSONDecoder().decode(Out.self, from: r.out) else { failures[.keys] = L("Could not look in those files."); return }
            found = SetupFiles.rows(from: out.findings)
            searchedEmpty = found.isEmpty
        }
    }

    func pickFolder() {
        PanelGuard.check("an open panel")
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true; panel.canChooseFiles = false; panel.allowsMultipleSelection = false
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser
        guard panel.runModal() == .OK, let u = panel.url else { return }
        if !folders.contains(u.path) { folders.append(u.path) }
        findKeys()
    }

    /// `import FILE...` is the existing move: one panel, one Touch ID, values go file to keychain inside that process.
    func moveKeys() {
        let rows = found.filter(\.checked)
        let paths = rows.flatMap(\.paths).map { ($0 as NSString).expandingTildeInPath }
        guard !paths.isEmpty, !busy.contains(.keys) else { return }
        busy.insert(.keys); failures[.keys] = nil
        Task {
            let r = await SetupChild.capture(["import"] + paths)
            busy.remove(.keys)
            let line = String(decoding: r.out, as: UTF8.self).split(separator: "\n").map(String.init).first { SetupFiles.movedCount($0) != nil }
            if r.status == 0, let n = line.flatMap(SetupFiles.movedCount) {
                movedLine = SetupCopy.moved(n)
                movedPaths = paths
                found = []
            } else {
                failures[.keys] = L("Not moved. Nothing was changed.")
            }
            model?.refresh()
        }
    }

    /// The copies stay unless the person asks: their own confirm, then the Trash (recoverable), never a delete.
    func trashFiles() {
        PanelGuard.check("an alert")
        let alert = NSAlert()
        alert.messageText = L("Move the files to the Trash?")
        alert.informativeText = L("The keys are in your vault. You can take the files back out of the Trash.")
        alert.addButton(withTitle: L("Move to Trash"))
        alert.addButton(withTitle: L("Cancel"))
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        for p in movedPaths where FileManager.default.fileExists(atPath: p) {
            try? FileManager.default.trashItem(at: URL(fileURLWithPath: p), resultingItemURL: nil)
        }
        trashedLine = L("The files were moved to the Trash.")
        movedPaths = []
        model?.refresh()
    }

    // MARK: step 3

    func connectAgents() {
        guard !busy.contains(.agents) else { return }
        busy.insert(.agents); failures[.agents] = nil
        Task {
            let r = await SetupChild.capture(["agents", "connect"])
            busy.remove(.agents)
            reloadAgents()
            if r.status != 0 { failures[.agents] = L("The agents could not be connected. Nothing was changed.") }
            model?.refresh()
        }
    }

    func enableMod() {
        guard !busy.contains(.agents) else { return }
        let claude = ["/opt/homebrew/bin/claude", "/usr/local/bin/claude", NSHomeDirectory() + "/.local/bin/claude", NSHomeDirectory() + "/.claude/local/claude"]
            .first { FileManager.default.isExecutableFile(atPath: $0) }
        guard let claude else { failures[.agents] = L("Could not turn the mod on."); return }
        busy.insert(.agents); failures[.agents] = nil
        Task {
            let r = await SetupChild.capture(["plugin", "enable", "hushporter@hushporter"], exe: claude)
            busy.remove(.agents)
            reloadAgents()
            if r.status != 0 { failures[.agents] = L("Could not turn the mod on.") }
            model?.refresh()
        }
    }

    // MARK: step 4

    /// The press is the clipboard write; nothing copies on its own. The prompt holds a key name and a host only.
    func copyPrompt() {
        guard let t = promptTarget() else { failures[.call] = L("Add a key first."); return }
        failures[.call] = nil
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(SetupGuide.prompt(key: t.key, host: t.host), forType: .string)
        waitingForCall = true; promptCopied = true
    }

    /// `check NAME`: one Touch ID in its own panel, one request, a status code. It proves the key works; it does not finish
    /// the step, which is about an agent.
    func testFromHere() {
        guard let t = promptTarget(), let host = t.host else { failures[.call] = L("Pick a key with a host to test it."); return }
        guard !busy.contains(.call) else { return }
        busy.insert(.call); failures[.call] = nil; testLine = nil
        Task {
            let r = await SetupChild.capture(["check", t.key])
            busy.remove(.call)
            let said = String(decoding: r.out, as: UTF8.self)
            // `NAME: HOST answered 200, alive`: the status code is the only thing read from it.
            let code = said.range(of: #"answered (\d+)"#, options: .regularExpression).map { String(said[$0]).filter(\.isNumber) } ?? "0"
            switch r.status {
            case 0: testLine = L("%1$@ accepted %2$@ (%3$@)", host, t.key, code)
            case 1: testLine = L("%1$@ turned %2$@ away (%3$@)", host, t.key, code)
            case 77: break
            default: testLine = L("No answer from %1$@ for %2$@", host, t.key)
            }
        }
    }

    // MARK: steps 5 and 6

    func backup() {
        guard let m = model, !busy.contains(.backup) else { return }
        m.saveThen("vault-backup.hushporter") { [weak self] path in
            guard let self else { return }
            self.busy.insert(.backup); self.failures[.backup] = nil
            Task {
                let r = await SetupChild.capture(["backup", path])
                self.busy.remove(.backup)
                if r.status == 0 { self.update { $0.backupAt = Date() } } else if r.status != 77 { self.failures[.backup] = L("Not backed up.") }
            }
        }
    }

    func pickHours(_ h: Double) {
        guard let m = model else { return }
        // A longer window asks with Touch ID in the CLI's own panel (M3); the pick counts once the hours really changed.
        if m.status.unlockHours != h, Store.policy().settings.raisesUnlock(to: h) {
            Task {
                _ = await SetupChild.capture(["hours", "\(h)"])
                m.refresh()
                if m.status.unlockHours == h { update { $0.locksChosenAt = Date() } }
            }
            return
        }
        m.setHours(h)
        update { $0.locksChosenAt = Date() }
    }

    func keepHours() { update { $0.locksChosenAt = Date() } }

    func skip(_ s: SetupStep) {
        guard s.skippable else { return }
        picked = nil
        update { if !$0.skipped.contains(s.rawValue) { $0.skipped.append(s.rawValue) } }
    }

    /// Preferences, "Show again".
    func showAgain() {
        hiddenThisLaunch = false; picked = nil; collapsedAll = false
        update { $0.hidden = false; $0.finishedAt = nil; $0.shownAgain = true; $0.skipped = [] }
    }
}
