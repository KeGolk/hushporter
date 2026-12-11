import Foundation
import Testing
@testable import VaultCore

// M14: the Get Started card's logic. Every "done when" rule of the spec is one test; the end state, the metric stored
// locally, the "and N more" line, and the copy in both languages. All values below are made up in the test.

private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

private func agent(_ n: String, _ k: SetupAgentKind) -> SetupAgentFact { .init(name: n, kind: k) }

/// Facts for a Mac where every step is done.
private func allDone() -> SetupFacts {
    SetupFacts(record: SetupRecord(startedAt: t0, touchCheckedAt: t0.addingTimeInterval(60), firstCallAt: t0.addingTimeInterval(240),
                                   firstCall: .init(key: "GITHUB_TOKEN", program: "claude", host: "api.github.com"),
                                   backupAt: t0.addingTimeInterval(300), locksChosenAt: t0.addingTimeInterval(330)),
               storedKeys: 4, agents: [agent("Claude Code", .connected), agent("Cursor", .connected)])
}

struct SetupGuideTests {
    // MARK: done only when it is a fact

    @Test func aNewInstallHasSixOpenStepsAndTheFirstIsCurrent() {
        let r = SetupGuide.evaluate(SetupFacts(record: SetupRecord(startedAt: t0)))
        #expect(SetupStep.allCases.allSatisfy { r.mark($0) == .open })
        #expect(r.current == .touchID && r.doneCount == 0 && r.shows && !r.ended)
    }

    @Test func eachDoneWhenRuleIsItsOwnFact() {
        func done(_ f: SetupFacts, _ s: SetupStep) -> Bool { SetupGuide.evaluate(f).mark(s) == .done }
        let base = SetupFacts(record: SetupRecord(startedAt: t0))
        // 1 Touch ID: the date, nothing else.
        #expect(!done(base, .touchID))
        var f = base; f.record.touchCheckedAt = t0
        #expect(done(f, .touchID))
        // 2 keys: at least one stored value.
        #expect(!done(base, .keys))
        f = base; f.storedKeys = 1
        #expect(done(f, .keys))
        // 3 agents: one connected agent. A chip that will be added, is added by hand or has the mod off is not connected.
        for k in [SetupAgentKind.willAdd, .byHand, .modOff] {
            f = base; f.agents = [agent("Cursor", k)]
            #expect(!done(f, .agents), "\(k)")
        }
        f = base; f.agents = [agent("Cursor", .willAdd), agent("Zed", .byHand), agent("Claude Code", .connected)]
        #expect(done(f, .agents))
        // 4 call: a first call date at or after the start.
        #expect(!done(base, .call))
        f = base; f.record.firstCallAt = t0.addingTimeInterval(1)
        #expect(done(f, .call))
        f = base; f.record.firstCallAt = t0.addingTimeInterval(-1)
        #expect(!done(f, .call), "a call before setup started is not this setup's first call")
        // 5 backup: the card's own, or one seen in the audit log.
        #expect(!done(base, .backup))
        f = base; f.record.backupAt = t0
        #expect(done(f, .backup))
        f = base; f.backupSeenAt = t0
        #expect(done(f, .backup))
        // 6 locks: a pick.
        #expect(!done(base, .locks))
        f = base; f.record.locksChosenAt = t0
        #expect(done(f, .locks))
    }

    @Test func aStepThatDoesNotApplyIsNeverShownAsDone() {
        // A keychain-only Mac with no agents: nothing is done just because there is nothing to do.
        let r = SetupGuide.evaluate(SetupFacts(record: SetupRecord(startedAt: t0), storedKeys: 0, agents: []))
        #expect(r.doneCount == 0)
    }

    // MARK: skipping

    @Test func onlyAgentsCallAndBackupCanBeSkipped() {
        var f = SetupFacts(record: SetupRecord(startedAt: t0, skipped: SetupStep.allCases.map(\.rawValue)))
        var r = SetupGuide.evaluate(f)
        #expect(r.mark(.touchID) == .open && r.mark(.keys) == .open && r.mark(.locks) == .open)
        #expect(r.mark(.agents) == .skipped && r.mark(.call) == .skipped && r.mark(.backup) == .skipped)
        #expect(r.current == .touchID && !r.ended)
        // A skipped step that later becomes a fact is done, not skipped.
        f.agents = [agent("Cursor", .connected)]
        r = SetupGuide.evaluate(f)
        #expect(r.mark(.agents) == .done)
    }

    @Test func theCardEndsWhenEveryStepIsDoneOrSkipped() {
        var f = allDone()
        #expect(SetupGuide.evaluate(f).ended)
        #expect(SetupGuide.evaluate(f).doneCount == 6 && SetupGuide.evaluate(f).current == nil)
        // Skip step 4 and step 5 instead of doing them.
        f.record.firstCallAt = nil; f.record.firstCall = nil; f.record.backupAt = nil
        #expect(!SetupGuide.evaluate(f).ended)
        f.record.skipped = [SetupStep.call.rawValue, SetupStep.backup.rawValue]
        let r = SetupGuide.evaluate(f)
        #expect(r.ended && r.doneCount == 4 && r.current == nil)
    }

    @Test func theCurrentStepIsTheFirstOpenOne() {
        var f = SetupFacts(record: SetupRecord(startedAt: t0, touchCheckedAt: t0), storedKeys: 2)
        #expect(SetupGuide.evaluate(f).current == .agents)
        f.record.skipped = [SetupStep.agents.rawValue]
        #expect(SetupGuide.evaluate(f).current == .call)
        f.record.skipped.append(SetupStep.call.rawValue)
        #expect(SetupGuide.evaluate(f).current == .backup)
    }

    // MARK: when the card shows

    @Test func hiddenFinishedOrUnreadableMeansNoCard() {
        var f = SetupFacts(record: SetupRecord(startedAt: t0))
        #expect(SetupGuide.evaluate(f).shows)
        f.record.hidden = true
        #expect(!SetupGuide.evaluate(f).shows)
        f = SetupFacts(record: SetupRecord(startedAt: t0, finishedAt: t0))
        #expect(!SetupGuide.evaluate(f).shows)
        f = SetupFacts(record: SetupRecord(startedAt: t0), vaultReadable: false)
        #expect(!SetupGuide.evaluate(f).shows, "the red banner is the only message when the vault cannot be read")
    }

    @Test func anInstallThatAlreadyWorksNeverSeesTheCardUnlessAskedTo() {
        // Upgrade: keys stored, an agent connected, no setup record.
        var f = SetupFacts(record: SetupRecord(), storedKeys: 5, agents: [agent("Claude Code", .connected)])
        #expect(!SetupGuide.evaluate(f).shows)
        // Keys but no agent yet: the card helps.
        f.agents = [agent("Cursor", .willAdd)]
        #expect(SetupGuide.evaluate(f).shows)
        // Preferences, Show again.
        f.agents = [agent("Claude Code", .connected)]
        f.record.shownAgain = true
        #expect(SetupGuide.evaluate(f).shows)
        // A fresh install that is working by the time the window opens again still shows its end row.
        f = allDone()
        #expect(SetupGuide.evaluate(f).shows)
    }

    @Test func theClockStartsOnlyOnAFreshInstall() {
        #expect(SetupGuide.shouldStart(record: nil, storedKeys: 0))
        #expect(!SetupGuide.shouldStart(record: nil, storedKeys: 3), "an install with keys is not back-filled")
        #expect(!SetupGuide.shouldStart(record: SetupRecord(startedAt: t0), storedKeys: 0), "set once")
    }

    // MARK: the metric, kept locally

    @Test func minutesToFirstCallAreWholeMinutesFromStartToFirstCall() {
        func m(_ s: TimeInterval?, _ c: TimeInterval?) -> Int? {
            SetupRecord(startedAt: s.map { t0.addingTimeInterval($0) }, firstCallAt: c.map { t0.addingTimeInterval($0) }).minutesToFirstCall
        }
        #expect(m(0, 4 * 60) == 4)
        #expect(m(0, 4 * 60 + 59) == 4)
        #expect(m(0, 30) == 0)
        #expect(m(nil, 240) == nil, "no start: not measured")
        #expect(m(0, nil) == nil)
        #expect(m(300, 100) == nil, "a clock that ran backwards is not a time")
    }

    @Test func noteingTheFirstCallStoresNamesAndADateOnce() {
        let call = SetupFirstCall(key: "GITHUB_TOKEN", program: "/opt/homebrew/bin/claude", host: "api.github.com")
        let started = SetupRecord(startedAt: t0)
        let at = t0.addingTimeInterval(240)
        let r = SetupGuide.noting(call: call, at: at, in: started)
        #expect(r?.firstCallAt == at && r?.firstCall == call && r?.minutesToFirstCall == 4)
        #expect(SetupGuide.noting(call: call, at: at, in: r!) == nil, "the first call is the first call")
        #expect(SetupGuide.noting(call: call, at: t0.addingTimeInterval(-5), in: started) == nil, "before the start")
        #expect(SetupGuide.noting(call: call, at: at, in: SetupRecord()) == nil, "an install with no start is not measured")
        var skipped = started; skipped.skipped = [SetupStep.call.rawValue]
        #expect(SetupGuide.noting(call: call, at: at, in: skipped) == nil, "skipped: recorded as not measured")
    }

    @Test func onlyAnAllowedUseOfANamedKeyIsAProtectedCall() {
        #expect(SetupGuide.isProtectedCall(kind: "run", outcome: "allowed", key: "GITHUB_TOKEN"))
        #expect(SetupGuide.isProtectedCall(kind: "gate", outcome: "allowed", key: "GITHUB_TOKEN"))
        #expect(!SetupGuide.isProtectedCall(kind: "run", outcome: "refused", key: "GITHUB_TOKEN"))
        #expect(!SetupGuide.isProtectedCall(kind: "run", outcome: "allowed", key: nil))
        #expect(!SetupGuide.isProtectedCall(kind: "run", outcome: "allowed", key: ""))
        // "Test from here" and a store are the person's, not an agent's.
        #expect(!SetupGuide.isProtectedCall(kind: "check", outcome: "allowed", key: "GITHUB_TOKEN"))
        #expect(!SetupGuide.isProtectedCall(kind: "store", outcome: "allowed", key: "GITHUB_TOKEN"))
    }

    @Test func theStatusLineSaysDoneWithTheMeasuredMinutes() {
        #expect(SetupGuide.statusLine(nil) == nil)
        #expect(SetupGuide.statusLine(SetupRecord(startedAt: t0)) == "setup: not finished")
        #expect(SetupGuide.statusLine(SetupRecord(startedAt: t0, firstCallAt: t0.addingTimeInterval(240), finishedAt: t0)) == "setup: done, first protected call 4 min after install")
        #expect(SetupGuide.statusLine(SetupRecord(hidden: true)) == "setup: done")
    }

    @Test func theRecordDecodesFromAnOlderOrPartialPolicyAndRoundTrips() throws {
        // A policy saved by 0.4 has no `setup` at all.
        let old = #"{"unlockHours":8,"touchIDForSudo":true}"#
        let s = try JSONDecoder().decode(Policy.Settings.self, from: Data(old.utf8))
        #expect(s.setup == nil)
        // A partial record decodes with defaults, so a future field never fails a whole policy read.
        let partial = try JSONDecoder().decode(SetupRecord.self, from: Data(#"{"hidden":true}"#.utf8))
        #expect(partial.hidden && partial.skipped.isEmpty && partial.startedAt == nil)
        var set = Policy.Settings()
        set.setup = allDone().record
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        let back = try dec.decode(Policy.Settings.self, from: try enc.encode(set))
        #expect(back.setup == set.setup)
    }

    // MARK: the done lines

    @Test func theConnectedLineNamesTwoThenAndNMore() {
        let names = ["Claude Code", "Cursor", "Codex", "VS Code", "Gemini CLI", "Zed"]
        #expect(SetupCopy.connectedLine([]) == "")
        #expect(SetupCopy.connectedLine(Array(names.prefix(1))) == "Claude Code connected")
        #expect(SetupCopy.connectedLine(Array(names.prefix(2))) == "Claude Code and Cursor connected")
        #expect(SetupCopy.connectedLine(Array(names.prefix(3))) == "Claude Code, Cursor and 1 more connected")
        #expect(SetupCopy.connectedLine(Array(names.prefix(4))) == "Claude Code, Cursor and 2 more connected")
        #expect(SetupCopy.connectedLine(names) == "Claude Code, Cursor and 4 more connected")
        // VoiceOver hears every name when the shown line is shortened, and the shown line when it is not.
        #expect(SetupCopy.connectedSpoken(names) == "Claude Code, Cursor, Codex, VS Code, Gemini CLI, Zed connected")
        #expect(SetupCopy.connectedSpoken(Array(names.prefix(2))) == nil)
    }

    @Test func theConnectedLineInSerbianKeepsTheNamesAndTheCount() {
        let names = ["Claude Code", "Cursor", "Codex", "VS Code"]
        let line = Loc.text(plural: "%1$@, %2$@ and %lld more connected", names.count - 2, [names[0], names[1]], in: .serbianCyrillic)
        #expect(line == "Повезано: Claude Code, Cursor и још 2")
        #expect(Loc.text("%1$@ and %2$@ connected", ["A", "B"], in: .serbianLatin) == "Povezano: A i B")
    }

    @Test func everyStepHasADoneLineOnlyWhenItIsDone() {
        let f = allDone()
        let now = t0.addingTimeInterval(400)
        #expect(SetupCopy.doneLine(.touchID, facts: f, hours: 8, now: now) == "Touch ID works")
        #expect(SetupCopy.doneLine(.keys, facts: f, hours: 8, now: now) == "4 keys in your vault")
        #expect(SetupCopy.doneLine(.agents, facts: f, hours: 8, now: now) == "Claude Code and Cursor connected")
        #expect(SetupCopy.doneLine(.call, facts: f, hours: 8, now: now) == "Claude Code used GITHUB_TOKEN 4 min after install")
        #expect(SetupCopy.doneLine(.backup, facts: f, hours: 8, now: now) == "Backed up today")
        #expect(SetupCopy.doneLine(.locks, facts: f, hours: 8, now: now) == "Locks after 8 h")
        var one = f; one.storedKeys = 1
        #expect(SetupCopy.doneLine(.keys, facts: one, hours: 8, now: now) == "1 key in your vault")
        // A program that is not a known agent is "An agent", never a guess at a name.
        var other = f; other.record.firstCall = .init(key: "K_ONE", program: "/usr/bin/curl", host: nil)
        #expect(SetupCopy.doneLine(.call, facts: other, hours: 8, now: now) == "An agent used K_ONE 4 min after install")
        #expect(SetupCopy.doneLine(.backup, facts: SetupFacts(), hours: 8, now: now) == nil)
    }

    @Test func theEndLineSaysTheMinutesOrOffersTheLaterTry() {
        #expect(SetupCopy.endLine(allDone().record) == "Your first protected call came 4 min after install.")
        var quick = allDone().record; quick.firstCallAt = t0.addingTimeInterval(20)
        #expect(SetupCopy.endLine(quick) == "Your first protected call came under a minute after install.")
        var skipped = allDone().record; skipped.skipped = [SetupStep.call.rawValue]; skipped.firstCallAt = nil
        #expect(SetupCopy.endLine(skipped) == "Setup done. Try a protected call any time from Keys.")
        var unmeasured = allDone().record; unmeasured.startedAt = nil
        #expect(SetupCopy.endLine(unmeasured) == "Setup done. Try a protected call any time from Keys.")
    }

    @Test func backedUpSaysTodayYesterdayOrDays() {
        var cal = Calendar(identifier: .gregorian); cal.timeZone = TimeZone(identifier: "UTC")!
        let now = cal.date(from: DateComponents(year: 2027, month: 1, day: 10, hour: 9))!
        func day(_ back: Int, _ hour: Int = 20) -> Date { cal.date(byAdding: .day, value: -back, to: cal.date(bySettingHour: hour, minute: 0, second: 0, of: now)!)! }
        #expect(SetupCopy.backedUp(day(0, 1), now: now, calendar: cal) == "Backed up today")
        #expect(SetupCopy.backedUp(day(1), now: now, calendar: cal) == "Backed up yesterday")
        #expect(SetupCopy.backedUp(day(3), now: now, calendar: cal) == "Backed up 3 days ago")
        #expect(Loc.text(plural: "Backed up %lld days ago", 3, in: .serbianCyrillic) == "Копија је направљена пре 3 дана")
    }

    @Test func rowLabelsReadStepNumberTitleAndState() {
        #expect(SetupCopy.rowLabel(.agents, mark: .open, isCurrent: true, doneLine: nil) == "Step 3 of 6, Connect your agents, current")
        #expect(SetupCopy.rowLabel(.touchID, mark: .done, isCurrent: false, doneLine: "Touch ID works") == "Step 1 of 6, Check Touch ID, done, Touch ID works")
        #expect(SetupCopy.rowLabel(.call, mark: .open, isCurrent: false, doneLine: nil) == "Step 4 of 6, Watch a protected call, to do")
        #expect(SetupCopy.rowLabel(.backup, mark: .skipped, isCurrent: false, doneLine: nil) == "Step 5 of 6, Back up your vault, skipped")
        #expect(SetupCopy.progressSpoken(2) == "2 of 6 steps done")
        #expect(SetupCopy.progress(2) == "2 of 6")
        #expect(SetupCopy.chipSpoken(.init(name: "Cursor", kind: .willAdd)) == "Cursor, will be connected")
        #expect(SetupCopy.chipShown(.init(name: "Zed", kind: .byHand)) == "Zed, add by hand")
        #expect(SetupCopy.chipShown(.init(name: "Claude Code", kind: .modOff)) == "Claude Code, mod off")
    }

    // MARK: agents from a made-up home

    @Test func agentChipsComeFromThePlanAndSkipWhatIsNotInstalled() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("setup-agents-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: home) }
        func make(_ rel: String, _ text: String? = nil) throws {
            let u = home.appendingPathComponent(rel)
            try FileManager.default.createDirectory(at: text == nil ? u : u.deletingLastPathComponent(), withIntermediateDirectories: true)
            if let text { try text.write(to: u, atomically: true, encoding: .utf8) }
        }
        try make(".cursor")                                                          // installed, no config: will add
        try make(".codex/config.toml", "[mcp_servers.hushporter]\ncommand = \"x\"\n") // connected
        try make(".config/zed/settings.json", "// comment\n{ \"a\": 1 }\n")          // JSONC: by hand
        let plan = AgentConnect.plan(home: home, server: "/usr/local/libexec/hushporter/hushporter-mcp")
        let chips = SetupGuide.agentFacts(claude: .connected, plan: plan)
        #expect(chips.map(\.name) == ["Claude Code", "Cursor", "Codex", "Zed"])
        #expect(chips.map(\.kind) == [.connected, .willAdd, .connected, .byHand])
        #expect(chips.first { $0.name == "Zed" }?.snippet?.contains("context_servers") == true)
        // Claude Code not installed: no chip. Mod off: a chip that says so.
        #expect(SetupGuide.agentFacts(claude: .notInstalled, plan: plan).map(\.name) == ["Cursor", "Codex", "Zed"])
        #expect(SetupGuide.agentFacts(claude: .modOff, plan: []).first?.kind == .modOff)
    }

    @Test func claudeCodeIsConnectedWhenTheModIsEnabled() {
        let on = #"{"enabledPlugins":{"hushporter@hushporter":true}}"#
        let off = #"{"enabledPlugins":{"hushporter@hushporter":false}}"#
        #expect(SetupGuide.claudeCode(files: [:]) == .notInstalled)
        #expect(SetupGuide.claudeCode(files: ["~/.claude/settings.json": on]) == .connected)
        #expect(SetupGuide.claudeCode(files: ["~/.claude/settings.local.json": on, "~/.claude/settings.json": "{}"]) == .connected)
        #expect(SetupGuide.claudeCode(files: ["~/.claude/settings.json": off]) == .modOff)
        #expect(SetupGuide.claudeCode(files: ["~/.claude.json": "{}"]) == .modOff)
        #expect(SetupGuide.claudeCode(files: ["~/.claude/settings.json": "not json"]) == .modOff)
    }

    @Test func theCopiedPromptHoldsAKeyNameAndAHostOnly() {
        #expect(SetupGuide.prompt(key: "GITHUB_TOKEN", host: "api.github.com") == "Use GITHUB_TOKEN to show my GitHub username.")
        #expect(SetupGuide.prompt(key: "STRIPE_KEY", host: "api.stripe.com") == "Use STRIPE_KEY to make one read request to api.stripe.com and tell me the status.")
        #expect(SetupGuide.prompt(key: "K_ONE", host: nil) == "Use K_ONE once and tell me whether it worked.")
        #expect(SetupGuide.agentName(program: "/opt/homebrew/bin/claude") == "Claude Code")
        #expect(SetupGuide.agentName(program: "curl") == nil)
    }

    // MARK: found files

    @Test func foundFilesAreOneRowPerEnvFileAndOneForThePlainSecretsFolder() {
        func f(_ path: String, line: Int, status: SecretFinding.Status = .new, confidence: SecretFinding.Confidence = .shape) -> SecretFinding {
            SecretFinding(path: path, start: 0, end: 10, line: line, kind: "github token", name: "T\(line)", provider: nil, confidence: confidence, status: status)
        }
        var found: [SecretFinding] = []
        for (i, file) in ["a", "a", "b", "c", "d"].enumerated() { found.append(f("~/.secrets/\(file)", line: i + 1)) }
        found += [f("~/Projects/site/.env", line: 1), f("~/Projects/site/.env", line: 2), f("~/Projects/site/.env", line: 3)]
        found += [f("~/Projects/site/.env.production", line: 1)]
        found += [f("~/.npmrc", line: 1)]                                               // not KEY=value: left out
        found += [f("~/Projects/old/.env", line: 1, status: .testKey)]                  // a test key is not offered
        found += [f("~/Projects/old/.env", line: 2, confidence: .name)]                 // a name-only guess is not offered
        let rows = SetupFiles.rows(from: found)
        #expect(rows.map(\.display) == ["~/.secrets", "~/Projects/site/.env", "~/Projects/site/.env.production"])
        #expect(rows.map(\.keys) == [5, 3, 1] && rows.map(\.files) == [4, 1, 1])
        #expect(rows[0].paths == ["~/.secrets/a", "~/.secrets/b", "~/.secrets/c", "~/.secrets/d"])
        #expect(SetupCopy.fileDetail(rows[0]) == "5 keys in 4 files" && SetupCopy.fileDetail(rows[1]) == "3 keys")
        #expect(SetupFiles.total(rows) == 9)
        var unchecked = rows; unchecked[0].checked = false
        #expect(SetupFiles.total(unchecked) == 4)
        #expect(SetupFiles.movedCount("moved 12 keys: A B C") == 12 && SetupFiles.movedCount("moved 1 keys: A") == 1)
        #expect(SetupFiles.movedCount("skipped: x") == nil && SetupFiles.movedCount("moved many keys") == nil)
    }

    // MARK: copy in both languages

    @Test func everyCardStringHasBothSerbianTexts() {
        for lang in ["sr-Cyrl", "sr-Latn"] {
            let table = StringsData.simple[lang, default: [:]]
            for k in SetupCopy.keys {
                guard let v = table[k] else { Issue.record("\(lang) has no text for \"\(k)\""); continue }
                #expect(!v.isEmpty && v != k, "\(lang) \"\(k)\" is not translated")
            }
            let plurals = StringsData.plural[lang, default: [:]]
            for k in SetupCopy.pluralKeys {
                for form in ["one", "few", "other"] { #expect(plurals[k]?[form] != nil, "\(lang) \"\(k)\" has no \(form)") }
            }
        }
        let en = StringsData.plural["en", default: [:]]
        for k in SetupCopy.pluralKeys { for form in ["one", "other"] { #expect(en[k]?[form] != nil, "en \"\(k)\" has no \(form)") } }
    }

    @Test func theCardReadsInSerbianInBothScripts() {
        #expect(Loc.text(SetupStep.agents.titleKey, in: .serbianCyrillic) == "Повежите своје агенте")
        #expect(Loc.text(SetupStep.agents.titleKey, in: .serbianLatin) == "Povežite svoje agente")
        #expect(Loc.text(plural: "Connect %lld agents", 3, in: .serbianLatin) == "Poveži 3 agenta")
        #expect(Loc.text(plural: "Connect %lld agents", 5, in: .serbianCyrillic) == "Повежи 5 агената")
        #expect(Loc.text(plural: "%lld keys in your vault", 22, in: .serbianCyrillic) == "22 кључа у вашем сефу")
        #expect(Loc.text("Step %1$@ of 6, %2$@, %3$@", ["3", "Повежите своје агенте", "тренутни"], in: .serbianCyrillic) == "Корак 3 од 6, Повежите своје агенте, тренутни")
    }

    @Test func theEnglishCopyUsesNoEmDashNoArrowAndSaysClickNotTap() {
        let all = SetupCopy.keys + SetupCopy.pluralKeys
        for k in all {
            #expect(!k.contains("—") && !k.contains("–") && !k.contains("→") && !k.contains("->"), "\(k)")
            #expect(!k.lowercased().contains("tap "), "\(k)")
        }
        for lang in ["sr-Cyrl", "sr-Latn"] {
            for v in StringsData.simple[lang, default: [:]].filter({ SetupCopy.keys.contains($0.key) }).values {
                #expect(!v.contains("—") && !v.contains("→"), "\(v)")
            }
        }
    }
}

// MARK: the leak check, with its positive control

/// A planted value made at run time, in a made-up home: a `.env` in a project and a file of the plain-secrets folder.
/// Everything the card builds from what it found (rows, labels, record, a11y text) is serialised and searched for it.
struct SetupLeakTests {
    static func planted() -> String {
        let chars = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        return "ghp_" + String((0..<36).map { _ in chars.randomElement()! })
    }

    @Test func noValueReachesAnythingTheCardBuildsOrWrites() throws {
        let value = Self.planted()
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("setup-leak-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: home) }
        let fm = FileManager.default
        try fm.createDirectory(at: home.appendingPathComponent(".secrets"), withIntermediateDirectories: true)
        try fm.createDirectory(at: home.appendingPathComponent("Projects/site"), withIntermediateDirectories: true)
        let secretFile = home.appendingPathComponent(".secrets/github"), envFile = home.appendingPathComponent("Projects/site/.env")
        try "GITHUB_TOKEN=\(value)\n".write(to: secretFile, atomically: true, encoding: .utf8)
        try "SITE_TOKEN=\(value)\nPORT=3000\n".write(to: envFile, atomically: true, encoding: .utf8)

        // Positive control 1: the checker finds the value where it is, in both files.
        func holds(_ text: String) -> Bool { text.contains(value) }
        let secretText = try String(contentsOf: secretFile, encoding: .utf8), envText = try String(contentsOf: envFile, encoding: .utf8)
        #expect(holds(secretText) && holds(envText))

        // The real scan, in this process, over the made-up home.
        let key = Data((0..<32).map { UInt8($0 &* 5 &+ 1) })
        // The card looks in the plain-secrets folder and in folders the person picks, never the whole home folder.
        let result = try FindScan.run(home: home.path, scope: .folders([secretFile.deletingLastPathComponent().path, envFile.deletingLastPathComponent().path]), key: key) {
            try FindCore.run(files: $0, key: key)
        }
        var shown = result.findings
        for i in shown.indices { shown[i].path = FindReport.display(shown[i].path) }
        #expect(!result.findings.isEmpty, "the scan found the planted token, so the control below means something")
        let rows = SetupFiles.rows(from: shown)
        #expect(rows.map(\.display).sorted() == ["~/.secrets", "~/Projects/site/.env"], "\(rows.map(\.display))")

        // Everything the card makes from it: the found findings as JSON, the rows, every label, the record, the a11y text.
        var out: [String] = []
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        out.append(String(decoding: try enc.encode(shown), as: UTF8.self))
        for r in rows { out += [r.display, SetupCopy.fileDetail(r)] + r.paths }
        out.append(SetupCopy.moveButton(SetupFiles.total(rows))); out.append(SetupCopy.moved(SetupFiles.total(rows)))
        let facts = SetupFacts(record: SetupRecord(startedAt: Date(), touchCheckedAt: Date(),
                                                   firstCallAt: Date(), firstCall: .init(key: "SITE_TOKEN", program: "claude", host: "api.github.com")),
                               storedKeys: 2, agents: [.init(name: "Claude Code", kind: .connected)])
        let res = SetupGuide.evaluate(facts)
        for s in SetupStep.allCases {
            out += [SetupCopy.title(s), SetupCopy.line(s), SetupCopy.rowLabel(s, mark: res.mark(s), isCurrent: res.current == s,
                                                                                doneLine: SetupCopy.doneLine(s, facts: facts, hours: 8, now: Date())) ]
        }
        out.append(SetupCopy.endLine(facts.record)); out.append(SetupGuide.prompt(key: "SITE_TOKEN", host: "api.github.com"))
        out.append(String(decoding: try enc.encode(facts.record), as: UTF8.self))
        out.append(SetupGuide.statusLine(facts.record) ?? "")
        for text in out { #expect(!holds(text), "a value is in: \(text.prefix(80))") }

        // Positive control 2: the same check finds it when a string is made to carry it.
        #expect(holds(SetupCopy.fileDetail(rows[0]) + " " + value))
        #expect(holds(String(decoding: try enc.encode(SetupFirstCall(key: value)), as: UTF8.self)))
    }
}
