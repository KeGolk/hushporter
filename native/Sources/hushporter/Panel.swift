import AppKit
import SwiftUI
import VaultCore

/// Hosts one SwiftUI view in a floating native panel and runs until it answers or times out.
@MainActor
enum PanelHost {
    static func run<V: View>(width: CGFloat = 380, timeout: TimeInterval = 290, touchWatch: (TouchWatch, TimeInterval)? = nil,
                             _ make: (@escaping (String?) -> Void) -> V) -> String? {
        PanelGuard.check("a panel")
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        var answer: String?
        var done = false
        let finish: (String?) -> Void = { value in
            guard !done else { return }
            done = true
            answer = value
            app.stopModal()
        }
        PanelHost.installEditMenu(app)
        let host = NSHostingView(rootView: make(finish).frame(width: width))
        let panel = ActivatingPanel(contentRect: NSRect(origin: .zero, size: host.fittingSize),
                            styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
        panel.titlebarAppearsTransparent = true
        panel.titleVisibility = .hidden
        [.closeButton, .miniaturizeButton, .zoomButton].forEach { panel.standardWindowButton($0)?.isHidden = true }
        panel.isMovableByWindowBackground = true
        panel.level = .modalPanel
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.sharingType = .none   // H6: kept out of older screen-capture APIs (ScreenCaptureKit on 15+ ignores this)
        panel.contentView = host
        panel.setContentSize(host.fittingSize)
        panel.center()
        panel.animationBehavior = .none   // a close animation would freeze half done if the caller blocks next
        panel.becomesKeyOnlyIfNeeded = false
        shownPanel = panel
        focus(panel)
        let timer = Timer(timeInterval: timeout, repeats: false) { _ in MainActor.assumeIsolated { finish(nil) } }
        RunLoop.main.add(timer, forMode: .common)
        // A Touch ID panel that has started no evaluation `after` seconds in says what to do (TouchWatch).
        var watchTimer: CFRunLoopTimer?
        if let (watch, after) = touchWatch {
            let base = TouchWatch.evaluations
            let t = CFRunLoopTimerCreateWithHandler(nil, CFAbsoluteTimeGetCurrent() + after, 0.25, 0, 0) { timer in
                MainActor.assumeIsolated {
                    guard !done else { return }
                    // Touch ID started (after a click, or late): the line goes and the watch ends.
                    if TouchWatch.evaluations != base {
                        if watch.line != nil { TouchApproval.log("touch id started; the line is gone") }
                        watch.line = nil
                        CFRunLoopTimerInvalidate(timer)
                        return
                    }
                    let line = NSApp.isActive ? L("Touch ID did not start. Use your password instead.") : L("Click this panel, then touch")
                    if watch.line != line { TouchApproval.log(NSApp.isActive ? "touch id did not start" : "touch id waits for a click") }
                    watch.line = line
                }
            }
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, .commonModes)
            watchTimer = t
        }
        app.runModal(for: panel)
        timer.invalidate()
        if let watchTimer { CFRunLoopTimerInvalidate(watchTimer) }
        touchWatch?.0.closed = true
        panel.orderOut(nil)
        // The view goes with the panel, so nothing in it (a Touch ID glyph, its observers) outlives the answer.
        panel.contentView = nil
        if shownPanel === panel { shownPanel = nil }
        waitGone(panel)
        return answer
    }

    /// The panel on screen now, or nil. Not `NSApp.windows.first { $0 is ActivatingPanel }`: an answered panel stays in
    /// that list, so once a process had shown two (the gate's key approval, then an approval card) Touch ID's refocus
    /// ordered the first one back in, empty (2026-11-11, `hushporter gate`). scripts/panelcheck, serve-selftest.
    private static weak var shownPanel: NSWindow?
    static var shown: NSWindow? {
        #if DEBUG
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_FOCUS_FIRST"] == "1" { return NSApp.windows.first { $0 is ActivatingPanel } }   // the check's control
        #endif
        return shownPanel
    }

    /// Runs `body` on the main thread after `delay`, from the main run loop and never from the main dispatch queue.
    /// A panel run from inside a DispatchQueue.main block holds that queue for the panel's whole life: the queue is
    /// serial and the panel's nested run loop does not drain it again. Every main-queue hop inside the panel then
    /// waited for its end, so the gate's approval card never armed Touch ID and could only time out (2026-12-08,
    /// 0.5.0-rc.3 live; scripts/panelcheck, card-selftest). Show a panel from another thread or a callback with this,
    /// never with DispatchQueue.main or a MainActor Task. Safe to call from any thread.
    nonisolated static func onMain(after delay: TimeInterval = 0, _ body: @escaping @MainActor () -> Void) {
        #if DEBUG
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_MAIN_QUEUE"] == "1" {   // the checks' control: the old way
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) { MainActor.assumeIsolated(body) }
            return
        }
        #endif
        onRunLoop(after: delay, body)
    }

    /// `onMain` without the checks' control: a run-loop timer in the common modes (the modal panel mode included).
    nonisolated static func onRunLoop(after delay: TimeInterval, _ body: @escaping @MainActor () -> Void) {
        let t = CFRunLoopTimerCreateWithHandler(nil, CFAbsoluteTimeGetCurrent() + max(delay, 0), 0, 0, 0) { _ in
            MainActor.assumeIsolated(body)
        }
        CFRunLoopAddTimer(CFRunLoopGetMain(), t, .commonModes)
        CFRunLoopWakeUp(CFRunLoopGetMain())
    }

    /// Touch ID reports only to the active app, and the glyph needs the panel key. Cooperative activate() (macOS 14+)
    /// alone showed the panel but left the browser active, so the touch went nowhere until the panel was clicked:
    /// ask both ways, then bring the panel to the front and make it key.
    static func focus(_ panel: NSWindow?) {
        if #available(macOS 14, *) { NSApp.activate() }
        if !NSApp.isActive { NSApp.activate(ignoringOtherApps: true) }
        panel?.orderFrontRegardless()
        panel?.makeKeyAndOrderFront(nil)
    }

    /// The panel is off screen only once the window server says so. The caller often blocks the main thread next
    /// (Spawn.run waits in waitpid for the gate's whole life), so without a turn of the run loop the answered panel
    /// stayed on screen, frozen, until the process ended (2026-10-29, `hushporter gate`). At most 1 s.
    static func waitGone(_ panel: NSWindow) {
        #if DEBUG
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_PANEL_NO_WAIT"] == "1" { return }   // the check's control
        #endif
        let end = Date().addingTimeInterval(1)
        while Date() < end {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            let on = (CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? [])
                .contains { ($0[kCGWindowNumber as String] as? Int) == panel.windowNumber }
            if !on { return }
        }
    }

    #if DEBUG
    /// scripts/panelcheck: a real panel answered after 0.5 s, then a blocking wait like Spawn.run's.
    static func selftest() -> Never {
        _ = run(width: 300) { finish in
            Text("Hushporter panel check").padding(30)
                .onAppear { DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { finish("ok") } }
        }
        print("answered pid \(getpid())"); fflush(stdout)
        sleep(3)
        exit(0)
    }

    /// scripts/panelcheck: the order `hushporter gate` uses. A panel answered before the app runs (the gate's key
    /// approval), then the AppKit run loop for good (ApproverPanel.serve), then a card shown from it and answered.
    /// Prints this process's on-screen windows at each step: numbers only, never an image.
    static func serveSelftest() -> Never {
        let say = { (s: String) in print(s); fflush(stdout) }
        let onScreen = { () -> [Int] in
            (CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? [])
                .filter { ($0[kCGWindowOwnerPID as String] as? Int) == Int(getpid()) && ($0[kCGWindowAlpha as String] as? Double ?? 0) > 0.01
                          && ($0[kCGWindowLayer as String] as? Int ?? 0) >= 0 && (($0[kCGWindowBounds as String] as? [String: Any])?["Width"] as? Double ?? 0) > 100 }
                .compactMap { $0[kCGWindowNumber as String] as? Int }
        }
        let panel = { (label: String) in
            let touch = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_SERVE_TOUCH"] == "1"
            _ = run(width: 300) { finish in
                VStack {
                    Text("Hushporter \(label) check")
                    if touch { TouchApproval(reason: "check the Hushporter panel") { _ in finish("touched") } }
                }.padding(30)
                    .onAppear {
                        // One refocus while the card is up, as Touch ID's paths do (start() on an inactive app, a
                        // failed touch). The focus-first control used to get one only because the app stayed inactive
                        // while the starved 0.5.0-rc.3 card waited 290 s; now it is made, so the check is not luck.
                        if label == "card" { DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { PanelHost.focus(PanelHost.shown) } }
                        DispatchQueue.main.asyncAfter(deadline: .now() + (touch ? 1.5 : 0.4)) { finish("ok") }
                    }
            }
        }
        let all = { NSApp.windows.map { "\($0.windowNumber):\(type(of: $0)):vis=\($0.isVisible):w=\(Int($0.frame.width)):content=\($0.contentView != nil)" }.joined(separator: " ") }
        panel("start")
        say("start answered windows=\(onScreen()) app=\(all())")
        // As ApproverPanel.presenter shows a card: from the run loop (PanelHost.onMain).
        PanelHost.onMain(after: 1) {
            say("serving windows=\(onScreen())")
            panel("card")
            say("card answered windows=\(onScreen()) app=\(all())")
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                MainActor.assumeIsolated { say("after card windows=\(onScreen()) app=\(all())"); exit(0) }
            }
        }
        ApproverPanel.serve()
    }

    /// scripts/panelcheck: a Touch ID panel (no vault item, no value) that logs app activation, the key window and each
    /// evaluation's start and end, with times, then gives up after HUSHPORTER_TEST_TOUCH_SECONDS (default 8).
    static func touchSelftest() -> Never {
        let t0 = Date()
        let say = { (s: String) in print(String(format: "%6.2f ", Date().timeIntervalSince(t0)) + s); fflush(stdout) }
        TouchApproval.trace = say
        for (n, name) in [(NSApplication.didBecomeActiveNotification, "app active"), (NSApplication.didResignActiveNotification, "app inactive"),
                          (NSWindow.didBecomeKeyNotification, "window key"), (NSWindow.didResignKeyNotification, "window not key")] {
            NotificationCenter.default.addObserver(forName: n, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { say("\(name) active=\(NSApp.isActive) key=\(NSApp.keyWindow != nil)") }
            }
        }
        // What the glyph draws, from our own view (no screen capture): how many of its pixels are not clear. 0 is a
        // blank glyph; other counts change with its animation, so they do not tell a live glyph from an idle one.
        let drawn = { () -> Int in
            guard let v = TouchGlyph.shown, v.bounds.width > 0, let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds) else { return -1 }
            v.cacheDisplay(in: v.bounds, to: rep)
            var n = 0
            for x in 0..<rep.pixelsWide { for y in 0..<rep.pixelsHigh where (rep.colorAt(x: x, y: y)?.alphaComponent ?? 0) > 0.1 { n += 1 } }
            return n
        }
        var last = -2
        let probe = Timer(timeInterval: 0.25, repeats: true) { _ in
            MainActor.assumeIsolated { let n = drawn(); if n != last { last = n; say("glyph pixels=\(n) active=\(NSApp.isActive) key=\(NSApp.keyWindow != nil) front=\(NSWorkspace.shared.frontmostApplication?.processIdentifier == getpid() ? "us" : NSWorkspace.shared.frontmostApplication?.localizedName ?? "?")") } }
        }
        RunLoop.main.add(probe, forMode: .common)
        RunLoop.main.add(probe, forMode: .modalPanel)
        // HUSHPORTER_TEST_TOUCH_FAIL=S: after S seconds, a touch that is not recognised.
        if let f = Double(ProcessInfo.processInfo.environment["HUSHPORTER_TEST_TOUCH_FAIL"] ?? "") {
            let fail = Timer(timeInterval: f, repeats: false) { _ in MainActor.assumeIsolated { say("wrong finger"); TouchApproval.failNow?() } }
            RunLoop.main.add(fail, forMode: .common)
            RunLoop.main.add(fail, forMode: .modalPanel)
        }
        // HUSHPORTER_TEST_TOUCH_CLICK=S: after S seconds, what a click on the panel does (ActivatingPanel.sendEvent).
        if let c = Double(ProcessInfo.processInfo.environment["HUSHPORTER_TEST_TOUCH_CLICK"] ?? "") {
            let click = Timer(timeInterval: c, repeats: false) { _ in
                MainActor.assumeIsolated {
                    say("click")
                    if let w = PanelHost.shown { w.sendEvent(NSEvent.mouseEvent(with: .leftMouseDown, location: NSPoint(x: 10, y: 10), modifierFlags: [], timestamp: 0, windowNumber: w.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1)!) }
                }
            }
            RunLoop.main.add(click, forMode: .common)
            RunLoop.main.add(click, forMode: .modalPanel)
        }
        let front = NSWorkspace.shared.frontmostApplication?.localizedName ?? "?"
        say("show; frontmost before: \(front)")
        let env = ProcessInfo.processInfo.environment
        let secs = Double(env["HUSHPORTER_TEST_TOUCH_SECONDS"] ?? "") ?? 8
        // HUSHPORTER_TEST_TOUCH_PANELS=2: a second panel later in the same process (unlock, then approval), after a
        // pause of HUSHPORTER_TEST_TOUCH_GAP seconds in which another app may take the front.
        for i in 0..<(Int(env["HUSHPORTER_TEST_TOUCH_PANELS"] ?? "") ?? 1) {
            if i > 0 {
                RunLoop.main.run(until: Date().addingTimeInterval(Double(env["HUSHPORTER_TEST_TOUCH_GAP"] ?? "") ?? 2))
                say("show panel \(i + 1); frontmost before: \(NSWorkspace.shared.frontmostApplication?.localizedName ?? "?")")
            }
            let r = run(width: 400, timeout: secs) { finish in
                TouchApproval(reason: "check the Hushporter panel", armAfter: Double(env["HUSHPORTER_TEST_TOUCH_ARM"] ?? "") ?? 0) { _ in finish("touched") }.padding(20)
            }
            say("end \(r ?? "timed out"); frontmost: \(NSWorkspace.shared.frontmostApplication?.localizedName ?? "?")")
            // Evaluations still running once the panel is gone.
            RunLoop.main.run(until: Date().addingTimeInterval(0.5))
            say("after panel \(i + 1): live=\(TouchApproval.live)")
        }
        exit(0)
    }

    /// scripts/panelcheck: the gate's approval card end to end in this process, with no gate, no vault item and no
    /// value. The real ApproverListener and the real ApproverPanel.presenter (ApprovalCardView, its TouchApproval with
    /// the arm delay), and one made-up card POSTed to it over loopback the way the gate posts it. Prints, in seconds
    /// from the start, when the card shows and each Touch ID evaluation's start and end. Half a second into the first
    /// evaluation, or after HUSHPORTER_TEST_CARD_SECONDS (default 8) without one, it closes the card unanswered and
    /// prints the listener's answer (408). 2026-12-08: the card's Touch ID never started in 0.5.0-rc.3 and every card
    /// timed out, which serve-selftest could not see. Never touch this panel.
    static func cardSelftest() -> Never {
        let t0 = Date()
        let say = { @Sendable (s: String) in print(String(format: "%.2f ", Date().timeIntervalSince(t0)) + s); fflush(stdout) }
        nonisolated(unsafe) var firstEval: Date?
        TouchApproval.trace = { line in
            if line.hasPrefix("evaluate start"), firstEval == nil { firstEval = Date() }
            say(line)
        }
        let limit = Double(ProcessInfo.processInfo.environment["HUSHPORTER_TEST_CARD_SECONDS"] ?? "") ?? 8
        // HUSHPORTER_TEST_CARD_CLOSE_AT: close the card this many seconds in whatever happened (before its arm, as a
        // quick Deny would); the run then waits past the arm to show nothing starts.
        let closeAt = Double(ProcessInfo.processInfo.environment["HUSHPORTER_TEST_CARD_CLOSE_AT"] ?? "")
        guard let token = ApproverPanel.newToken() else { exit(1) }
        let card = ApprovalCard(name: "HP_CARD_CHECK", consumer: "local", method: "POST", origin: "https://example.com",
                                path: "/card-check", bodySHA256: String(repeating: "0", count: 64), bodyBytes: 0, agentSays: nil)
        let presenter: ApproverListener.Presenter = { c, seconds, done in
            say("card shows")
            ApproverPanel.presenter(c, seconds) { choice in say("card closed \(choice)"); done(choice) }
        }
        let port: Int
        do {
            let listener = try ApproverListener(token: token, presenter: presenter)
            port = try listener.start()
            ApproverPanel.listener = listener
        } catch { say("listener failed: \(error)"); exit(1) }
        // Closes the card from its own run-loop timer, as nobody answering it would.
        nonisolated(unsafe) var closed = false
        let watch = CFRunLoopTimerCreateWithHandler(nil, CFAbsoluteTimeGetCurrent() + 0.1, 0.1, 0, 0) { _ in
            MainActor.assumeIsolated {
                guard !closed, PanelHost.shown != nil else { return }
                let late = Date().timeIntervalSince(t0) > limit
                let early = closeAt.map { Date().timeIntervalSince(t0) > $0 } ?? false
                guard late || early || (closeAt == nil && (firstEval.map { Date().timeIntervalSince($0) > 0.5 } ?? false)) else { return }
                closed = true
                say(early ? "closing the card early" : late && firstEval == nil ? "no evaluation in \(Int(limit)) s; closing the card" : "closing the card")
                NSApp.stopModal()
            }
        }
        CFRunLoopAddTimer(CFRunLoopGetMain(), watch, .commonModes)
        let body: [String: Any] = ["name": card.name, "consumer": card.consumer, "method": card.method, "origin": card.origin,
                                   "path": card.path, "body_sha256": card.bodySHA256, "body_bytes": card.bodyBytes,
                                   "agent_says": NSNull(), "exposure": card.exposure, "digest": card.digest]
        var req = URLRequest(url: URL(string: "http://127.0.0.1:\(port)" + ApproverLink.path(token: token))!)
        req.httpMethod = "POST"
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        req.timeoutInterval = limit + 30
        URLSession.shared.dataTask(with: req) { _, resp, err in
            say("answer \((resp as? HTTPURLResponse)?.statusCode ?? 0)\(err.map { " \($0.localizedDescription)" } ?? "")")
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) { say("done"); exit(0) }
        }.resume()
        say("serving")
        ApproverPanel.serve()
    }

    /// scripts/termcheck: a panel never answered, then the program, as `run` and `gate` do after an approval.
    static func selftestThenSpawn(_ argv: [String]) -> Never {
        TermBeforeStart.arm { print("cancelled"); fflush(stdout) }
        print("waiting pid \(getpid())"); fflush(stdout)
        _ = run(width: 300, timeout: 30) { _ in Text("Hushporter termination check").padding(30) }
        exit(Spawn.run(program: argv[0], args: Array(argv.dropFirst()), argv0: argv[0], secrets: [], stdin: nil))
    }
    #endif

    /// An accessory app has no menu bar, and without an Edit menu Cmd-V, Cmd-C, Cmd-X, Cmd-A and Cmd-Z reach no text
    /// field (only right-click Paste worked; Ivan, 2026-10-24). The menu stays invisible; its key equivalents work.
    static func installEditMenu(_ app: NSApplication) {
        guard app.mainMenu == nil else { return }
        let edit = NSMenu(title: "Edit")
        for (title, action, key) in [("Undo", "undo:", "z"), ("Redo", "redo:", "Z"), ("Cut", "cut:", "x"), ("Copy", "copy:", "c"),
                                     ("Paste", "paste:", "v"), ("Select All", "selectAll:", "a")] {
            edit.addItem(NSMenuItem(title: title, action: Selector(action), keyEquivalent: key))
        }
        let item = NSMenuItem(title: "Edit", action: nil, keyEquivalent: "")
        item.submenu = edit
        let main = NSMenu()
        main.addItem(item)
        app.mainMenu = main
    }
}

/// A first click on the panel of an app that is not active can be taken as a window drag (the panel moves by its
/// background) and leave the app inactive, so Touch ID never arms and typing goes nowhere. Every click activates.
final class ActivatingPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }
    /// A click anywhere on the panel, the Touch ID box included, focuses it; TouchApproval then starts a fresh
    /// evaluation if none runs (it listens for the app becoming active and the panel becoming key).
    override func sendEvent(_ event: NSEvent) {
        if event.type == .leftMouseDown || event.type == .rightMouseDown, !NSApp.isActive || !isKeyWindow {
            PanelHost.focus(self)
        }
        super.sendEvent(event)
    }
}

struct AskView: View {
    let asker: Asker
    let prompt: String
    let rootCommand: String?
    let claudeRan: String?
    /// sudo with the Mac password stored in the vault: Touch ID releases it.
    let touchID: Bool
    let finish: (String?) -> Void

    @State private var text = ""
    @State private var usePassword = false
    @State private var remember = true
    @State private var note: String?
    @FocusState private var focused: Bool

    private var kind: PromptKind { PromptKind.of(prompt) }
    private var showTouchID: Bool { touchID && !usePassword }

    private var subtitle: String {
        switch asker {
        case .sudo: return showTouchID ? "Touch ID approves this one command. Your password goes straight to sudo." : "Enter your Mac password. It goes straight to sudo, for this one command."
        default: return Display.safe(prompt.trimmingCharacters(in: .whitespaces))
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            BrandTile().padding(.top, 26)
            Text(asker.title)
                .font(.system(size: 15, weight: .semibold)).multilineTextAlignment(.center)
                .padding(.top, 16).padding(.horizontal, 28)
            Text(subtitle)
                .font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 4).padding(.horizontal, 28)

            DetailCard {
                if let rootCommand {
                    DetailRow(label: asker == .sudo ? "Runs as root" : "Command") {
                        Text(verbatim: Display.safe(rootCommand)).font(.system(size: 12, design: .monospaced))
                            .fixedSize(horizontal: false, vertical: true).lineLimit(6).textSelection(.enabled)
                    }
                    Divider().padding(.leading, 14)
                }
                DetailRow(label: "Requested by") {
                    HStack(spacing: 5) {
                        Image(systemName: "checkmark.seal.fill").foregroundStyle(.green)
                        Text(verbatim: Display.safe(asker.label)).font(.system(size: 12))
                    }
                }
                if let claudeRan, claudeRan != rootCommand {
                    Divider().padding(.leading, 14)
                    DetailRow(label: "Claude ran") {
                        Text(verbatim: Display.safe(claudeRan)).font(.system(size: 12, design: .monospaced))
                            .fixedSize(horizontal: false, vertical: true).lineLimit(6).textSelection(.enabled)
                    }
                }
            }
            .padding(.horizontal, 20).padding(.top, 18)

            if showTouchID {
                TouchApproval(reason: "run a command as administrator", passwordPlaceholder: "Mac password", checkPassword: { _ in true }) { r in
                    switch r {
                    case .touch:
                        if let pw = Store.value(MacPassword.account) { finish(pw) } else { usePassword = true; note = "No stored password. Type it once." }
                    case .password(let pw): finish(pw)
                    }
                }
                .padding(.horizontal, 20).padding(.top, 16)
                Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                    .padding(.horizontal, 20).padding(.top, 10)
            } else {
                Group {
                    if kind == .secret {
                        SecureField(asker == .sudo ? "Mac password" : "Password", text: $text)
                    } else {
                        TextField("Answer", text: $text)
                    }
                }
                .focused($focused)
                .field(focused: focused)
                .onSubmit(submit)
                .padding(.horizontal, 20).padding(.top, 16)
                .accessibilityLabel(asker == .sudo ? "Mac password" : Display.safe(prompt))
                if asker == .sudo && !touchID && Auth.hasBiometrics {
                    Toggle("Use Touch ID next time", isOn: $remember)
                        .font(.system(size: 12)).toggleStyle(.checkbox)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 22).padding(.top, 10)
                }
                if let note { Text(note).font(.system(size: 11)).foregroundStyle(.red).padding(.top, 10) }
                HStack(spacing: 10) {
                    Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                    Button(action: submit) {
                        HStack(spacing: 6) {
                            Image(systemName: "checkmark.shield.fill").font(.system(size: 13, weight: .semibold))
                            Text("Allow")
                        }
                    }
                    .buttonStyle(CapsuleButton(prominent: true)).keyboardShortcut(.defaultAction)
                }
                .padding(.horizontal, 20).padding(.top, 14)
            }
            Color.clear.frame(height: 20)
        }
        .onAppear { focused = true }
    }

    private func submit() {
        guard !text.isEmpty else { return }
        if asker == .sudo && !touchID && remember && Auth.hasBiometrics {
            // Kept only if macOS confirms it is the Mac password; a typo is never stored.
            if Auth.isMacPassword(text) { try? Store.put(MacPassword.account, text) }
        }
        finish(text)
    }
}

enum MacPassword {
    static let account = "MAC_PASSWORD"
}
