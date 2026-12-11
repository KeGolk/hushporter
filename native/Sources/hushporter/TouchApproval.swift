import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI
import VaultCore

/// The fingerprint glyph inside our own panel (LocalAuthenticationEmbeddedUI): Touch ID starts the moment the panel
/// shows, there is nothing to click and no second system popup. "Use password instead" swaps in a field in the same
/// panel; `checkPassword` decides what a typed password must be (the Mac password, verified by Open Directory, or for
/// sudo whatever sudo itself will check).
struct TouchApproval: View {
    let reason: String
    /// A destructive approval (deleting the vault): the button and the Touch ID box in red.
    var destructive = false
    var passwordPlaceholder = L("Mac password")
    /// What the box says a touch does ("Touch ID to approve 5 reads"); also its accessibility label.
    var label = L("Touch ID to approve")
    var checkPassword: (String) -> Bool = Auth.isMacPassword
    /// Item 5: seconds before Touch ID arms (an approval card waits, so a finger already on the sensor does not
    /// approve it), and whether a match too soon after arming asks for a fresh touch.
    var armAfter: TimeInterval = 0
    /// Set by PanelHost.run when Touch ID has not started in time (`TouchWatch`); shown under the box.
    @ObservedObject var watch = TouchWatch()
    var refuseTooFast = false
    /// true when Touch ID matched; for a typed password, the password itself.
    let done: (TouchResult) -> Void

    enum TouchResult { case touch, password(String) }

    #if DEBUG
    /// scripts/panelcheck: every evaluation start and end, by time. Never a value.
    nonisolated(unsafe) static var trace: ((String) -> Void)?
    /// scripts/panelcheck: end the running evaluation as a touch that was not recognised (a wrong finger).
    nonisolated(unsafe) static var failNow: (() -> Void)?
    /// scripts/panelcheck: evaluations running now, across every panel of the process.
    nonisolated(unsafe) static var live = 0
    #endif
    static func log(_ s: @autoclosure () -> String) {
        #if DEBUG
        trace?(s())
        #endif
    }

    @State private var context = LAContext()
    @State private var usePassword = !Auth.hasBiometrics
    @State private var text = ""
    @State private var note: String?
    @State private var started = false
    @State private var waiting = false
    /// An evaluation is running now (between evaluatePolicy and its answer).
    @State private var evaluating = false
    /// Bumped with every new LAContext, so the glyph is rebuilt for it: a glyph left on the old context shows no
    /// fingerprint for the new one (2026-10-29: after a touch that was not recognised the panel went blank).
    @State private var generation = 0
    @State private var observers: [NSObjectProtocol] = []
    /// Whether this context was evaluated: one that never was keeps its glyph (replacing a glyph on screen drew nothing
    /// and took the focus away, measured 2026-10-29).
    @State private var used = false
    /// The glyph on screen is the one built for `context`. Evaluating a context with no glyph of its own makes macOS
    /// show its own Touch ID sheet (coreautha), which takes the focus and leaves our glyph blank (measured
    /// 2026-10-29, the cause of the panel with no fingerprint): an evaluation waits for its glyph.
    @State private var bound = false
    @State private var pending = false
    /// Answered: nothing more is evaluated, and the focus observers are gone. A panel's view can outlive its window,
    /// and an answered panel that re-armed on the next panel's focus started a second evaluation, which macOS
    /// cancelled for both (measured 2026-10-29, two panels in one process).
    @State private var finished = false
    /// When the panel showed: macOS can turn down its activation (another app in front, cooperative activation), so
    /// a loss of activation in the first second asks once more.
    @State private var shownAt = Date()
    @State private var retried = false
    /// The app lost activation while this evaluation ran: it stays dim after the app comes back (measured
    /// 2026-10-29), so it is cancelled then and a fresh one starts.
    @State private var stale = false
    /// Item 5: false until `armAfter` has passed; when the current evaluation began.
    @State private var armed = false
    @State private var armedAt = Date()
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 10) {
            if usePassword {
                SecureField(passwordPlaceholder, text: $text).focused($focused).field(focused: focused).onSubmit(submit)
                    .accessibilityLabel(passwordPlaceholder)
                    .onAppear { focused = true }
                Button(action: submit) {
                    HStack(spacing: 6) { Image(systemName: "checkmark.shield.fill"); Text(L("Approve")) }
                }
                .buttonStyle(CapsuleButton(prominent: true, tint: destructive ? .red : .accentColor)).keyboardShortcut(.defaultAction)
            } else {
                HStack(spacing: 14) {
                    TouchGlyph(context: context) { built in
                        guard built === context else { return }
                        bound = true
                        if pending { pending = false; evaluate() }
                    }.id(generation).frame(width: 44, height: 44)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: waiting ? L("Click this panel, then touch") : label).font(.system(size: 13, weight: .semibold))
                        Text(verbatim: waiting ? L("Touch ID only works in the app you are in") : armed || armAfter <= 0 ? L("Rest your finger on the sensor") : L("Touch ID starts in a moment."))
                            .font(.system(size: 11)).foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
                .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill((destructive ? Color.red : Color.accentColor).opacity(0.08)))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder((destructive ? Color.red : Color.accentColor).opacity(0.25)))
                .accessibilityElement(children: .combine)
                .accessibilityLabel(waiting ? L("Click this panel, then touch") : label)
            }
            if let note { Text(verbatim: note).font(.system(size: 11)).foregroundStyle(.red) }
            // One message, not two: while the box itself says to click, the same words are not repeated in red.
            else if !usePassword, let line = watch.line, !(waiting && line == L("Click this panel, then touch")) {
                Text(verbatim: line).font(.system(size: 11)).foregroundStyle(.red)
            }
            if Auth.hasBiometrics {
                Button(usePassword ? L("Use Touch ID instead") : L("Use password instead")) { toggle() }
                    .buttonStyle(.plain).font(.system(size: 12)).foregroundStyle(Color.accentColor)
            }
        }
        .onAppear {
            // Whenever the app becomes active or the panel becomes key again (a click, a switch back from another app),
            // a panel with no evaluation running starts a fresh one: an evaluation that ended while the panel was in
            // the background is never left that way.
            for n in [NSApplication.didBecomeActiveNotification, NSWindow.didBecomeKeyNotification] {
                observers.append(NotificationCenter.default.addObserver(forName: n, object: nil, queue: .main) { _ in
                    MainActor.assumeIsolated { resume() }
                })
            }
            // Touch ID reaches only the active app: while it is not, the panel says the one click that brings it back.
            observers.append(NotificationCenter.default.addObserver(forName: NSApplication.didResignActiveNotification, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated {
                    guard !finished, !usePassword else { return }
                    waiting = true
                    if evaluating { stale = true }
                    if !retried, Date().timeIntervalSince(shownAt) < 1 {
                        retried = true
                        TouchApproval.log("activation lost at show; asking again")
                        PanelHost.focus(PanelHost.shown)
                    }
                }
            })
            shownAt = Date()
            // From the run loop, not the main queue (PanelHost.onMain): a panel shown from a main-queue block never
            // ran this, and its Touch ID never started (2026-12-08).
            if armAfter > 0 {
                PanelHost.onMain(after: armAfter) {
                    // A card answered or closed before its arm (Deny at 0.3 s) never starts Touch ID: with no panel,
                    // macOS would show its own sheet.
                    guard !finished, !watch.closed else { TouchApproval.log("arm after close: nothing started (view gone \(finished), panel closed \(watch.closed))"); return }
                    armed = true
                    if !usePassword { start() }
                }
            } else {
                armed = true
                if !usePassword { start() }
            }
        }
        .onDisappear {
            // Gone with its panel: the cancelled evaluation's end must not start another one (card-selftest saw it try).
            finished = true
            observers.forEach { NotificationCenter.default.removeObserver($0) }
            observers = []
            context.invalidate()
        }
    }

    private func start() {
        guard armed, !started else { return }
        started = true
        // macOS arms the sensor only for the active app (measured 2026-10-24: neither this panel nor macOS's own
        // Touch ID dialog takes a touch while another app is in front). So start when this panel is active, and
        // until then ask for one click instead of failing with "Not recognised"; `resume` starts it then.
        TouchApproval.log("start active=\(NSApp.isActive) key=\(NSApp.keyWindow != nil)")
        if NSApp.isActive { evaluate(); return }
        note = nil
        waiting = true
        PanelHost.focus(PanelHost.shown)
    }

    /// The app became active or the panel key: evaluate, on a fresh context, unless one is running.
    private func resume() {
        if NSApp.isActive, !finished { waiting = false }
        if evaluating, stale, NSApp.isActive, !finished {
            TouchApproval.log("evaluation went stale while inactive; cancelling it")
            stale = false
            context.invalidate()   // its end (appCancel) calls resume again
            return
        }
        guard armed, !finished, !usePassword, !evaluating, NSApp.isActive else { return }
        TouchApproval.log("resume key=\(NSApp.keyWindow != nil)")
        waiting = false
        started = true
        if used { fresh() }
        evaluate()
    }

    /// A new LAContext and a glyph built for it.
    private func fresh() {
        context.invalidate()
        context = LAContext()
        generation += 1
        used = false
        bound = false
    }

    private func evaluate() {
        guard !finished else { return }
        guard bound else { pending = true; TouchApproval.log("evaluate waits for its glyph"); return }
        PanelGuard.check("Touch ID")
        evaluating = true
        used = true
        TouchWatch.evaluations += 1
        armedAt = Date()
        #if DEBUG
        TouchApproval.live += 1
        TouchApproval.log("evaluate start active=\(NSApp.isActive) key=\(NSApp.keyWindow != nil) live=\(TouchApproval.live)")
        #endif
        var simulated = false
        #if DEBUG
        let running = context
        TouchApproval.failNow = { simulated = true; running.invalidate() }
        #endif
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, err in
            PanelHost.onMain {
                let err: Error? = simulated ? LAError(.authenticationFailed) : err
                #if DEBUG
                TouchApproval.log("evaluate end ok=\(ok) code=\((err as? LAError)?.code.rawValue ?? 0) live=\(TouchApproval.live)")
                TouchApproval.live -= 1
                #endif
                evaluating = false
                if ok, refuseTooFast, TouchTiming.isTooFast(armedAt: armedAt, matchedAt: Date()) {
                    // A finger that was already on the sensor: ask for a deliberate touch, on a fresh context.
                    TouchApproval.log("match \(Int(Date().timeIntervalSince(armedAt) * 1000)) ms after arming; asking for a fresh touch")
                    note = L("Lift your finger, then touch again.")
                    started = false
                    fresh()
                    start()
                    return
                }
                if ok { finish(); done(.touch); return }
                started = false
                let code = (err as? LAError)?.code
                // Lockout or the person asking for the password: fall back in place.
                if code == .biometryLockout || code == .userFallback || code == .biometryNotAvailable { usePassword = true; return }
                // Cancelled (our own invalidate, or the system's while the panel was in the background): the next
                // activation or key change starts again (`resume`).
                if code == .appCancel || code == .systemCancel { resume(); return }
                note = L("Not recognised. Try again, or use your password.")
                // A failed touch can take the focus from the panel (measured 2026-10-29: the app went inactive 40 ms
                // after it), so take it back and start again on a fresh context and glyph.
                fresh()
                PanelHost.focus(PanelHost.shown)
                start()
            }
        }
    }

    private func finish() {
        finished = true
        observers.forEach { NotificationCenter.default.removeObserver($0) }
        observers = []
    }

    private func toggle() {
        note = nil
        if usePassword {
            usePassword = false
            fresh()
            started = false
            start()
        } else {
            context.invalidate()
            usePassword = true
        }
    }

    private func submit() {
        guard !text.isEmpty else { return }
        if checkPassword(text) { finish(); done(.password(text)) } else { note = L("That is not the password."); text = "" }
    }
}

/// Never a dead panel: PanelHost.run watches a Touch ID panel from its own run-loop timer, which runs even when nothing
/// queued on the main thread does (the 0.5.0-rc.3 card, where SwiftUI's own callbacks waited too), and when no
/// evaluation has started in time it sets `line`: the one click that brings the app back, or that Touch ID did not
/// start and the password still works.
@MainActor final class TouchWatch: ObservableObject {
    /// Evaluations started in this process.
    static var evaluations = 0
    @Published var line: String?
    /// Set when PanelHost.run has taken the panel down: nothing in it may start Touch ID after that.
    var closed = false
}

/// LAAuthenticationView in SwiftUI. Pairing it with the context is what keeps macOS from showing its own sheet.
struct TouchGlyph: NSViewRepresentable {
    let context: LAContext
    /// Called once the view for `context` exists, on the next turn of the main run loop.
    var ready: (LAContext) -> Void = { _ in }
    #if DEBUG
    /// scripts/panelcheck: the glyph on screen now, to count what it draws.
    nonisolated(unsafe) static weak var shown: NSView?
    #endif
    func makeNSView(context ctx: Context) -> LAAuthenticationView {
        let v = LAAuthenticationView(context: context, controlSize: .regular)
        let c = context, r = ready
        PanelHost.onMain { r(c) }
        #if DEBUG
        TouchGlyph.shown = v
        #endif
        return v
    }
    func updateNSView(_ v: LAAuthenticationView, context ctx: Context) {}
}
