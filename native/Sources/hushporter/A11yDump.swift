#if DEBUG
import AppKit
import ApplicationServices
import SwiftUI
import VaultCore

/// P23 step 0a: `hushporter a11y-dump` hosts views in an offscreen window and walks their accessibility tree in this
/// process (no TCC permission needed), looking for a planted test value in any attribute another process could read.
/// The value is random per run and never printed; the dump shows it as [PLANTED].
@MainActor
enum A11yDump {
    struct Hit { let role: String; let attribute: String }

    static func run(_ rest: [String]) -> Never {
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.accessory)
        NSApp.finishLaunching()
        let planted = "hp-planted-" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let verbose = rest.contains("--verbose")
        print("AXIsProcessTrusted: \(AXIsProcessTrusted())")
        var failed = false
        for (name, expectFound, view) in cases(planted) {
            let hits = dump(view, planted: planted, verbose: verbose)
            let found = !hits.isEmpty
            let ok = found == expectFound
            if !ok { failed = true }
            print("\(ok ? "ok" : "FAIL") \(name): planted value \(found ? "IN " + hits.map { "\($0.role).\($0.attribute)" }.joined(separator: ", ") : "in no attribute")"
                  + " (expected \(expectFound ? "found: positive control" : "absent"))")
        }
        // A restore card built from a backup with hostile names: the raw name (escape byte, bidi override, NUL, a
        // 500-character run) must reach no attribute; the start of the first name must (positive control).
        let tag = String(planted.suffix(12))
        let long = String(repeating: "L", count: 500)
        let raw = ["A\(tag)\u{1B}[2J", "B\(tag)\u{202E}xe.txt", "C\(tag)\u{0}x", "D\(tag)" + long]
        let backup = Contents2(keys: Dictionary(uniqueKeysWithValues: raw.map { ($0, Data("fixture".utf8)) }), policy: Policy(),
                               madeOn: .init(name: "M\(tag)\u{1B}]0;" + long, model: "\u{202E}" + long, macOS: "26.0"))
        let card = RestorePlanner.plan(backup: backup, vault: VaultSnapshot(), mode: .whole).card(backup: backup, vault: VaultSnapshot())
        let cardView = AnyView(RecoveryEnv.sampleView(symbol: "arrow.counterclockwise", card: card).frame(width: 400))
        let needles: [(String, Bool, String)] = [("control: first key name start", true, "A\(tag)")]
            + raw.prefix(3).enumerated().map { ("restore card, raw name \($0.offset + 1) (escape, bidi, NUL)", false, $0.element) }
            + [("restore card, 100 characters of the 500-character name", false, "D\(tag)" + String(long.prefix(100))),
               ("restore card, raw Mac name", false, "M\(tag)\u{1B}")]
        for (name, expectFound, needle) in needles {
            let found = !dump(cardView, planted: needle, verbose: false).isEmpty
            if found != expectFound { failed = true }
            print("\(found == expectFound ? "ok" : "FAIL") \(name): \(found ? "found" : "absent") (expected \(expectFound ? "found: positive control" : "absent"))")
        }
        // --png DIR: the eye field before and after, light and dark, with a made-up value, for the look.
        if let i = rest.firstIndex(of: "--png"), i + 1 < rest.count {
            let demo = "sk-demo-not-a-real-key-4f1c"
            for dark in [false, true] {
                for (n, v) in [("textfield-0.4.60", AnyView(TextField("New value", text: .constant(demo)))),
                               ("revealfield-on", AnyView(RevealField(placeholder: "New value", text: .constant(demo), reveal: true, label: "x"))),
                               ("revealfield-off", AnyView(RevealField(placeholder: "New value", text: .constant(demo), reveal: false, label: "x")))] {
                    Snapshot.writeHosted(v.textFieldStyle(.plain).font(.system(size: 13, design: .monospaced)).padding(.horizontal, 10).frame(width: 320, height: 30)
                        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.accentColor, lineWidth: 1.5))
                        .background(Color(nsColor: .windowBackgroundColor)), dark: dark, to: "\(rest[i + 1])/\(n)-\(dark ? "dark" : "light").png")
                }
            }
        }
        print(failed ? "A11YDUMP FAIL" : "A11YDUMP PASS")
        exit(failed ? 1 : 0)
    }

    /// (name, the planted value should be found, view). The controls prove the walk sees AXValue at all.
    static func cases(_ p: String) -> [(String, Bool, AnyView)] {
        [
            ("control: plain TextField", true, AnyView(TextField("Name", text: .constant(p)))),
            ("control: SecureField", false, AnyView(SecureField("Value", text: .constant(p)))),
            // What 0.4.60 shipped for the eye: the reason RevealField exists (kept as a positive control).
            ("0.4.60 edit line, eye on (TextField)", true, AnyView(
                TextField("New value", text: .constant(p)).textFieldStyle(.plain).font(.system(size: 13, design: .monospaced))
                    .accessibilityLabel("New value of GITHUB_TOKEN"))),
            ("RevealField, eye on", false, AnyView(
                RevealField(placeholder: "New value", text: .constant(p), reveal: true, label: "New value of GITHUB_TOKEN")
                    .textFieldStyle(.plain).font(.system(size: 13, design: .monospaced)))),
            ("RevealField, eye off", false, AnyView(
                RevealField(placeholder: "New value", text: .constant(p), reveal: false, label: "New value of GITHUB_TOKEN")
                    .textFieldStyle(.plain).font(.system(size: 13, design: .monospaced)))),
            ("KeyValue held value (Text with a label)", false, AnyView(
                Text(verbatim: p).textSelection(.disabled).font(.system(size: 13, design: .monospaced)).lineLimit(1)
                    .accessibilityLabel("Value shown"))),
            // Recovery kit (spec 4): the passphrase fields, the typed code groups with the eye on and off, and the code grid itself.
            ("kit passphrase step (SecureFields)", false, AnyView(MainActor.assumeIsolated {
                let m = KitSetupModel(engine: SampleKitEngine(), step: .passphrase); m.first = p; m.second = p
                return KitSetupView(model: m).frame(width: 440)
            })),
            ("kit code group field, eye off", false, AnyView(GroupField(label: "Group 2", text: .constant(p), ok: false, bad: false, shown: false))),
            ("kit code group field, eye on", false, AnyView(GroupField(label: "Group 2", text: .constant(p), ok: false, bad: false, shown: true))),
            ("kit code grid, shown", false, AnyView(CodeGrid(groups: [p], shown: true))),
            ("kit code grid, hidden", false, AnyView(CodeGrid(groups: [p], shown: false))),
        ]
    }

    static func dump(_ view: AnyView, planted: String, verbose: Bool) -> [Hit] {
        let host = NSHostingView(rootView: view.frame(width: 360).padding(20))
        let window = NSWindow(contentRect: NSRect(x: -20000, y: -20000, width: 400, height: 120), styleMask: [.borderless],
                              backing: .buffered, defer: false)
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        // SwiftUI builds its accessibility nodes for a window that is on a screen list and drawn; it sits far
        // off-screen, so nothing shows.
        window.orderFrontRegardless()
        window.display()
        RunLoop.current.run(until: Date().addingTimeInterval(0.5))
        _ = host.accessibilityChildren()
        RunLoop.current.run(until: Date().addingTimeInterval(0.3))
        var hits: [Hit] = []
        walk(host, depth: 0, planted: planted, verbose: verbose, hits: &hits)
        // The way another process reads it: the AX API against this process, from a background thread while the main
        // thread serves the requests. An AX client asking is also what makes SwiftUI build its nodes.
        var axHits: [Hit] = []
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            let app = AXUIElementCreateApplication(getpid())
            var found: [Hit] = []
            axWalk(app, depth: 0, planted: planted, verbose: verbose, hits: &found)
            DispatchQueue.main.async { axHits = found; done.signal() }
        }
        let deadline = Date().addingTimeInterval(10)
        while done.wait(timeout: .now()) == .timedOut && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
        window.close()
        return hits + axHits
    }

    nonisolated static func axWalk(_ e: AXUIElement, depth: Int, planted: String, verbose: Bool, hits: inout [Hit]) {
        guard depth < 40 else { return }
        func attr(_ n: String) -> CFTypeRef? {
            var v: CFTypeRef?
            return AXUIElementCopyAttributeValue(e, n as CFString, &v) == .success ? v : nil
        }
        let role = (attr(kAXRoleAttribute) as? String) ?? "?"
        var names: CFArray?
        AXUIElementCopyAttributeNames(e, &names)
        var line: [String] = []
        for n in (names as? [String]) ?? [] where n != kAXChildrenAttribute && n != kAXParentAttribute && n != kAXWindowsAttribute
            && n != kAXTopLevelUIElementAttribute && n != "AXChildrenInNavigationOrder" && n != kAXFocusedUIElementAttribute
            && n != kAXMainWindowAttribute && n != kAXFocusedWindowAttribute && n != "AXWindow" {
            guard let v = attr(n) else { continue }
            let str = "\(v)"
            if str.contains(planted) { hits.append(Hit(role: role, attribute: "AX:" + n)) }
            if verbose, n == kAXValueAttribute || n == kAXTitleAttribute || n == kAXDescriptionAttribute { line.append("\(n)=\(str.replacingOccurrences(of: planted, with: "[PLANTED]").prefix(60))") }
        }
        if verbose { print("ax " + String(repeating: "  ", count: depth) + role + " " + line.joined(separator: " ")) }
        var kids: CFTypeRef?
        let key = depth == 0 ? kAXWindowsAttribute : kAXChildrenAttribute
        if AXUIElementCopyAttributeValue(e, key as CFString, &kids) == .success, let list = kids as? [AXUIElement] {
            for k in list { axWalk(k, depth: depth + 1, planted: planted, verbose: verbose, hits: &hits) }
        }
    }

    static func walk(_ e: Any, depth: Int, planted: String, verbose: Bool, hits: inout [Hit]) {
        guard depth < 30, let el = e as? NSAccessibilityProtocol else { return }
        let role = (el.accessibilityRole()?.rawValue ?? "?")
        let attrs: [(String, Any?)] = [("label", el.accessibilityLabel()), ("value", el.accessibilityValue()),
                                       ("title", el.accessibilityTitle()), ("help", el.accessibilityHelp()),
                                       ("placeholder", el.accessibilityPlaceholderValue()),
                                       ("selectedText", el.accessibilitySelectedText())]
        var line: [String] = []
        for (n, v) in attrs {
            guard let v else { continue }
            let s = "\(v)"
            if s.contains(planted) { hits.append(Hit(role: role, attribute: n)) }
            if verbose, !s.isEmpty { line.append("\(n)=\(s.replacingOccurrences(of: planted, with: "[PLANTED]"))") }
        }
        if verbose { print(String(repeating: "  ", count: depth) + role + " " + line.joined(separator: " ")) }
        for c in el.accessibilityChildren() ?? [] { walk(c, depth: depth + 1, planted: planted, verbose: verbose, hits: &hits) }
    }
}
#endif
