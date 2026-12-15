import AppKit
import SwiftUI
import VaultCore

/// The menu bar app's use pass (PassDesk), with the real unlock window, start panel and socket.
enum PassKeeper {
    static let shared = PassDesk(hooks: .init(
        unlockedUntil: { Session.current()?.until },
        openUntil: { try Session.open(hours: $0.timeIntervalSinceNow / 3600) },
        lock: { Session.lock() },
        ask: { span, writes, asker in askOnMain(span: span, writes: writes, chain: asker.chain, path: asker.path) },
        after: { delay, body in PanelHost.onRunLoop(after: delay) { body() } },
        onExit: { pid, body in ExitWatch.watch(pid, body) },
        saveMark: { m in try? Keychain.write(markAccount, JSONEncoder.iso.encode(m), label: "hushporter: running pass") },
        loadMark: { Keychain.read(markAccount).flatMap { try? JSONDecoder.iso.decode(PassMark.self, from: $0) } },
        clearMark: { _ = Keychain.delete(markAccount) }))

    /// This build's keychain item holding the running pass's crash mark (`PassMark`).
    static let markAccount = "_pass"

    nonisolated(unsafe) private static var holder: PassHolder?
    private static let refusals = RefusalThrottle()

    static func start() {
        let h = PassHolder(onRefused: { pid in
            // Any local program can connect in a loop: one line per pid per minute, the rest counted in the next.
            guard let skipped = refusals.note(pid: pid, now: Date()) else { return }
            Audit.log(.init(kind: "pass", program: pid.flatMap(Proc.realPath), outcome: "refused",
                            reason: "the pass socket refused a program that is not this build of Hushporter"
                                + (skipped > 0 ? " (and \(skipped) more from it in the minute before, not written)" : "")))
        }) { req, peer in
            shared.handle(req, from: PassAsker(pid: peer.pid, chain: chain(of: peer.pid), path: askerPath(of: peer.pid),
                                               lineage: PassDesk.kernelLineage(peer.pid)))
        }
        // A pass the app never ended (a crash, SIGKILL) gives its unlock window back before anything else; a full pass's
        // journal left behind shows its summary.
        FullPassKeeper.install()
        shared.noticed = { Notifier.pass($0) }
        shared.recover()
        watchTerm()
        do { try h.start(); holder = h }
        catch { Audit.log(.init(kind: "pass", outcome: "failed", reason: "the pass socket could not start (\(error)); passes are off")) }
    }

    /// The app is quitting: the pass ends with it and the socket goes.
    static func stop() {
        shared.end(.appQuit)
        holder?.stop(); holder = nil
    }

    nonisolated(unsafe) private static var term: DispatchSourceSignal?

    /// SIGTERM (logout, `kill`, launchd) ends the pass and gives the unlock window back before the app goes. SIGKILL
    /// and crashes cannot be caught: `recover()` at the next start covers them.
    private static func watchTerm() {
        guard term == nil else { return }
        signal(SIGTERM, SIG_IGN)
        let s = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        s.setEventHandler { stop(); exit(0) }
        s.resume(); term = s
    }

    /// The full real path of the program that ran this `hushporter` (the peer is always our own binary, so its path
    /// would prove nothing). From the kernel, never from the request.
    static func askerPath(of pid: pid_t) -> String? { Proc.parent(pid).flatMap(Proc.realPath) }

    /// The asking program chain from the kernel's pid, outermost first, as the panel shows it. Never from the request.
    static func chain(of pid: pid_t) -> [String] {
        Proc.ancestors(of: pid, limit: 6).map { ($0.path as NSString).lastPathComponent }.reversed()
    }

    private final class Box: @unchecked Sendable { var answer: (span: UsePass.Span, writes: Bool)? }

    /// Shows the start panel on the main run loop and waits for it here, on the socket's connection thread. Nil:
    /// Cancel, the panel's own timeout, or no answer in 90 s.
    static func askOnMain(span: UsePass.Span, writes: Bool, chain: [String], path: String?) -> (span: UsePass.Span, writes: Bool)? {
        let box = Box(), done = DispatchSemaphore(value: 0)
        PanelHost.onMain {
            box.answer = PassStartPanel.present(span: span, writes: writes, chain: chain, path: path)
            done.signal()
        }
        guard done.wait(timeout: .now() + 90) == .success else { return nil }
        return box.answer
    }
}

/// Runs a body once when a process exits (kqueue NOTE_EXIT). The source is kept until it fires.
enum ExitWatch {
    nonisolated(unsafe) private static var sources: [pid_t: DispatchSourceProcess] = [:]
    private static let lock = NSLock()

    static func watch(_ pid: pid_t, _ body: @escaping @Sendable () -> Void) {
        let s = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: .global())
        // Whichever comes first (the event, or the check below for a process already gone) runs the body; once.
        let take: @Sendable () -> Bool = { lock.withLock { guard sources[pid] === s else { return false }; s.cancel(); sources[pid] = nil; return true } }
        s.setEventHandler { if take() { body() } }
        lock.withLock { sources[pid]?.cancel(); sources[pid] = s }
        s.resume()
        // Gone before the source was armed: kqueue never fires for it.
        if kill(pid, 0) != 0 && errno == ESRCH, take() { body() }
    }
}

let passTint: [Color] = [Color(red: 0.25, green: 0.72, blue: 0.80), Color(red: 0.10, green: 0.50, blue: 0.64)]

@MainActor
enum PassStartPanel {
    /// The span and writes tick the person chose and approved with Touch ID, or nil.
    static func present(span: UsePass.Span, writes: Bool, chain: [String], path: String?) -> (span: UsePass.Span, writes: Bool)? {
        let watch = TouchWatch()
        let answer = PanelHost.run(width: 440, timeout: 60, touchWatch: (watch, TouchTiming.arm + 3)) { finish in
            PassStartView(span: span, chain: chain, path: path, askedWrites: writes, watch: watch, finish: finish)
        }
        return answer.flatMap(PassStartView.parse)
    }
}

/// "Start a pass?" (sample OK'd 2026-12-09, `hushporter snapshot DIR --pass`). The sample's key chooser is not here:
/// a pass covers what the rules already allow, nothing narrower yet.
struct PassStartView: View {
    @State var span: UsePass.Span
    @State var writes = false
    let chain: [String]
    /// The full real path of the program that ran `hushporter pass`, from the kernel: a name alone could be anything
    /// (an agent can call its binary "Terminal").
    var path: String? = nil
    /// The agent asked for writes (`pass --writes`). The box still starts unticked: writes are the person's choice,
    /// never the agent's default; the line under the box says it asked.
    var askedWrites = false
    var watch = TouchWatch()
    var sample = false
    let finish: (String?) -> Void

    /// The panel's answer: the span's raw value, then "+w" when writes are ticked.
    static func parse(_ answer: String) -> (span: UsePass.Span, writes: Bool)? {
        let w = answer.hasSuffix("+w")
        return UsePass.Span(argument: w ? String(answer.dropLast(2)) : answer).map { ($0, w) }
    }

    private var spanWord: String {
        switch span {
        case .quarter: "15 min"
        case .halfHour: "30 min"
        case .hour: "1 hour"
        case .fourHours: "4 hours"
        }
    }

    /// Writes stop at the first hour (UsePass.writeWindow), so only a 4 hour pass says so.
    private var writesCut: Bool { writes && span.seconds > TimeInterval(UsePass.writeWindow) }

    private var touchLabel: String {
        if !writes { return "Touch ID to allow reads for \(spanWord)" }
        return writesCut ? "Touch ID to allow reads for \(spanWord), writes for 1 hour" : "Touch ID to allow reads and writes for \(spanWord)"
    }

    var body: some View {
        VStack(spacing: 0) {
            IconTile(symbol: "timer", colors: passTint).padding(.top, 26)
            Text(verbatim: "Start a pass?").font(.system(size: 15, weight: .semibold)).padding(.top, 16)
            Text(verbatim: writes ? "For a while, Hushporter stops asking for each request. Rules still apply. Vault changes still ask."
                                  : "For a while, Hushporter stops asking for each read. Rules still apply. Writes and vault changes still ask.")
                .font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.horizontal, 28)

            DetailCard(labels: ["How long", "Covers", "Asked by"]) {
                DetailRow(label: "How long") {
                    Picker("", selection: $span) {
                        Text(verbatim: "15 min").tag(UsePass.Span.quarter)
                        Text(verbatim: "1 hour").tag(UsePass.Span.hour)
                        Text(verbatim: "4 hours").tag(UsePass.Span.fourHours)
                    }
                    .labelsHidden().pickerStyle(.segmented).controlSize(.small).fixedSize()
                }
                Divider().padding(.leading, 14)
                DetailRow(label: "Covers") {
                    Text(verbatim: writes ? "Reads, writes and SSH signatures, and keys for programs you already allowed"
                                          : "Reads (GET, HEAD) and keys for programs you already allowed")
                        .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                }
                Divider().padding(.leading, 14)
                DetailRow(label: "Asked by") {
                    VStack(alignment: .leading, spacing: 4) {
                        PassChain(names: chain)
                        if let path {
                            Text(verbatim: Display.safe(path)).font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                                .lineLimit(2).truncationMode(.middle).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
            .padding(.horizontal, 20).padding(.top, 18)

            VStack(alignment: .leading, spacing: 7) {
                Toggle(isOn: $writes) { Text(verbatim: "Also allow writes (POST, PUT, PATCH, DELETE)").font(.system(size: 12)) }
                    .toggleStyle(.checkbox)
                if askedWrites && !writes {
                    Text(verbatim: "Asked for writes too").font(.system(size: 11)).foregroundStyle(.secondary).padding(.leading, 20)
                }
                if writes {
                    Label { Text(verbatim: "Writes will not be shown to you one by one.") } icon: { Image(systemName: "exclamationmark.triangle.fill") }
                        .font(.system(size: 12, weight: .medium)).foregroundStyle(.orange)
                    if writesCut {
                        Text(verbatim: "Writes are covered for the first hour only; after that they ask again.")
                            .font(.system(size: 11)).foregroundStyle(.secondary)
                    }
                }
                Text(verbatim: "Up to \(PassBook.requestBudget) requests" + (writes ? " and \(PassBook.writeBudget) writes" : "")
                     + ". Ends when the Mac locks or sleeps, or when you end it from the menu bar.")
                    .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 22).padding(.top, 12)

            Group {
                if sample { TouchBox(label: touchLabel) }
                else {
                    TouchApproval(reason: writes ? "start a pass with writes for \(spanWord)" : "start a pass for \(spanWord)", label: touchLabel,
                                  armAfter: TouchTiming.arm, watch: watch, refuseTooFast: true) { _ in finish(span.rawValue + (writes ? "+w" : "")) }
                }
            }
            .padding(.horizontal, 20).padding(.top, 14)
            Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                .padding(.horizontal, 20).padding(.top, 10).padding(.bottom, 20)
        }
    }
}

/// The program chain as a path bar: who asked, outermost first.
struct PassChain: View {
    let names: [String]
    var body: some View {
        HStack(spacing: 5) {
            ForEach(Array(names.enumerated()), id: \.offset) { i, n in
                if i > 0 { Image(systemName: "chevron.right").font(.system(size: 8, weight: .semibold)).foregroundStyle(.tertiary) }
                Text(verbatim: Display.safe(n)).font(.system(size: 12, design: .monospaced)).lineLimit(1)
            }
        }
    }
}

/// The menu's first block while a pass runs (sample OK'd 2026-12-09): time left, what it covers, the budget used.
struct PassMenuBlock: View {
    let pass: UsePass
    let now: Date
    var used = 0
    var writesUsed = 0
    let end: () -> Void

    private var covers: String {
        guard pass.writes else { return "Reads only" }
        if now >= pass.writesUntil { return "Reads only now (writes were for the first hour)" }
        if pass.writesUntil < pass.until { return "Reads and writes, writes for \(Int(ceil(pass.writesUntil.timeIntervalSince(now) / 60))) min more" }
        return "Reads and writes"
    }

    var body: some View {
        let m = Int(ceil(pass.left(at: now) / 60))
        let spent = used >= PassBook.requestBudget
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous).fill(passTint[1].opacity(0.18)).frame(width: 34, height: 34)
                    Image(systemName: "timer").font(.system(size: 15, weight: .semibold)).foregroundStyle(passTint[1])
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text(verbatim: "Pass running: " + (m >= 60 ? "\(m / 60) h \(m % 60) min left" : "\(max(m, 1)) min left"))
                        .font(.system(size: 14, weight: .semibold))
                    Text(verbatim: covers).font(.system(size: 12)).foregroundStyle(.secondary)
                }
                Spacer()
            }
            ProgressView(value: Double(min(used, PassBook.requestBudget)), total: Double(PassBook.requestBudget))
                .progressViewStyle(.linear).tint(passTint[1])
            Text(verbatim: spent ? "Budget used: each request asks again"
                 : "\(used) of \(PassBook.requestBudget) requests used" + (pass.writes ? ", \(writesUsed) of \(PassBook.writeBudget) writes" : ""))
                .font(.system(size: 11)).foregroundStyle(spent ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
            Button("End Pass", action: end).buttonStyle(CapsuleButton(prominent: true, tint: passTint[1])).controlSize(.small)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(passTint[1].opacity(0.07)))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(passTint[1].opacity(0.22)))
    }
}

extension BrandMark {
    /// The menu bar mark while a pass runs (sample OK'd 2026-12-09): a cut-out at the lower right holds a small clock
    /// face whose filled wedge is the time left. Shape, not colour, carries it. With the backup dot the image cannot be
    /// a template (the dot keeps its colour), so the mark is drawn in the menu bar's text colour, as menuBarImage does.
    /// `full`: a full pass (step 3) draws a rounded square where a use pass has a circle (picture OK'd 2026-12-09).
    static func passMenuBarImage(open: Bool, dot: BackupStatus.Dot, left: CGFloat, full: Bool = false, description: String) -> NSImage {
        let img = NSImage(size: NSSize(width: 18, height: 18), flipped: true) { r in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            let ink = dot == .none ? NSColor.black : NSColor.labelColor
            let s = r.width / 100
            ctx.setFillColor(ink.cgColor)
            ctx.addPath(brackets(stroke: 9, in: fit(r))); ctx.addPath(bar(open: open, in: fit(r))); ctx.fillPath()
            let c = CGPoint(x: 80 * s, y: 80 * s)
            ctx.setBlendMode(.clear)
            ctx.fillEllipse(in: CGRect(x: c.x - 26 * s, y: c.y - 26 * s, width: 52 * s, height: 52 * s))
            ctx.setBlendMode(.normal)
            ctx.setStrokeColor(ink.cgColor); ctx.setFillColor(ink.cgColor); ctx.setLineWidth(6 * s)
            if full {
                // Inside the 100-unit box with its stroke (80 + 16 + 3 = 99), so no edge is cut off.
                let sq = CGRect(x: c.x - 16 * s, y: c.y - 16 * s, width: 32 * s, height: 32 * s)
                ctx.addPath(CGPath(roundedRect: sq, cornerWidth: 6 * s, cornerHeight: 6 * s, transform: nil)); ctx.strokePath()
            } else {
                ctx.strokeEllipse(in: CGRect(x: c.x - 18 * s, y: c.y - 18 * s, width: 36 * s, height: 36 * s))
            }
            // The wedge starts at twelve o'clock and runs clockwise (flipped coordinates) for the share of time left.
            let start = -CGFloat.pi / 2
            ctx.move(to: c)
            ctx.addArc(center: c, radius: 11 * s, startAngle: start, endAngle: start + 2 * .pi * max(0.02, min(1, left)), clockwise: false)
            ctx.closePath(); ctx.fillPath()
            if dot != .none {
                let d = CGPoint(x: 87 * s, y: 13 * s)
                ctx.setBlendMode(.clear)
                ctx.fillEllipse(in: CGRect(x: d.x - 17 * s, y: d.y - 17 * s, width: 34 * s, height: 34 * s))
                ctx.setBlendMode(.normal)
                ctx.setFillColor((dot == .red ? NSColor.systemRed : NSColor.systemOrange).cgColor)
                ctx.fillEllipse(in: CGRect(x: d.x - 12 * s, y: d.y - 12 * s, width: 24 * s, height: 24 * s))
            }
            return true
        }
        img.isTemplate = dot == .none
        img.accessibilityDescription = description
        return img
    }
}

/// `hushporter pass [15m|1h|4h] | end | status`: asks the menu bar app, which shows the start panel. Nothing here grants
/// anything: the answer comes from the app after the person's Touch ID.
enum PassCommand {
    static let usage = "usage: hushporter pass [15m|1h|4h] [--writes] | pass full [15m|30m|1h] | pass end | pass status | pass allow-full on|off"

    static func run(_ a: [String]) -> Never {
        let clock = DateFormatter(); clock.dateFormat = "HH:mm"
        let at = { (u: Int) in clock.string(from: Date(timeIntervalSince1970: TimeInterval(u))) }
        switch a.first {
        case "end"?:
            guard a.count == 1 else { fail(usage, code: 64) }
            guard PassClient.ask(.end, timeout: 2) != nil else { fail("no answer from the Hushporter menu bar app (is it running?)", code: 69) }
            print("no pass running"); exit(0)
        case "full"?:
            // Pass step 3: the app finds the agent from the kernel and shows its own panel; nothing here grants anything.
            guard a.count <= 2, let span = a.count == 2 ? UsePass.Span(fullArgument: a[1]) : .hour else { fail(usage, code: 64) }
            switch PassClient.ask(.startFull(span), timeout: 95) {
            case .started(let id, let until)?: print("full pass \(id) running until \(at(until))"); exit(0)
            case .refused(let why)?: fail("no full pass: \(why)", code: 77)
            default: fail("no answer from the Hushporter menu bar app (is it running?)", code: 69)
            }
        case "allow-full"?:
            guard a.count == 2, ["on", "off"].contains(a[1]) else { fail(usage, code: 64) }
            var p = Store.policy()
            if a[1] == "on" {
                guard MainActor.assumeIsolated({
                    ConfirmFlow.present(symbol: "person.badge.key.fill", title: "Allow full passes?",
                                        subtitle: "An agent can then ask for a full pass: for up to an hour it adds and forgets keys and changes rules without asking. Each full pass still asks you first.",
                                        rows: [("Setting", "Allow full passes")], action: "Allow with Touch ID", reason: "allow full passes")
                }) else { fail("cancelled", code: 77) }
                p.settings.fullPasses = true
            } else { p.settings.fullPasses = nil }
            do { try Store.save(p) } catch { fail("\(error)") }
            Audit.log(.init(kind: "pass", outcome: "allowed", reason: "full passes switched \(a[1])"))
            print("full passes \(a[1])"); exit(0)
        case "status"?:
            guard a.count == 1 else { fail(usage, code: 64) }
            switch PassClient.ask(.status, timeout: 2) {
            case .running(let id, let span, let until, let writes, let used, let writesUsed)?:
                print("pass \(id) running until \(at(until)) (\(span.rawValue), \(writes ? "reads and writes" : "reads only"))")
                print("\(used) of \(PassBook.requestBudget) requests used" + (writes ? ", \(writesUsed) of \(PassBook.writeBudget) writes" : ""))
            case .none?: print("no pass running")
            default: fail("no answer from the Hushporter menu bar app (is it running?)", code: 69)
            }
            exit(0)
        default:
            // The tick only pre-ticks the box: the person sees it in the panel and can untick it before Touch ID.
            let writes = a.contains("--writes")
            let rest = a.filter { $0 != "--writes" }
            guard rest.count <= 1, a.filter({ $0 == "--writes" }).count <= 1,
                  let span = rest.first.map(UsePass.Span.init(argument:)) ?? .standard else { fail(usage, code: 64) }
            switch PassClient.ask(.start(span, writes: writes), timeout: 95) {
            case .started(let id, let until)?:
                let now = PassClient.ask(.status, timeout: 2)
                var what = "reads only"
                if case .running(_, _, _, let w, _, _)? = now, w { what = "reads and writes" }
                print("pass \(id) running until \(at(until)) (\(what))"); exit(0)
            case .refused(let why)?: fail("no pass: \(why)", code: 77)
            default: fail("no answer from the Hushporter menu bar app (is it running?)", code: 69)
            }
        }
    }
}

/// `hushporter snapshot DIR --pass`: the step 1 start panel, menu block and menu bar mark from made-up data, light and
/// dark. Nothing here reads the vault, starts Touch ID or talks to the socket.
@MainActor
enum PassSnapshot {
    static func run(_ dir: String) -> Never {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        func panel<V: View>(_ v: V, width: CGFloat) -> some View {
            v.frame(width: width).background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(Color(nsColor: .windowBackgroundColor)))
        }
        let pass = UsePass(id: "3f9c0a7e51d2b864", span: .hour, started: Date().addingTimeInterval(-19 * 60),
                           asker: "Terminal > zsh > hushporter", priorUnlock: nil)
        let writer = UsePass(id: "3f9c0a7e51d2b864", span: .fourHours, started: Date().addingTimeInterval(-19 * 60),
                             asker: "Terminal > zsh > hushporter", priorUnlock: nil, writes: true)
        for dark in [false, true] {
            let tag = dark ? "dark" : "light"
            let chain = ["Terminal", "zsh", "claude", "hushporter"], path = "/Users/you/.local/share/claude/versions/2.4.1/claude"
            Snapshot.writeHosted(panel(PassStartView(span: .hour, chain: chain, path: path, sample: true) { _ in }, width: 440),
                                 dark: dark, to: "\(dir)/pass-start-\(tag).png")
            Snapshot.writeHosted(panel(PassStartView(span: .hour, writes: true, chain: chain, path: path, sample: true) { _ in }, width: 440),
                                 dark: dark, to: "\(dir)/pass-start-writes-\(tag).png")
            Snapshot.writeHosted(panel(PassStartView(span: .hour, chain: chain, path: path, askedWrites: true, sample: true) { _ in }, width: 440),
                                 dark: dark, to: "\(dir)/pass-start-asked-writes-\(tag).png")
            Snapshot.writeHosted(panel(PassStartView(span: .fourHours, writes: true, chain: chain, path: path, sample: true) { _ in }, width: 440),
                                 dark: dark, to: "\(dir)/pass-start-writes4h-\(tag).png")
            Snapshot.writeHosted(panel(PassMenuBlock(pass: pass, now: Date(), used: 37) {}.padding(14), width: 320), dark: dark, to: "\(dir)/pass-menu-\(tag).png")
            Snapshot.writeHosted(panel(PassMenuBlock(pass: writer, now: Date(), used: 41, writesUsed: 6) {}.padding(14), width: 320),
                                 dark: dark, to: "\(dir)/pass-menu-writes-\(tag).png")
            Snapshot.writeHosted(panel(PassMenuBlock(pass: pass, now: Date(), used: 500) {}.padding(14), width: 320),
                                 dark: dark, to: "\(dir)/pass-menu-spent-\(tag).png")
            let marks = HStack(spacing: 18) {
                ForEach([1.0, 0.6, 0.15], id: \.self) { left in
                    Image(nsImage: BrandMark.passMenuBarImage(open: true, dot: .none, left: left, description: "")).renderingMode(.template)
                        .resizable().interpolation(.high).frame(width: 72, height: 72)
                }
                Image(nsImage: BrandMark.passMenuBarImage(open: true, dot: .orange, left: 0.6, description: ""))
                    .resizable().interpolation(.high).frame(width: 72, height: 72)
            }.padding(16)
            Snapshot.writeHosted(panel(marks, width: 380), dark: dark, to: "\(dir)/pass-mark-\(tag).png")
            // The always-ask mark as built (Ivan's pick A): the real KeyRow, an ordinary key and a marked one.
            let now = Date()
            let plain = Status.Key(name: "GITHUB_TOKEN", mode: "automatic", programs: ["/opt/homebrew/bin/gh"], hosts: ["api.github.com"], source: "keychain",
                                   lastUsed: now.addingTimeInterval(-3600), added: now.addingTimeInterval(-86400 * 30), needsRotation: false, stored: true)
            let prod = Status.Key(name: "STRIPE_LIVE_KEY", mode: "ask", programs: ["/usr/bin/curl"], hosts: ["api.stripe.com"], source: "keychain",
                                  lastUsed: now.addingTimeInterval(-86400 * 2), added: now.addingTimeInterval(-86400 * 60), needsRotation: false, stored: true,
                                  alwaysAsk: true)
            let rows = VStack(alignment: .leading, spacing: 0) {
                KeyRow(key: plain, now: now)
                Divider().padding(.leading, 56)
                KeyRow(key: prod, now: now)
            }
            .frame(width: 620).background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.primary.opacity(0.03)))
            .padding(12).background(Color(nsColor: .windowBackgroundColor))
            Snapshot.writeHosted(rows, dark: dark, to: "\(dir)/always-ask-\(tag).png")
        }
        exit(0)
    }
}

