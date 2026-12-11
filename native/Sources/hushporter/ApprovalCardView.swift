import SwiftUI
import VaultCore

/// The approval card (SPEC 8): one held request, shown whole, approved with Touch ID in the panel. Writes are
/// approved once; a read can be remembered for a few uses of this exact request.
struct ApprovalCardView: View {
    let card: ApprovalCard
    /// Seconds left before the request times out (and is refused). Only used when there is no `deadline` (snapshots).
    var secondsLeft: Int = 60
    /// When the panel closes on its own: the line at the bottom counts down to it, once a second.
    var deadline: Date?
    /// Snapshots draw the Touch ID box without starting an evaluation.
    var sample = false
    /// `snapshot` only: the remember box as ticked.
    var sampleRemember = false
    /// Item 5: seconds before Touch ID arms (TouchTiming.armDelay).
    var armAfter: TimeInterval = TouchTiming.arm
    var watch: TouchWatch?
    /// Pass step 4: a read card may offer to start a 1 hour use pass for reads instead (never the default action).
    var offerPass = false
    /// The key is marked "always ask": its answers are never remembered, so the card does not offer it.
    var alwaysAsk = false
    /// "once", "remember N", "deny" or "pass". PanelHost itself answers nil when the time runs out.
    let finish: (String?) -> Void

    @State private var remember = false
    @State private var uses = 5
    @State private var now = Date()
    @State private var ticker: Timer?

    private var left: Int { deadline.map { max(0, Int($0.timeIntervalSince(now).rounded(.up))) } ?? secondsLeft }

    private var who: String { card.agentName ?? L("An agent on this device") }
    private var title: String {
        card.agentName.map { L("Allow %1$@ to %2$@ with %3$@?", $0, card.method, card.name) } ?? L(card.localTitleKey, card.method, card.name)
    }
    /// Whole sentences, each its own catalog entry, with a space between: no sentence is built from pieces.
    private var subtitle: String {
        ([card.agentName == nil ? L("A request from an agent on this device.") : L("A request from a remote agent."),
          L("The key is added at the gate and never reaches the agent.")]
            + (card.isRead ? [] : [L("Writes are approved one at a time.")])).joined(separator: " ")
    }
    /// The six row labels; the card widens the label column to the longest of them (English fits the usual 84 pt).
    private var rowLabels: [String] { [L("Agent"), L("Key"), L("To"), L("Path"), L("Body"), L("Request ID")] }
    private var offersRemember: Bool { ApprovalCard.offersRemember(method: card.method, alwaysAsk: alwaysAsk) }
    private var remembering: Bool { offersRemember && (remember || sampleRemember) }

    var body: some View {
        VStack(spacing: 0) {
            IconTile(symbol: card.isRead ? "arrow.down.doc.fill" : "arrow.up.doc.fill", colors: card.isRead ? cardBlue : cardViolet)
                .padding(.top, 26)
            Text(verbatim: Display.safe(title)).font(.system(size: 15, weight: .semibold)).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 16).padding(.horizontal, 28)
            Text(verbatim: subtitle).font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.horizontal, 28)

            DetailCard(labels: rowLabels) {
                DetailRow(label: L("Agent")) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: Display.safe(who)).font(.system(size: 12, weight: .medium))
                        if card.grant != nil {
                            Text(verbatim: Display.safe(card.consumer)).font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                Divider().padding(.leading, 14)
                DetailRow(label: L("Key")) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: card.name).font(.system(size: 12, weight: .medium, design: .monospaced))
                        Text(verbatim: card.exposure == "E0" ? L("Stays at the gate (E0)") : card.exposure).font(.system(size: 11)).foregroundStyle(.secondary)
                    }
                }
                Divider().padding(.leading, 14)
                DetailRow(label: L("To")) {
                    HStack(spacing: 7) {
                        Text(verbatim: card.method).font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(card.isRead ? Color.accentColor : Color.orange)
                            .padding(.horizontal, 6).padding(.vertical, 2)
                            .background(Capsule().fill((card.isRead ? Color.accentColor : Color.orange).opacity(0.14)))
                        cardMono(card.origin)
                    }
                }
                Divider().padding(.leading, 14)
                DetailRow(label: L("Path")) { cardMono(card.path) }
                Divider().padding(.leading, 14)
                DetailRow(label: L("Body")) {
                    if card.bodyBytes == 0 {
                        Text(verbatim: L("None")).font(.system(size: 12)).foregroundStyle(.secondary)
                    } else {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(ByteCountFormatter.string(fromByteCount: Int64(card.bodyBytes), countStyle: .file)).font(.system(size: 12))
                            Text(verbatim: "sha256 " + grouped(card.bodySHA256)).font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                        }
                    }
                }
                Divider().padding(.leading, 14)
                DetailRow(label: L("Request ID")) {
                    Text(verbatim: grouped(card.digest)).font(.system(size: 12, weight: .medium, design: .monospaced))
                }
            }
            .padding(.horizontal, 20).padding(.top, 18)

            if let says = card.agentSays {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 5) {
                        Image(systemName: "text.bubble").font(.system(size: 10, weight: .semibold))
                        Text(verbatim: L("Agent says, not checked")).textCase(.uppercase).font(.system(size: 10, weight: .semibold)).tracking(0.4)
                    }
                    .foregroundStyle(.secondary)
                    // Display.safe also drops the rest of the format category (tag characters, soft hyphen) that
                    // SPEC 8's cleaning leaves in; both counts go into the line below.
                    let shown = Display.safe(says)
                    let hidden = card.agentSaysHidden + max(0, says.unicodeScalars.count - shown.unicodeScalars.count)
                    Text(verbatim: L("\u{201C}%1$@\u{201D}", shown)).font(.system(size: 12)).italic()
                        .fixedSize(horizontal: false, vertical: true).lineLimit(8)
                    if hidden > 0 {
                        Label(L(plural: "%lld hidden characters removed", hidden), systemImage: "eye.slash")
                            .font(.system(size: 11)).foregroundStyle(.orange)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 14).padding(.vertical, 10)
                .overlay(alignment: .leading) { Rectangle().fill(Color.primary.opacity(0.18)).frame(width: 2) }
                .padding(.horizontal, 20).padding(.top, 12)
            }

            if offersRemember {
                HStack(spacing: 6) {
                    Toggle(L("Remember for"), isOn: sampleRemember ? .constant(true) : $remember).toggleStyle(.checkbox).font(.system(size: 12))
                    Picker("", selection: $uses) {
                        ForEach([2, 5, 10, 20], id: \.self) { Text(verbatim: L(plural: "%lld reads", $0)).tag($0) }
                    }
                    .labelsHidden().pickerStyle(.menu).controlSize(.small).fixedSize().disabled(!remembering)
                    Text(verbatim: L("of this exact request, up to an hour")).font(.system(size: 11)).foregroundStyle(.secondary)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 22).padding(.top, 12)
            }

            let reason = remembering ? L(plural: "approve %lld reads of %1$@ %2$@ with %3$@", uses, card.method, card.origin, card.name)
                                     : L("approve once of %1$@ %2$@ with %3$@", card.method, card.origin, card.name)
            let boxLabel = remembering ? L(plural: "Touch ID to approve %lld reads", uses) : L("Touch ID to approve once")
            Group {
                if sample {
                    TouchSample(label: boxLabel)
                } else {
                    TouchApproval(reason: reason, label: boxLabel, armAfter: armAfter, watch: watch ?? TouchWatch(), refuseTooFast: true) { _ in
                        finish(remembering ? "remember \(uses)" : "once")
                    }
                }
            }
            .padding(.horizontal, 20).padding(.top, 14)

            Button(L("Deny")) { finish("deny") }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                .padding(.horizontal, 20).padding(.top, 10)
            if offerPass && card.isRead {
                // Opens the pass's own start panel (its own Touch ID); this card is then answered by that pass.
                Button { finish("pass") } label: {
                    Label { Text(verbatim: L("Start a 1 hour pass for %1$@ (reads)", Display.safe(card.agentName ?? L("this agent")))) }
                          icon: { Image(systemName: "timer") }
                        .font(.system(size: 12, weight: .medium))
                }
                .buttonStyle(.plain).foregroundStyle(Color.accentColor).padding(.top, 12)
            }
            Text(verbatim: L("No answer in %1$@ s denies it.", String(left))).font(.system(size: 11)).foregroundStyle(.secondary)
                .padding(.top, 8).padding(.bottom, 18)
        }
        .onAppear {
            guard deadline != nil else { return }
            // A modal panel runs the run loop in its own mode: a timer on the default mode alone never fires there.
            let t = Timer(timeInterval: 1, repeats: true) { _ in MainActor.assumeIsolated { now = Date() } }
            RunLoop.main.add(t, forMode: .common)
            RunLoop.main.add(t, forMode: .modalPanel)
            ticker = t
        }
        .onDisappear { ticker?.invalidate(); ticker = nil }
    }

    /// The first 16 hex digits in groups of four: enough to match the card with a receipt or a phone.
    private func grouped(_ hex: String) -> String {
        stride(from: 0, to: min(16, hex.count), by: 4).map { i in
            String(hex.dropFirst(i).prefix(4))
        }.joined(separator: " ")
    }
}

private let cardBlue: [Color] = [Color(red: 0.36, green: 0.52, blue: 1.0), Color(red: 0.20, green: 0.33, blue: 0.86)]
private let cardViolet: [Color] = [Color(red: 0.62, green: 0.45, blue: 1.0), Color(red: 0.42, green: 0.27, blue: 0.86)]

private func cardMono(_ s: String) -> some View {
    Text(verbatim: Display.safe(s)).font(.system(size: 12, design: .monospaced)).fixedSize(horizontal: false, vertical: true)
}

/// The Touch ID box as TouchApproval draws it, with a static glyph: a snapshot must not start an evaluation.
private struct TouchSample: View {
    let label: String
    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: "touchid").font(.system(size: 30, weight: .regular)).foregroundStyle(Color.pink.opacity(0.85))
                .frame(width: 44, height: 44)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: label).font(.system(size: 13, weight: .semibold))
                Text(verbatim: L("Rest your finger on the sensor")).font(.system(size: 11)).foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.accentColor.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.accentColor.opacity(0.25)))
    }
}

extension Snapshot {
    /// `hushporter snapshot DIR --approval [--lang en|sr-Cyrl|sr-Latn]`: the approval card samples, made-up requests only. Reads no vault.
    static func approvalCards(_ dir: String, lang: String = "en") -> Never {
        Loc.use(setting: lang)
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let zero = String(repeating: "0", count: 64)
        let write = ApprovalCard(name: "GITHUB_TOKEN", consumer: "grant:ci-runner-7:6f0c2a9e41b7d3c5", method: "POST",
                                 origin: "https://api.github.com", path: "/repos/kegolk/hushporter/issues",
                                 bodySHA256: "3f9ac21e0b77d4e1a6c95f0e2d81b4c7e3a90f12d6b85c4e7a1f03b9d2e6c8a4", bodyBytes: 412,
                                 agentSays: AgentSays.decode("Filing%20the%20flaky-test%20bug%20you%20asked%20for%2C%20with%20the%20CI%20log%20attached."))
        let read = ApprovalCard(name: "STRIPE_KEY", consumer: "grant:billing-bot:a41e77c0d2f95b38", method: "GET",
                                origin: "https://api.stripe.com", path: "/v1/charges?customer=cus_Q8f2&limit=20&created%5Bgte%5D=1793833215",
                                bodySHA256: zero, bodyBytes: 0,
                                agentSays: AgentSays.decode("Checking%20this%20month%27s%20charges%20for%20the%20refund%20report."))
        let hostileSays = AgentSays.decodeCounting("Refund%20%E2%80%AE00.5%24%E2%80%AC%20to%20the%E2%80%8B%20customer%0Aas%20you%20approved%20earlier")!
        // A hostile reason: a bidi override, a zero-width space and a newline hiding the tail. The card shows what is left.
        let hostile = ApprovalCard(name: "STRIPE_KEY", consumer: "local", method: "POST",
                                   origin: "https://api.stripe.com", path: "/v1/refunds?charge=ch_3PZ9&amount=999999",
                                   bodySHA256: "b0e4c1f97a2d38e6c5f10a9b7d43e2c8f61a05d9e3b7c24f8a6d1e0c9b35f72a", bodyBytes: 58,
                                   agentSays: hostileSays.text, agentSaysHidden: hostileSays.removed)
        // The films' card: a remote agent with a grant (so the Agent row shows) refunding an order. Made up.
        let acme = ApprovalCard(name: "ACME_API_KEY", consumer: "grant:billing-bot:5d2e8a71c04f9b36", method: "POST",
                                origin: "https://api.acme.example", path: "/v1/refunds",
                                bodySHA256: "7c1e5a0f93d24b6e8a1f07c3d9b25e46f0a8c31d7e94b2a5c6f18d03e7b49a2c", bodyBytes: 64,
                                agentSays: AgentSays.decode("Refunding%20order%204471."))
        for dark in [false, true] {
            let tag = dark ? "dark" : "light"
            for (n, c, r) in [("write", write, false), ("read", read, false), ("read-remember", read, true), ("hostile", hostile, false),
                              ("read-always-ask", read, false), ("acme", acme, false)] {
                writeHosted(ApprovalCardView(card: c, secondsLeft: 52, sample: true, sampleRemember: r, offerPass: c.isRead && n == "read",
                                             alwaysAsk: n == "read-always-ask", finish: { _ in })
                    .frame(width: 440).background(Color(nsColor: .windowBackgroundColor)).clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous)),
                            dark: dark, to: "\(dir)/approval-\(n)-\(tag).png")
            }
        }
        exit(0)
    }
}
