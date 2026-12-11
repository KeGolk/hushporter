import AppKit
import SwiftUI
import VaultCore

/// `connect github --client-id ID [--name NAME] [--scope SCOPES]` (S11): connect an account with the device flow.
/// Our panel shows the short code and opens the provider's page; the user approves there, then stores the result
/// with Touch ID. Nothing is printed: the agent that ran the command sees only whether it worked.
@MainActor
enum ConnectCommand {
    static let usage = "usage: hushporter connect github --client-id ID [--name NAME] [--scope 'repo read:org']"
        + "\n       register a free OAuth app at https://github.com/settings/applications/new with Enable Device Flow ticked; the client id is not a secret"

    static func run(_ a: [String]) -> Never {
        guard let pid = a.first, let p = DeviceFlow.provider(pid) else { fail(usage, code: 64) }
        let opt = { (flag: String) in a.firstIndex(of: flag).flatMap { $0 + 1 < a.count ? a[$0 + 1] : nil } }
        guard let clientId = opt("--client-id"), clientId.range(of: "^[A-Za-z0-9._-]{8,80}$", options: .regularExpression) != nil else { fail(usage, code: 64) }
        let name = opt("--name") ?? p.defaultName
        guard KeyName.isValid(name) else { fail("bad key name \(name)", code: 64) }
        let scope = opt("--scope") ?? p.defaultScope

        let (status, body) = post(DeviceFlow.codeRequest(p, clientId: clientId, scope: scope))
        guard status == 200, let code = DeviceFlow.parseCode(body) else {
            fail("\(p.title) did not give a code (HTTP \(status)): \(DeviceFlow.parsePoll(body, interval: 5))", code: 69)
        }
        let replacing = Store.value(name) != nil
        var got: DeviceFlow.Tokens?
        let answer = PanelHost.run(width: 400, timeout: TimeInterval(code.expiresIn)) { finish in
            ConnectView(provider: p, name: name, replacing: replacing, code: code, finish: finish) { tokens in got = tokens }
                .task { await poll(p, clientId: clientId, code: code) { got = $0 } fail: { _ in } }
        }
        guard answer == "ok", let tokens = got else { fail("not connected (cancelled, declined or timed out)", code: 77) }
        var pol = Store.policy()
        var r = pol.keys[name] ?? KeyRule()
        r.hosts = p.hosts
        r.note = "\(p.title) account connected with the device flow" + (scope.isEmpty ? "" : ", scope \(scope)")
        r.gate = DeviceFlow.rule(p, clientId: clientId, tokens: tokens)
        if replacing { r.rotated = Date() }
        pol.keys[name] = r
        do { try Store.put(name, tokens.refresh ?? tokens.access); try Store.save(pol) } catch { fail("\(error)") }
        Audit.log(.init(kind: "rule", key: name, outcome: "allowed", reason: "connect \(p.id) (\(tokens.refresh == nil ? "token" : "refresh token, minted by the gate"))"))
        print("connected \(p.title) as \(name) for \(p.hosts.joined(separator: ", ")). Use it with: hushporter gate \(name)")
        exit(0)
    }

    nonisolated static func post(_ r: URLRequest) -> (Int, Data) {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        let sem = DispatchSemaphore(value: 0)
        var out: (Int, Data) = (0, Data())
        // Stand-in 7.7: the device code and client id go to the provider only: system anchors, no redirects.
        URLSession(configuration: cfg, delegate: SystemTrustNoRedirect(), delegateQueue: nil).dataTask(with: r) { d, resp, _ in
            out = ((resp as? HTTPURLResponse)?.statusCode ?? 0, d ?? Data()); sem.signal()
        }.resume()
        sem.wait()
        return out
    }

    /// Polls at the provider's pace until a token, a refusal or the code's expiry. Never blocks the panel.
    static func poll(_ p: DeviceFlow.Provider, clientId: String, code: DeviceFlow.Code,
                     done: @escaping (DeviceFlow.Tokens) -> Void, fail: @escaping (String) -> Void) async {
        var interval = max(code.interval, 1)
        let end = Date().addingTimeInterval(TimeInterval(code.expiresIn))
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        let session = URLSession(configuration: cfg, delegate: SystemTrustNoRedirect(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        while Date() < end, !Task.isCancelled {
            try? await Task.sleep(nanoseconds: UInt64(interval) * 1_000_000_000)
            guard let (d, _) = try? await session.data(for: DeviceFlow.pollRequest(p, clientId: clientId, deviceCode: code.deviceCode)) else { continue }
            switch DeviceFlow.parsePoll(d, interval: interval) {
            case .pending: continue
            case .slowDown(let n): interval = n
            case .done(let t): ConnectState.shared.tokens = t; done(t); return
            case .failed(let why): ConnectState.shared.failure = why; fail(why); return
            }
        }
        ConnectState.shared.failure = "the code expired; start again"
    }
}

/// What the poll found, for the panel to show. Main actor only.
@MainActor
final class ConnectState: ObservableObject {
    static let shared = ConnectState()
    @Published var tokens: DeviceFlow.Tokens?
    @Published var failure: String?
}

struct ConnectView: View {
    let provider: DeviceFlow.Provider
    let name: String
    let replacing: Bool
    let code: DeviceFlow.Code
    let finish: (String?) -> Void
    let got: (DeviceFlow.Tokens) -> Void
    /// `demo` is for `snapshot --demo` only: 0 waiting, 1 approved on the provider's page, 2 failed.
    var demo: Int?
    @ObservedObject private var state = ConnectState.shared

    private let tint = [Color(red: 0.36, green: 0.52, blue: 1.0), Color(red: 0.20, green: 0.33, blue: 0.86)]
    private var approved: Bool { demo == 1 || (demo == nil && state.tokens != nil) }
    private var failure: String? { demo == 2 ? "you declined on the provider's page" : (demo == nil ? state.failure : nil) }

    var body: some View {
        VStack(spacing: 0) {
            IconTile(symbol: "link", colors: tint).padding(.top, 26)
            Text(verbatim: "Connect \(provider.title)").font(.system(size: 15, weight: .semibold)).padding(.top, 16)
            Text(approved ? "\(provider.title) approved. Store the connection as \(name) in your vault; Claude only ever sees the name."
                 : "Open \(provider.title) (the code is copied for you), enter it and approve. Hushporter keeps the result; Claude never sees it.")
                .font(.system(size: 12)).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4).padding(.horizontal, 28)
            Text(verbatim: code.userCode).font(.system(size: 28, weight: .semibold, design: .monospaced)).kerning(3)
                .textSelection(.enabled).opacity(approved ? 0.35 : 1).padding(.top, 18)
            if let failure {
                Label(failure, systemImage: "exclamationmark.triangle.fill").font(.system(size: 11)).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true).padding(.horizontal, 22).padding(.top, 12)
                Button("Close") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                    .padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 20)
            } else if approved && demo != nil {
                TouchLook().padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 20)   // the real one needs a live context
            } else if approved {
                TouchApproval(reason: (replacing ? "replace " : "save ") + "\(name) in your vault") { _ in
                    if let t = state.tokens { got(t) }
                    finish("ok")
                }
                .padding(.horizontal, 20).padding(.top, 16)
                Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                    .padding(.horizontal, 20).padding(.top, 10).padding(.bottom, 20)
            } else {
                HStack(spacing: 6) {
                    if demo == nil { ProgressView().controlSize(.small) } else { Image(systemName: "clock").font(.system(size: 11)).foregroundStyle(.secondary) }
                    Text("Waiting for you on \(URL(string: code.verificationURI)?.host ?? provider.title)").font(.system(size: 11)).foregroundStyle(.secondary)
                }.padding(.top, 10)
                HStack(spacing: 10) {
                    Button("Cancel") { finish(nil) }.buttonStyle(CapsuleButton()).keyboardShortcut(.cancelAction)
                    Button("Open \(provider.title)") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(code.userCode, forType: .string)
                        if let u = URL(string: code.verificationURI) { NSWorkspace.shared.open(u) }
                    }.buttonStyle(CapsuleButton(prominent: true)).keyboardShortcut(.defaultAction)
                }
                .padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 20)
            }
        }
    }
}
