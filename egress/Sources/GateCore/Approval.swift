import Foundation
import VaultCore
import Security

/// Human approval for grants marked `approve` (ROADMAP S2). The gate holds the request, sends a link through a
/// notification command (ntfy, Pushover, a Messages script: the user's choice), and continues only when the user
/// POSTs the approve form. The link carries a 32-byte random token that only the notification channel ever sees.
/// GET shows the request and never approves, so a messenger's link preview cannot approve anything.
public final class Approvals: @unchecked Sendable {
    struct Pending {
        let summary: String
        let scope: String
        let write: Bool
        let alwaysAsk: Bool
        let cont: CheckedContinuation<Bool, Never>

        var canRemember: Bool { !write && !alwaysAsk }
    }
    /// S19: a remembered approval covers one grant, method and path, for a time and a number of uses.
    struct Remembered { var until: Date; var uses: Int }
    static let maxUses = 20
    let lock = NSLock()
    var pending: [String: Pending] = [:]
    var remembered: [String: Remembered] = [:]
    let timeout: TimeInterval

    public init(timeout: TimeInterval = 120) { self.timeout = timeout }

    public static func token() -> String {
        var b = [UInt8](repeating: 0, count: 32)
        precondition(SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess)
        return b.map { String(format: "%02x", $0) }.joined()
    }

    /// The scope a remembered approval is held under: the grant, the method and the path with its query (G2: an
    /// approved `?id=1` does not approve `?id=2`), and (1.0.3) the request's headers by `headerKey`.
    public static func scope(grant: String, method: String, path: String, headers: [(String, String)] = [], site: String? = nil, sigv4: Bool = false) -> String {
        "\(grant) \(method.uppercased()) \(path) \(headerKey(headers, site: site, sigv4: sigv4))"
    }

    /// 1.0.3: headers left out of a remembered read's key, by exact name. Framing and hop-by-hop ones the gate handles
    /// itself, and ones that change on every request: W3C trace context, Sentry's trace, request ids, and the retry
    /// count the Anthropic and OpenAI SDKs send. Every other header counts, so a header missing here asks once too
    /// often, never too rarely.
    static let perRequest: Set<String> = ["host", "content-length", "connection", "keep-alive", "proxy-connection", "te", "trailer",
                                          "transfer-encoding", "upgrade", "traceparent", "tracestate", "sentry-trace", "x-request-id",
                                          "x-stainless-retry-count"]

    /// Stand-in 1.0.3 (SPEC 8, C58): what the swap point drops before it forwards does not count either.
    static let dropped: Set<String> = ["range", "if-range", "dpop", "accept-encoding", "accept-charset", "proxy-authorization"]
    /// At a SigV4 site, the signature's own headers, which change with every request.
    static let sigv4Own: Set<String> = ["authorization", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token"]

    /// A hash of the request's headers but `perRequest`, `dropped`, `STI-*`, the site's own header (`site`, which holds
    /// the handle) and, at a SigV4 site, `sigv4Own`: names in lower case, values as sent, sorted, so their order does
    /// not count and a second copy does.
    public static func headerKey(_ headers: [(String, String)], site: String? = nil, sigv4: Bool = false) -> String {
        var lines: [String] = []
        let own = site?.lowercased()
        for (name, value) in headers {
            let n = name.lowercased()
            if perRequest.contains(n) || dropped.contains(n) || n.hasPrefix("sti-") || n == own || (sigv4 && sigv4Own.contains(n)) { continue }
            lines.append(n + ":" + value + "\n")
        }
        lines.sort()
        return String(VaultCore.Audit.sha256(Data(lines.joined().utf8)).prefix(32))
    }

    /// G2: the path and query as the card shows them: made safe to read, and cut with the hash of the whole target
    /// when it is long, so what is approved is exactly what was shown.
    public static func target(_ path: String) -> String {
        let safe = Display.safe(path)
        guard safe.count > 240 else { return safe }
        return safe.prefix(200) + "... (\(path.utf8.count) bytes, sha256 \(VaultCore.Audit.sha256(Data(path.utf8)).prefix(16)))"
    }

    /// Uses one remembered approval for this scope, if one is left.
    public func isApproved(_ scope: String, now: Date = Date(), alwaysAsk: Bool = false) -> Bool {
        guard !alwaysAsk else { return false }
        return lock.withLock {
            guard var r = remembered[scope], r.until > now, r.uses > 0 else { remembered[scope] = nil; return false }
            r.uses -= 1
            remembered[scope] = r.uses > 0 ? r : nil
            return true
        }
    }

    /// Waits for a decision. `notify` gets the token and must deliver the link out of band.
    /// Writes and always-ask grants require a fresh decision each time.
    public func ask(scope: String, summary: String, write: Bool, alwaysAsk: Bool = false, notify: (String) -> Void) async -> Bool {
        let t = Approvals.token()
        return await withCheckedContinuation { c in
            lock.withLock { pending[t] = Pending(summary: summary, scope: scope, write: write, alwaysAsk: alwaysAsk, cont: c) }
            notify(t)
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [weak self] in _ = self?.resolve(t, false, remember: 0) }
        }
    }

    public func summary(_ token: String) -> String? { lock.withLock { pending[token]?.summary } }
    public func isWrite(_ token: String) -> Bool { lock.withLock { pending[token]?.write ?? true } }

    func canRemember(_ token: String) -> Bool { lock.withLock { pending[token]?.canRemember ?? false } }

    /// Returns false when the token is unknown or already used.
    @discardableResult
    public func resolve(_ token: String, _ ok: Bool, remember: TimeInterval) -> Bool {
        guard let p = lock.withLock({ pending.removeValue(forKey: token) }) else { return false }
        if ok, remember > 0, p.canRemember {
            lock.withLock { remembered[p.scope] = Remembered(until: Date().addingTimeInterval(min(remember, 3600)), uses: Approvals.maxUses) }
        }
        p.cont.resume(returning: ok)
        return true
    }
}

/// Stand-in 8.1: the device keys of the user. Once the swap point has had any (from its configuration or a
/// `sti-devices+jwt` statement), only a signed approval counts, even after the list goes empty.
public final class ApprovalDevices: @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [(x: String, y: String)] = []
    private var had = false
    private var seq = -1
    /// Moves on with each list taken: what was approved for later under an older list is forgotten, since the device
    /// that approved it may be the one taken away.
    private var epoch = 0
    var currentEpoch: Int { lock.withLock { epoch } }

    public init(jwks: [Any]) throws {
        keys = try jwks.map { try GrantJOSE.jwk($0) }
        had = !keys.isEmpty
    }

    var current: (had: Bool, keys: [(x: String, y: String)]) { lock.withLock { (had: had, keys: keys) } }

    /// A device list from the custodian replaces the keys. nil when taken, else why not.
    func replace(_ list: [Any], seq s: Int) -> String? {
        let parsed: [(x: String, y: String)]
        do {
            parsed = try list.map { d in
                guard let o = d as? [String: Any] else { throw GrantError("each device is {name, jwk}") }
                if let k = o.keys.first(where: { $0 != "name" && $0 != "jwk" }) { throw GrantError("unknown device member \(k)") }
                guard o["name"] is String else { throw GrantError("a device has no name") }
                return try GrantJOSE.jwk(o["jwk"])
            }
        } catch let e as GrantError { return e.reason } catch { return "unreadable device list" }
        return lock.withLock {
            guard s > seq else { return "a seq already used" }
            seq = s; keys = parsed; had = true; epoch += 1
            return nil
        }
    }
}

/// Stand-in 8: the card a held request shows the approver, POSTed as JSON to the approver's URL. A 200 JSON answer
/// is the decision; anything else is a timeout. One card per consumer and key waits at a time; a remembered read is
/// kept for its digest only.
public final class CardApprover: @unchecked Sendable {
    /// `pass`: the Mac's use pass gave this approval (pass step 2, SPEC 8.2); its id goes into the receipt. Only from an
    /// unsigned answer, the only kind the Mac panel gives; never next to a signed one (8.1).
    public enum Outcome: Equatable { case approved(digest: String, jws: String?, pass: String? = nil), refused(code: String, reason: String) }

    public let url: URL
    public let devices: ApprovalDevices
    let timeout: TimeInterval
    private let lock = NSLock()
    private var waiting: Set<String> = []
    private var remembered: [String: (until: Date, uses: Int, epoch: Int)] = [:]
    private var usedJTIs: [String: Date] = [:]

    /// How a card reaches the approver: the HTTP status and body of its answer, nil when nothing came back. Tests
    /// stub it; the default POSTs to `url`.
    let post: @Sendable (Data) async -> (status: Int, body: Data)?

    public init(url: URL, devices: ApprovalDevices, timeout: TimeInterval = 60,
                post: (@Sendable (Data) async -> (status: Int, body: Data)?)? = nil) {
        self.url = url; self.devices = devices; self.timeout = timeout
        self.post = post ?? { [url, timeout] card in
            var q = URLRequest(url: url, timeoutInterval: timeout)
            q.httpMethod = "POST"
            q.setValue("application/json", forHTTPHeaderField: "Content-Type")
            q.httpBody = card
            // The Mac's own panel is on loopback: no system proxy sees the card or its token.
            let session = CardApprover.isLoopback(url) ? CardApprover.loopbackSession : URLSession.shared
            guard let (data, resp) = try? await session.data(for: q), let h = resp as? HTTPURLResponse else { return nil }
            return (h.statusCode, data)
        }
    }

    static func isLoopback(_ u: URL) -> Bool { u.host == "127.0.0.1" || u.host == "::1" }

    /// No proxy, no cookies, no cache, no redirects: the card and the token in its address go to the panel and nowhere else.
    static let loopbackSession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.httpCookieAcceptPolicy = .never
        cfg.httpShouldSetCookies = false
        cfg.urlCache = nil
        return URLSession(configuration: cfg, delegate: NoRedirect(), delegateQueue: nil)
    }()

    final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse, newRequest: URLRequest,
                        completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
    }

    /// The JSON the approver gets (SPEC 8). Never a value: the key by name, the body by hash and length.
    public static func json(_ c: ApprovalCard) -> Data {
        let o: [String: Any] = ["name": c.name, "consumer": c.consumer, "method": c.method, "origin": c.origin, "path": c.path,
                                "body_sha256": c.bodySHA256, "body_bytes": c.bodyBytes,
                                "agent_says": c.agentSays.map { $0 as Any } ?? NSNull(), "exposure": c.exposure, "digest": c.digest]
        return (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data()
    }

    /// `alwaysAsk`: the key is marked "always ask" (SPEC 8.2); an answer that names a pass is then a denial, and no
    /// answer for it is remembered or taken from what was remembered before the mark.
    /// `headers`: `Approvals.headerKey` of the request (1.0.3): a remembered read approves only the same headers.
    public func decide(_ card: ApprovalCard, audience: String, now: @escaping () -> Date, alwaysAsk: Bool = false,
                       headers: String = "") async -> Outcome {
        let digest = card.digest, kept = digest + "\u{0}" + headers
        let slot = card.consumer + "\u{0}" + card.name
        let early: Outcome? = lock.withLock {
            if card.isRead, !alwaysAsk, var r = remembered[kept] {
                if r.until > now(), r.uses > 0, r.epoch == devices.currentEpoch {
                    r.uses -= 1
                    remembered[kept] = r.uses > 0 ? r : nil
                    return .approved(digest: digest, jws: nil)
                }
                remembered[kept] = nil
            }
            if waiting.contains(slot) { return .refused(code: "approval-timeout", reason: "a card for this agent and key is already waiting for the user") }
            waiting.insert(slot)
            return nil
        }
        if let early { return early }
        defer { _ = lock.withLock { waiting.remove(slot) } }

        let timedOut = Outcome.refused(code: "approval-timeout", reason: "the approver did not answer in time")
        // One JSON object and nothing else: no byte order mark before it, no text after it (SPEC 8).
        guard let r = await post(CardApprover.json(card)), r.status == 200, !r.body.starts(with: [0xEF, 0xBB, 0xBF]),
              let answer = (try? JSONSerialization.jsonObject(with: r.body.prefix(1 << 20))) as? [String: Any] else { return timedOut }

        let t = now()
        var allow: Bool, jws: String?, pass: String?
        let said: [String: Any]
        let (had, keys) = devices.current
        if had {
            // 8.1: the signed claims decide; unsigned fields next to the token count for nothing.
            guard let tok = answer["jws"] as? String,
                  let p = keys.lazy.compactMap({ try? GrantJOSE.verify(tok, key: $0) }).first else {
                return .refused(code: "approval-denied", reason: "only an approval signed by a registered device counts here")
            }
            let c = p.claims
            guard p.header["typ"] as? String == "sti-approval+jwt", c["aud"] as? String == audience,
                  let iat = GrantJOSE.integer(c["iat"]), let exp = GrantJOSE.integer(c["exp"]),
                  let jti = c["jti"] as? String, !jti.isEmpty,
                  abs(t.timeIntervalSince1970 - Double(iat)) <= 120, Double(exp) > t.timeIntervalSince1970, exp - iat <= 300 else {
                return .refused(code: "approval-denied", reason: "the signed approval is not valid here and now")
            }
            let fresh = lock.withLock { () -> Bool in
                usedJTIs = usedJTIs.filter { $0.value > t }
                guard usedJTIs[jti] == nil else { return false }
                usedJTIs[jti] = Date(timeIntervalSince1970: Double(exp))
                return true
            }
            guard fresh else { return .refused(code: "approval-denied", reason: "the signed approval was already used") }
            allow = c["decision"] as? String == "allow" && c["digest"] as? String == digest
            said = c
            jws = tok
        } else {
            // Only allow and deny are answers: anything else is no answer, and approves nothing.
            guard let d = answer["decision"] as? String, d == "allow" || d == "deny" else { return timedOut }
            allow = d == "allow" && answer["digest"] as? String == digest
            said = answer
            pass = (answer["pass"] as? String).flatMap { UsePass.validID($0) ? $0 : nil }
        }
        // A `remember` or `uses` that is not a whole number remembers nothing.
        let remember = GrantJOSE.integer(said["remember"]), uses = said["uses"] == nil ? 20 : GrantJOSE.integer(said["uses"])
        guard allow else { return .refused(code: "approval-denied", reason: "the user did not approve this request") }
        // SPEC 8.2: a pass is a standing approval held by the approver. It never approves an "always ask" key, and
        // the swap point never remembers its answer, so a pass revoked at the approver stops the next request.
        if pass != nil, alwaysAsk { return .refused(code: "approval-denied", reason: "a pass cannot approve a key marked always ask") }
        // A write is approved once. A read may be remembered for its digest: min(remember, 3600) s and min(uses, 20)
        // requests counting this one. Never a pass answer, and never any answer for an "always ask" key.
        if card.isRead, let remember, let uses, remember > 0, min(uses, 20) - 1 > 0, pass == nil, !alwaysAsk {
            let epoch = devices.currentEpoch
            lock.withLock { remembered[kept] = (t.addingTimeInterval(TimeInterval(min(remember, 3600))), min(uses, 20) - 1, epoch) }
        }
        return .approved(digest: digest, jws: jws, pass: pass)
    }
}
