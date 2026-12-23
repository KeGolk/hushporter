import VaultCore
import Foundation
import os
import Network

/// Base-URL mode: the agent calls http://127.0.0.1:PORT/<host>/<path>; the gate forwards to https://<host>/<path>.
/// No TLS interception, no CA. One request per connection (Connection: close).
public final class Server: @unchecked Sendable {
    let gate: Gate
    let listener: NWListener
    let relay: [RelayConsumer]?
    let dpop = DPoP()
    let audit: Audit
    let queue = DispatchQueue(label: "gate", attributes: .concurrent)
    /// Test builds only: send upstream traffic to a local plain-HTTP server. Compiled out of release builds, so
    /// nothing at runtime (env, flags, files) can point the gate's upstream anywhere but https://<bound host>.
    public var testUpstream: String?
    /// Test builds only, like testUpstream: the conformance harness's `clock` route (Stand-in 11.1). Release builds
    /// decide on the Mac's clock whatever this holds.
    public var testClock: (@Sendable () -> Date)?
    /// Test builds only: the conformance harness listens on a front port and passes each connection to this server on
    /// another, so the address its clients write in Host is the front one. Release builds judge Host by their own port.
    public var testAddressPort: Int?
    /// S2: executable run as `notify SUMMARY` when a request needs approval, with the link on its stdin (H3: argv is
    /// readable by every process with `ps`, and the link approves); URL base the phone can reach.
    public var notifyCommand: String?
    /// Item 2a (2026-11-24): the vault is locked on the Mac. The broker that started this gate watches the vault's
    /// unlock window and the screen, and says so with SIGUSR1 (locked) and SIGUSR2 (unlocked). While locked, every
    /// request for a key is refused (`locked`, 423); after the unlock the gate serves again, with no restart.
    public var locked: Bool {
        get { lockedState.withLock { $0 } }
        set { lockedState.withLock { $0 = newValue } }
    }
    private let lockedState = OSAllocatedUnfairLock(initialState: false)

    /// Starts the notify command: the summary in argv, the link as one line on stdin, never in argv or env.
    public static func notify(_ cmd: String, summary: String, link: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: cmd)
        p.arguments = [summary]
        let pipe = Pipe()
        p.standardInput = pipe; p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        let w = pipe.fileHandleForWriting.fileDescriptor
        _ = fcntl(w, F_SETNOSIGPIPE, 1)   // a script that exits without reading must not take the gate down
        guard (try? p.run()) != nil else { return }
        let line = Array((link + "\n").utf8)
        _ = line.withUnsafeBytes { Darwin.write(w, $0.baseAddress, $0.count) }
        try? pipe.fileHandleForWriting.close()
    }
    public var approveBase: String?
    public let approvals = Approvals()
    /// Stand-in 8: where held requests' cards go (the approver's URL); nil for the notification link of S2.
    public var approver: CardApprover?
    public private(set) var port: Int = 0
    var minters: [String: Minter] = [:]
    /// S11: where rotated refresh tokens go (the broker's pipe); see Minter.onRotate.
    public func onRotate(_ f: @escaping (String, String) -> Void) { for m in minters.values { m.onRotate = f } }
    /// S28: when set, a loopback connection is served only if the process behind it descends from one of these programs.
    public var allowedPeers: [String]?
    /// S4: set to enable CONNECT interception (loopback only).
    public var authority: Authority?
    /// S9: a 401 or 403 for a key also goes to the shared audit, where the menu bar app shows it. Test runs turn it off.
    public var reportRejections = true
    /// RT-09: how upstream names are resolved (once per request) and where a checked address is dialed. Seams for tests.
    var resolve: Pinned.Resolver = AddressGuard.resolve
    var dial: Pinned.Dialer = Pinned.literal
    /// Pass step 2: told the consumer of every refusal, after its receipt (the broker counts three for a use pass).
    public var onRefuse: ((String) -> Void)?
    /// Stand-in 9: the receipt log, when there is one (set with `use(receipts:)`).
    public private(set) var receipts: Receipts?

    /// Takes the receipt log: values are scrubbed out of its strings, and (SPEC 9, `Receipts.quotasOutliveARun`) each
    /// key's quota starts from what its forward lines already spent. Before `start`.
    public func use(receipts r: Receipts) {
        r.clean = { [gate] in gate.scrubValues($0) }
        if Receipts.quotasOutliveARun { gate.restoreQuotas(r.forwards) }
        receipts = r
    }

    /// The receipt for one decision: its `n`, -1 with no log, nil when the line could not be written.
    @discardableResult
    func receipt(_ raw: HTTP.Raw, host: String, path: String, consumer: String, name: String?, code: String?, bodyHandles: Int = 0,
                 approved: String? = nil, approval: String? = nil, pass: String? = nil) -> Int? {
        guard let receipts else { return -1 }
        let to = gate.logTarget(host, path)
        var f: [(String, Any)] = [("method", gate.logSafe(raw.method)), ("host", to.host), ("path", to.path), ("consumer", consumer)]
        if let name { f.append(("name", name)) }
        f.append(("decision", code == nil ? "forward" : "refuse"))
        if let code { f.append(("code", code)) }
        f += [("exposure", "E0"), ("body_sha256", VaultCore.Audit.sha256(raw.body))]
        if code == nil, bodyHandles > 0 { f.append(("body_handles", bodyHandles)) }
        // Stand-in 9: the digest a person approved, and the signed approval when one was given.
        if let approved { f.append(("approved", approved)) }
        if let approval { f.append(("approval", approval)) }
        // SPEC 9: the use pass that gave the approval (pass step 2).
        if let pass { f.append(("pass", pass)) }
        return receipts.write(f)
    }

    /// Stand-in 9: the line after a response the scrub had to deal with. Not a decision: it counts against no limit.
    /// `name` is the forward's key, null for a request without a handle.
    func notice(of n: Int, name: String?, value: Bool, credential: Bool, withheld: Bool) {
        var notices: [String] = []
        if value { notices.append("value-reflected") }
        if credential { notices.append("credential-withheld") }
        if withheld { notices.append("body-withheld") }
        guard !notices.isEmpty, let receipts else { return }
        receipts.write([("decision", "notice"), ("of", n), ("name", name.map { $0 as Any } ?? NSNull()), ("notices", notices)])
    }

    /// A refusal once the target is read: its receipt first, then the answer.
    func refuse(_ c: NWConnection, _ raw: HTTP.Raw, host: String, path: String, consumer: String, name: String? = nil,
                _ status: Int, _ reason: String, code: String? = nil, retryAfter: Int? = nil,
                approved: String? = nil, approval: String? = nil, pass: String? = nil) {
        let code = code ?? Server.defaultCode(status)
        // Stand-in 8 and 9: a request refused after a person approved it keeps that approval in its receipt.
        receipt(raw, host: host, path: path, consumer: consumer, name: name, code: code, approved: approved, approval: approval, pass: pass)
        onRefuse?(consumer)
        reply(c, status, reason, code: code, retryAfter: retryAfter)
    }
    let lock = NSLock()
    var tlsPorts: [String: Int] = [:]
    var tlsListeners: [NWListener] = []

    public init(gate: Gate, host: String, port: Int, relay: [RelayConsumer]?, audit: Audit) throws {
        guard relay != nil || host == "127.0.0.1" || host == "::1" else {
            throw GateError.badIntake("a non-loopback listen address needs --relay-token-file")
        }
        self.gate = gate
        self.relay = relay
        self.audit = audit
        // What the vault does not hold but reads like a credential goes too: another key's value, typed by hand.
        audit.clean = { [gate] in String(decoding: Shapes.redact(Data(gate.logSafe($0).utf8), standIn: true), as: UTF8.self) }
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: .init(host), port: .init(integerLiteral: UInt16(port)))
        params.allowLocalEndpointReuse = true
        listener = try NWListener(using: params)
        for g in gate.grants.values where g.processor != nil {
            minters[g.name] = Minter(grant: g) { [weak self] r in
                var r = r
                var checkAddr = true
                #if DEBUG
                // The conformance harness sends token requests to its upstream too: https://H/P goes to {upstream}/H/P.
                if let t = self?.testUpstream, let u = r.url, let h = u.host,
                   let to = URL(string: t.replacingOccurrences(of: "{host}", with: h) + u.path(percentEncoded: true) + (u.query(percentEncoded: true).map { "?" + $0 } ?? "")) {
                    r.url = to
                    checkAddr = false
                }
                #endif
                guard let self, let req = PinnedRequest(r) else { throw GateError.badIntake("mint: bad token URL") }
                // RT-09: one resolution, refused if any answer is private, then a connection to a checked address.
                // Token endpoints get the client secret: no proxy, no cookies, no redirects, system anchors only (7.7);
                // a token request fails after 15 seconds of silence (Stand-in 5.2).
                let host = HostName.normalize(req.host) ?? req.host
                let plan = Pinned.plan(host: host, check: checkAddr, resolve: self.resolve)
                if let why = plan.refusal { throw GateError.badIntake("mint SSRF refused: \(why)") }
                return try await Server.collect(req, addresses: plan.addresses, check: checkAddr, dial: self.dial, idle: 15, limit: 1 << 20)
            }
        }
    }

    /// One whole (small) response over a pinned connection, off the caller's thread.
    static func collect(_ r: PinnedRequest, addresses: [String], check: Bool, dial: @escaping Pinned.Dialer, idle: TimeInterval,
                        limit: Int) async throws -> (Int, Data) {
        final class Box: PinnedSink, @unchecked Sendable {
            var status = 0, data = Data(), over = false
            var done: ((Result<(Int, Data), Error>) -> Void)?
            let limit: Int
            init(limit: Int) { self.limit = limit }
            func head(status: Int, headers: [(String, String)]) { self.status = status }
            func body(_ d: Data) { if data.count + d.count > limit { over = true } else { data.append(d) } }
            func end(_ error: Error?) {
                if let error { done?(.failure(error)) }
                else if over { done?(.failure(PinnedError.badResponse("too large"))) }
                else { done?(.success((status, data))) }
            }
        }
        return try await withCheckedThrowingContinuation { k in
            let box = Box(limit: limit)
            box.done = { k.resume(with: $0) }
            Thread.detachNewThread { PinnedHTTP.exchange(r, addresses: addresses, check: check, dial: dial, idle: idle, sink: box) }
        }
    }

    /// SIGTERM (Stand-in C30): no new connections; requests already in flight finish in the caller's grace.
    public func stop() { listener.cancel() }

    public func start() async throws -> Int {
        let ready = AsyncStream<Int>.makeStream()
        listener.stateUpdateHandler = { [listener] s in
            switch s {
            case .ready: ready.continuation.yield(Int(listener.port?.rawValue ?? 0)); ready.continuation.finish()
            case .failed: ready.continuation.yield(-1); ready.continuation.finish()
            default: break
            }
        }
        listener.newConnectionHandler = { [weak self] c in self?.accept(c) }
        listener.start(queue: queue)
        DispatchQueue.global(qos: .utility).async { [audit] in audit.cleanEarlierLines() }
        for await p in ready.stream {
            guard p > 0 else { throw GateError.badIntake("cannot listen") }
            port = p
            return p
        }
        throw GateError.badIntake("cannot listen")
    }

    func accept(_ c: NWConnection) {
        c.start(queue: queue)
        if let peers = allowedPeers, case .hostPort(let h, let p) = c.endpoint {
            let addr = "\(h)".lowercased()
            if addr.hasPrefix("127.") || addr == "::1" || addr.hasPrefix("::ffff:127.") {
            // Every process holding the connection must pass (a shared socket is fail closed).
            let (ok, found) = Peer.check(clientPort: p.rawValue, gatePort: UInt16(port), programs: peers)
            guard let who = found else {
                audit.write("-", "-", "-", nil, 403, "peer unknown")
                return reply(c, 403, "the process behind this connection could not be identified")
            }
            guard ok else {
                audit.write("-", "-", "-", nil, 403, "peer \(who)")
                return reply(c, 403, "\(who) is not allowed to use the gate (allowed: \(peers.joined(separator: ", ")) and what they start)")
            }
            }
        }
        read(c, Data())
    }

    /// P6: the request so far, in one box: a Data passed down each receive was copied whole on every chunk, so a
    /// 16 MB upload cost about 16 MB times its chunk count in copies.
    final class Received: @unchecked Sendable {
        var data = Data()
        /// Stand-in 8: whether a card is open for this request, and whether the agent has closed its side since. The only
        /// part two threads share.
        let watch = OSAllocatedUnfairLock(initialState: (open: false, gone: false))
    }

    /// Stand-in 8: an agent that goes away while its card is open has nothing sent on a later yes, since it asks again and
    /// the person would approve the same write twice. So the connection is read on, and an end, a half-close or a reset
    /// is remembered. What else comes is dropped: a connection carries one request.
    func watch(_ c: NWConnection, _ box: Received) {
        guard box.watch.withLock({ $0.open && !$0.gone }) else { return }
        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [self] _, _, done, err in
            if done || err != nil { box.watch.withLock { $0.gone = true } } else { watch(c, box) }
        }
    }

    func read(_ c: NWConnection, _ buf: Data, fixedHost: String? = nil) {
        let box = Received()
        box.data = buf
        read(c, box, fixedHost: fixedHost)
    }

    /// Stand-in 6 and C23: the largest request body the gate takes, in bytes, as the manifest's `max_body` says. The
    /// body is read whole before the decision (its hash goes in a proof and a receipt), so this bounds what one request
    /// can make the gate hold. The head has a bound of its own.
    public static let maxBody = 16 * 1024 * 1024
    static let maxHead = 64 * 1024

    func read(_ c: NWConnection, _ box: Received, fixedHost: String? = nil) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [self] data, _, done, err in
            if let data { box.data.append(data) }
            // The head alone is bounded to maxHead even after \r\n\r\n arrives, and the body alone is measured and
            // refused from its Content-Length before reading it whole.
            if let headLen = HTTP.headLength(box.data) {
                if headLen > Server.maxHead { return reply(c, 431, "request head too large", code: "bad-request") }
            } else if box.data.count > Server.maxHead {
                return reply(c, 431, "request head too large", code: "bad-request")
            }
            switch HTTP.declaredBody(box.data) {
            case .some(let n) where n > Server.maxBody:
                return reply(c, 413, "the body is \(n) bytes; the gate takes at most \(Server.maxBody) (max_body in the manifest)", drain: true)
            default: break
            }
            if box.data.count > Server.maxHead + Server.maxBody { return reply(c, 413, "request too large") }
            switch HTTP.parse(box.data) {
            case .incomplete: break
            case .bad(let status, let why): return reply(c, status, why)
            case .request(let r):
                if done || err != nil { box.watch.withLock { $0.gone = true } }
                return handle(c, r, box, fixedHost: fixedHost)
            }
            if done || err != nil { c.cancel(); return }
            read(c, box, fixedHost: fixedHost)
        }
    }

    /// Stand-in 7.6: a refusal is a status, `STI-Refusal: CODE` and an RFC 9457 problem body; a 401 adds
    /// WWW-Authenticate, a 429 Retry-After. `detail` is the gate's own reason, which never holds a value.
    /// Stand-in 1.0.3 (7.1): the answer to a request not addressed to the gate. A plain text: no STI-Refusal, no receipt.
    func plain(_ c: NWConnection, _ status: Int, _ text: String) {
        let body = Data((text + "\n").utf8)
        let head = "HTTP/1.1 \(status) \(HTTPURLResponse.localizedString(forStatusCode: status))\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        c.send(content: Data(head.utf8) + body, completion: .contentProcessed { _ in c.cancel() })
    }

    func reply(_ c: NWConnection, _ status: Int, _ reason: String, code: String? = nil, retryAfter: Int? = nil, drain: Bool = false, extra: String = "") {
        let code = code ?? Server.defaultCode(status)
        let problem: [String: Any] = ["type": "tag:ivanm.dev,2026-03:stand-in:refusal:\(code)", "title": code.replacingOccurrences(of: "-", with: " "),
                                      "status": status, "detail": reason]
        let body = ((try? JSONSerialization.data(withJSONObject: problem, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data()) + Data("\n".utf8)
        var head = "HTTP/1.1 \(status) \(HTTPURLResponse.localizedString(forStatusCode: status))\r\nContent-Type: application/problem+json\r\nSTI-Refusal: \(code)\r\n"
        if status == 401 { head += "WWW-Authenticate: DPoP algs=\"ES256\"\r\n" }
        if status == 429, let retryAfter { head += "Retry-After: \(retryAfter)\r\n" }
        head += extra
        head += "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        // drain: a refusal sent while the client is still uploading (413 from Content-Length). Closing at once can reset
        // the connection before the client reads the answer (C23 failed so under load): what still arrives is read
        // and dropped, for at most 2 s, then the connection closes.
        c.send(content: Data(head.utf8) + body, completion: .contentProcessed { [queue] _ in
            guard drain else { return c.cancel() }
            let until = Date().addingTimeInterval(2)
            func discard() {
                c.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { _, _, done, err in
                    if done || err != nil || Date() > until { c.cancel() } else { discard() }
                }
            }
            discard()
            queue.asyncAfter(deadline: .now() + 2.1) { c.cancel() }
        })
    }

    /// The code for a refusal made outside Gate.decide, by status.
    static func defaultCode(_ status: Int) -> String {
        switch status {
        case 400, 405: "bad-request"
        case 401: "consumer-proof"
        case 413: "too-large"
        case 415: "encoded-body"
        case 429: "rate-limited"
        case 502: "upstream"
        case 503: "audit-failed"
        default: "out-of-scope"
        }
    }

    /// 1.0.3: a loopback gate answers only requests addressed to itself. A web page that points its own name at
    /// 127.0.0.1 (DNS rebinding) reaches this port as a same-origin page, with its name in Host and, when the browser
    /// sends one, in Origin; a page cannot set either. So: an origin-form target, exactly one Host that is this gate's
    /// address with its exact port, and no Origin but this gate's own ("null" is foreign). CONNECT (interception) names
    /// its target in Host, so only its Origin is judged. The approve base the user set is the gate's own address for the
    /// approval page alone. Returns the reason for a refusal, or nil.
    /// The same check for the conformance harness, whose front answers the manifest itself.
    public static func foreignAddress(method: String, target: String, headers: [(String, String)], port: Int) -> String? {
        foreignAddress(HTTP.Raw(method: method, target: target, headers: headers, body: Data()), port: port, approveBase: nil)
    }

    static func foreignAddress(_ raw: HTTP.Raw, port: Int, approveBase: String?) -> String? {
        var hosts = ["127.0.0.1:\(port)", "localhost:\(port)", "[::1]:\(port)"]
        var origins = hosts.map { "http://" + $0 }
        if raw.target.hasPrefix("/_hushporter/approve/"), let b = approveBase.flatMap(URLComponents.init(string:)),
           let scheme = b.scheme?.lowercased(), let h = b.host?.lowercased() {
            let authority = (h.contains(":") ? "[\(h)]" : h) + (b.port.map { ":\($0)" } ?? "")
            hosts.append(authority); origins.append(scheme + "://" + authority)
        }
        let named = { (n: String) in raw.headers.filter { $0.0.caseInsensitiveCompare(n) == .orderedSame }.map { $0.1.lowercased() } }
        let origin = named("Origin")
        for o in origin where !origins.contains(o) { return "requests from a web page are refused: the gate takes none" }
        // Stand-in 1.0.3 (7.1): with no Origin, a browser still says where a fetch came from.
        if origin.isEmpty, named("Sec-Fetch-Site").contains(where: { !["same-origin", "none"].contains($0) }) {
            return "requests from a web page are refused: the gate takes none"
        }
        if raw.method == "CONNECT" { return nil }
        guard raw.target.hasPrefix("/") else { return "send the path only (origin-form), not a full URL" }
        let host = named("Host")
        guard host.count == 1, hosts.contains(host[0]) else { return "the Host header must be this gate's address, 127.0.0.1:\(port)" }
        return nil
    }

    /// Stand-in 6: the manifest, to the gate's loopback peers. A relay gives it only to a grant holder with a proof
    /// (not built yet), so for now it answers 401 there: the names, hosts and limits of a relay's keys are not public.
    func standInManifest(_ c: NWConnection, _ raw: HTTP.Raw) {
        guard relay == nil else { return reply(c, 401, "the relay's manifest needs a grant and a proof", code: "consumer-proof") }
        guard raw.method == "GET" || raw.method == "HEAD" else { return reply(c, 405, "GET the manifest", code: "bad-request", extra: "Allow: GET, HEAD\r\n") }
        guard raw.body.isEmpty else { return reply(c, 400, "GET the manifest, with no body", code: "bad-request") }
        let body = gate.standInManifest(audience: approveBase ?? "http://127.0.0.1:\(port)", maxBody: Server.maxBody, receiptJWK: receipts?.publicJWK)
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        c.send(content: Data(head.utf8) + (raw.method == "HEAD" ? Data() : body), completion: .contentProcessed { _ in c.cancel() })
    }

    func handle(_ c: NWConnection, _ raw: HTTP.Raw, _ box: Received, fixedHost: String? = nil) {
        var raw = raw
        if let h = fixedHost {
            // Inside an intercepted tunnel: origin-form target, host fixed by the CONNECT that opened it.
            guard raw.target.hasPrefix("/") else { return reply(c, 400, "bad target") }
            raw.target = "/\(h)\(raw.target)"
        } else {
            var addressPort = port
            #if DEBUG
            if let p = testAddressPort { addressPort = p }
            #endif
            if relay == nil, let why = Server.foreignAddress(raw, port: addressPort, approveBase: approveBase) {
                // The header's text is not logged: it is the caller's, and could hold anything.
                audit.write(raw.method, "-", "-", nil, 403, "not addressed to the gate")
                return plain(c, 403, why)
            }
            if raw.method == "CONNECT" { return connect(c, raw) }
            if raw.target.hasPrefix("/_hushporter/approve/") { return approvalPage(c, raw) }
            // C60: a query changes nothing.
            if raw.target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)[0] == "/.well-known/stand-in" { return standInManifest(c, raw) }
            // Stand-in 1.0.3 (7.6): no other well-known path is the gate's, and none is a site.
            if raw.target.hasPrefix("/.well-known/") { return reply(c, 404, "the gate has no such path") }
        }
        // Route: /<host>/<rest>
        let parts = raw.target.dropFirst().split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard raw.target.hasPrefix("/"), let first = parts.first, !first.isEmpty else { return reply(c, 400, "use /<host>/<path>") }
        let host = String(first)
        let path = "/" + (parts.count > 1 ? String(parts[1]) : "")
        if locked {
            return refuse(c, raw, host: host, path: path, consumer: "local", 423,
                          "the vault is locked on the Mac: unlock it there, then try again", code: "locked")
        }
        var headers = raw.headers
        // Stand-in 9: who sent it, as far as is known yet; Gate.decide names the agent once a grant verifies.
        var who = relay != nil || gate.remote?.relay == true || headers.contains { $0.0.lowercased() == "sti-grant" } ? "remote" : "local"
        var consumer: RelayConsumer?
        if let list = relay, fixedHost == nil {
            let given = headers.first { $0.0.caseInsensitiveCompare("X-Hushporter-Relay") == .orderedSame }?.1 ?? ""
            guard let match = RelayConsumer.match(given, in: list) else {
                audit.write(raw.method, host, path, nil, 401, "relay token missing or wrong")
                return refuse(c, raw, host: host, path: path, consumer: who, 401, "relay token missing or wrong")
            }
            if let jkt = match.dpop {
                let proof = headers.first { $0.0.caseInsensitiveCompare("DPoP") == .orderedSame }?.1 ?? ""
                if let why = dpop.check(proof, jkt: jkt, method: raw.method, path: raw.target, accessToken: given) {
                    audit.write(raw.method, host, path, nil, 401, "relay \(match.name): \(why)")
                    return refuse(c, raw, host: host, path: path, consumer: "remote", 401, why)
                }
                headers.removeAll { $0.0.caseInsensitiveCompare("DPoP") == .orderedSame }   // ours, not the upstream's
            }
            consumer = match
        }
        // C33: checked before the hop-by-hop headers below are dropped, since dropping them would hide the ask.
        if Gate.wantsUpgrade(headers) {
            audit.write(raw.method, host, path, nil, 400, "asks to upgrade the connection")
            return refuse(c, raw, host: host, path: path, consumer: who, 400, "a request that asks to upgrade the connection (WebSocket, h2c) is not forwarded", code: "bad-request")
        }
        // S19: what the agent says the request is for, shown on the approval card as "agent says" and logged; never sent.
        // Stand-in 8: STI-Reason is percent-encoded UTF-8, cleaned for the card (AgentSays); X-Hushporter-Reason is the
        // older plain form.
        let says = headers.first { $0.0.caseInsensitiveCompare("STI-Reason") == .orderedSame }.flatMap { AgentSays.decodeCounting($0.1) }
        // For the log and the notification: masked first, then cut. Cut first, a value the agent typed leaves its start.
        let typed = headers.first { $0.0.caseInsensitiveCompare("STI-Reason") == .orderedSame }.flatMap { AgentSays.decodeWhole($0.1) }
            ?? headers.first { $0.0.caseInsensitiveCompare("X-Hushporter-Reason") == .orderedSame }?.1
        let reason = typed.map { String(gate.logSafe(Display.safe($0)).prefix(200)) }
        // Proxy-Authorization reaches Gate.decide (a handle in it is refused) and is dropped from every forward there.
        // C45: Trailer, Expect and every header a Connection header names go too (Gate.forThisHop), so the decision reads
        // the request as it is sent on.
        // STI-Reason stays: Gate.decide reads every STI-* header for handles (C56) and sends none on.
        let ours: Set<String> = ["x-hushporter-relay", "x-hushporter-reason"]
        headers = Gate.forThisHop(headers).filter { !ours.contains($0.0.lowercased()) }
        let req = Request(method: raw.method, host: host, path: path, headers: headers, body: raw.body)
        // S27: resolve a bound host before the gate decides, so a refused address uses up no rate or quota.
        // RT-09: this is the only resolution of a bound host for this request; the connection goes to one of these
        // checked addresses, even after an approval wait, and the name is never resolved again.
        var checkAddress = true
        #if DEBUG
        if testUpstream != nil { checkAddress = false }
        #endif
        var pinned: [String]?
        if checkAddress, let normal = HostName.normalize(host), gate.grants.values.contains(where: { $0.hosts.contains(normal) }) {
            let plan = Pinned.plan(host: normal, check: true, resolve: resolve)
            if let why = plan.refusal {
                audit.write(raw.method, normal, path, nil, 403, "address")
                return refuse(c, raw, host: host, path: path, consumer: who, 403, why)
            }
            pinned = plan.addresses
        }
        var now = Date()
        #if DEBUG
        if let c = testClock { now = c() }
        #endif
        // A query site changes the target (the value in its parameter): `sendPath` goes upstream, while every log line
        // and approval card keeps `path`, which holds the handle (masked in the log), never the value.
        let initial = gate.decide(req, now: now, consumer: &who)
        if relay != nil, who == "local" { who = "remote" }
        // Stand-in 8: a request that needs a person waits here; nothing was charged for it. Approved, it is decided
        // again (every limit checked and charged then) and goes on as any other.
        if case .refuse(_, let name, Gate.heldCode, _) = initial {
            let held = who
            box.watch.withLock { $0.open = true }
            watch(c, box)
            var ends: (client: UInt16, own: UInt16)?
            if case .hostPort(_, let p) = c.endpoint, case .hostPort(_, let o)? = c.currentPath?.localEndpoint { ends = (p.rawValue, o.rawValue) }
            Task { [ends] in
                // The kernel knows of an end at once; Network says so a moment later, or much later on a busy Mac.
                let there = { () -> Bool? in
                    guard let ends else { return nil }
                    return Peer.clientIsThere(clientPort: ends.client, gatePort: ends.own)
                }
                let known = there() != nil, opened = ContinuousClock.now
                let r = await hold(raw: raw, host: host, path: path, name: name, consumer: held, says: says, reason: reason, now: now)
                // Through a tunnel the end has two more connections to pass. No person is this fast; an approver that is a
                // program waits for that here.
                if r.code == nil, fixedHost != nil { try? await Task.sleep(until: opened + .milliseconds(100), clock: .continuous) }
                let gone = box.watch.withLock { w in w.open = false; return w.gone } || (known && there() != true)
                if let code = r.code {
                    audit.write(raw.method, host, path, name, 403, "not approved: \(r.why)")
                    return refuse(c, raw, host: host, path: path, consumer: held, name: name, 403, r.why, code: code)
                }
                if locked {
                    return refuse(c, raw, host: host, path: path, consumer: held, name: name, 423,
                                  "the vault is locked on the Mac: unlock it there, then try again", code: "locked",
                                  approved: r.digest, approval: r.jws, pass: r.pass)
                }
                if gone {
                    let why = "approved, but the agent had closed its connection by then: nothing was sent"
                    audit.write(raw.method, host, path, name, 403, why)
                    return refuse(c, raw, host: host, path: path, consumer: held, name: name, 403, why, code: "approval-timeout",
                                  approved: r.digest, approval: r.jws, pass: r.pass)
                }
                var again = req
                again.approved = true
                var later = Date()
                #if DEBUG
                if let c = testClock { later = c() }
                #endif
                var who2 = held
                let d = gate.decide(again, now: later, consumer: &who2)
                if relay != nil, who2 == "local" { who2 = "remote" }
                proceed(d, who: who2, approved: r.digest, approval: r.jws, pass: r.pass)
            }
            return
        }
        proceed(initial, who: who, approved: nil, approval: nil, pass: nil)

        func proceed(_ decided: Decision, who: String, approved: String?, approval: String?, pass: String?) {
        if locked {
            return refuse(c, raw, host: host, path: path, consumer: who, 423,
                          "the vault is locked on the Mac: unlock it there, then try again", code: "locked",
                          approved: approved, approval: approval, pass: pass)
        }
        var decision = decided
        var sendPath = path
        if case .forwardTo(let p, let o, let g) = decision { sendPath = p; decision = .forward(headers: o, grant: g) }
            switch decision {
            case .forwardTo: return reply(c, 500, "unreachable")
            case .refuse(let status, let why, let code, let retryAfter):
                audit.write(raw.method, host, path, nil, status, why)
                refuse(c, raw, host: host, path: path, consumer: who, status, why, code: code, retryAfter: retryAfter,
                       approved: approved, approval: approval, pass: pass)
            case .forward(let out, let grant):
                guard let normal = HostName.normalize(host) else { return refuse(c, raw, host: host, path: path, consumer: who, 400, "bad host", code: "bad-host") }
                // L7: through the relay the gate swaps keys, nothing else; a request without one is not the relay's to send.
                if consumer != nil, grant == nil {
                    audit.write(raw.method, normal, path, nil, 403, "relay request without a key")
                    return refuse(c, raw, host: host, path: path, consumer: who, 403, "relay requests must use a key")
                }
                // S15: a consumer's own limits narrow what the gate allows; they never widen it.
                if let rc = consumer, let why = rc.refusal(grant: grant, host: normal) {
                    audit.write(raw.method, normal, path, grant, 403, why)
                    return refuse(c, raw, host: host, path: path, consumer: who, name: grant, 403, why)
                }
                var base = "https://\(normal)"
                #if DEBUG
                // The conformance harness routes https://H to {upstream}/H: "{host}" in the test upstream becomes the host.
                if let t = testUpstream { base = t.replacingOccurrences(of: "{host}", with: normal) }
                #endif
                guard let url = URL(string: base + sendPath) else { return refuse(c, raw, host: host, path: path, consumer: who, name: grant, 400, "bad path") }
                // G4: refuse if building the URL changed the host or the path the gate just checked.
                var expectHost = normal, expectPath = sendPath
                #if DEBUG
                if let t = testUpstream, let tu = URL(string: t.replacingOccurrences(of: "{host}", with: normal)), let h = tu.host {
                    expectHost = h; expectPath = tu.path(percentEncoded: true) + sendPath
                }
                #endif
                guard Gate.forwardsAsChecked(url, host: expectHost, path: expectPath) else {
                    audit.write(raw.method, normal, path, grant, 400, "the URL would not go out as checked")
                    return refuse(c, raw, host: host, path: path, consumer: who, name: grant, 400, "the request URL does not parse to the checked host and path")
                }
                guard var u = PinnedRequest(URLRequest(url: url)) else {
                    return refuse(c, raw, host: host, path: path, consumer: who, name: grant, 400, "bad path")
                }
                u.method = raw.method
                // One header per name, whatever its case (URLRequest's setValue did the same), in a stable order.
                var named = Set<String>()
                u.headers = out.sorted { $0.key < $1.key }.filter { named.insert($0.key.lowercased()).inserted }.map { ($0.key, $0.value) }
                u.body = raw.body
                // The addresses checked above; a host checked by no one (no key binds it, or a test upstream) is
                // resolved here, once.
                let addresses: [String]
                if let pinned { addresses = pinned } else {
                    let plan = Pinned.plan(host: HostName.normalize(u.host) ?? u.host, check: false, resolve: resolve)
                    guard plan.refusal == nil else {
                        audit.write(raw.method, normal, path, grant, 502, "does not resolve")
                        return reply(c, 502, "\(normal) does not resolve", code: "upstream")
                    }
                    addresses = plan.addresses
                }
                let checkAt = pinned != nil, dialer = dial
                Task {
                    var extra: [(name: String, value: String)] = []
                    // Stand-in 7.4 step 10: the receipt, and the gate log for a key, before anything leaves (and before a
                    // token is minted for it). If either cannot be written, nothing is sent.
                    // C41: how many handles the body quoted, passed as they were (never swapped).
                    let quoted = Gate.found(in: String(decoding: raw.body, as: UTF8.self)).count
                    guard let n = receipt(raw, host: host, path: path, consumer: who, name: grant, code: nil, bodyHandles: quoted,
                                          approved: approved, approval: approval, pass: pass),
                          grant == nil || audit.write(raw.method, normal, path, grant, 0, "sending") else {
                        return reply(c, 503, "the receipt or the audit log could not be written; refusing to use a key unlogged", code: "audit-failed")
                    }
                    if let grant, let m = minters[grant], let g = gate.grants[grant] {
                        do {
                            // Stand-in 5.2: the mint line goes in the receipts before the token request leaves.
                            let tokenHost = g.tokenURL.flatMap { URL(string: $0)?.host } ?? ""
                            let t = try await m.current(now: now) { [self] in
                                receipts == nil || receipts!.write([("decision", "mint"), ("of", n), ("name", grant), ("host", tokenHost)]) != nil
                            }
                            let h = g.header.lowercased()
                            u.headers.removeAll { $0.0.lowercased() == h }
                            u.headers.append((g.header, HTTP.asRead(g.format.replacingOccurrences(of: "{value}", with: t))))
                            extra = m.minted.map { (name: grant, value: $0) }
                        } catch is Minter.AuditFailed {
                            return reply(c, 503, "the receipt for the mint could not be written; nothing was sent", code: "audit-failed")
                        } catch {
                            audit.write(raw.method, normal, path, grant, 502, "mint failed")
                            gate.giveBack(grant)
                            return reply(c, 502, "\(grant): could not mint a token", code: "upstream")
                        }
                    }
                    let fwd = Forward(conn: c, scrub: gate.scrubber(extra: extra), headerScrub: gate.scrubber(extra: extra)) { status in
                        guard let grant, KeyProbe.verdict(status) == .rejected else {
                            self.audit.write(raw.method, normal, path, grant, status, (consumer.map { "forwarded relay=\($0.name)" } ?? "forwarded") + (quoted > 0 ? " body_handles=\(quoted)" : "")); return
                        }
                        self.audit.write(raw.method, normal, path, grant, status, "rejected by host")
                        if self.reportRejections {
                            VaultCore.Audit.log(.init(kind: "rejected", key: grant, program: normal, outcome: "failed",
                                                      reason: KeyProbe.rejection(key: grant, host: normal, status: status)))
                        }
                    }
                    // S9: a plain 401 told the agent nothing about which key or why (stale GITHUB_TOKEN, 2026-10-24).
                    if let w = grant.flatMap({ gate.grants[$0]?.withholdFields }) { fwd.fields = FieldCut(names: w) }
                    if n >= 0 { fwd.onFound = { [self] v, c, w in notice(of: n, name: grant, value: v, credential: c, withheld: w) } }
                    if let grant {
                        fwd.notice = { KeyProbe.verdict($0) == .rejected ? KeyProbe.rejection(key: grant, host: normal, status: $0) : nil }
                        fwd.key = grant
                    }
                    fwd.start(u, addresses: addresses, check: checkAt, dial: dialer)
                }
            }
        }
    }
}

extension Server {
    /// Stand-in 8: asks a person about a held request. The approver's URL takes the card (SPEC 8); without one, the
    /// S2 notification link does, with its remembered reads. `code` is nil when approved.
    func hold(raw: HTTP.Raw, host: String, path: String, name: String, consumer: String, says: (text: String, removed: Int)?,
              reason: String?, now: Date) async -> (code: String?, why: String, digest: String?, jws: String?, pass: String?) {
        let normal = HostName.normalize(host) ?? host
        let alwaysAsk = gate.grants[name]?.alwaysAsk == true
        let kept = gate.approvalHeaders(name)
        if let approver {
            let card = ApprovalCard(name: name, consumer: consumer, method: raw.method, origin: "https://\(normal)", path: path,
                                    bodySHA256: VaultCore.Audit.sha256(raw.body), bodyBytes: raw.body.count,
                                    agentSays: says?.text, agentSaysHidden: says?.removed ?? 0)
            audit.write(raw.method, normal, path, name, 0, "approval asked" + (reason.map { "; agent says: \($0)" } ?? ""))
            let clock: () -> Date = { [weak self] in
                #if DEBUG
                if let c = self?.testClock { return c() }
                #endif
                return Date()
            }
            switch await approver.decide(card, audience: gate.remote?.audience ?? approveBase ?? "http://127.0.0.1:\(port)", now: clock,
                                         alwaysAsk: alwaysAsk, headers: Approvals.headerKey(raw.headers, site: kept.site, sigv4: kept.sigv4)) {
            case .approved(let d, let jws, let pass): return (nil, "approved", d, jws, pass)
            case .refused(let code, let why): return (code, why, nil, nil, nil)
            }
        }
        let scope = Approvals.scope(grant: name, method: raw.method, path: path, headers: raw.headers, site: kept.site, sigv4: kept.sigv4)
        if approvals.isApproved(scope, now: now, alwaysAsk: alwaysAsk) { return (nil, "remembered", nil, nil, nil) }
        guard let cmd = notifyCommand else { return ("approval-denied", "\(name) needs approval and no notification channel is set", nil, nil, nil) }
        // S19: the card shows what exactly would go: the body by size and hash, and the agent's reason.
        let write = Gate.isWrite(method: raw.method, headers: raw.headers, path: path, body: raw.body)
        // The notification can leave this Mac: a value typed into the path stays behind.
        var summary = "\(raw.method) \(normal)\(Approvals.target(gate.logTarget(normal, path).path)) with \(name)"
        if !raw.body.isEmpty { summary += ", body \(raw.body.count) bytes sha256 \(VaultCore.Audit.sha256(raw.body).prefix(16))" }
        if let reason { summary += "; agent says: \(reason)" }
        if write { summary += " (a write: approved once)" }
        audit.write(raw.method, normal, path, name, 0, "approval asked" + (reason.map { "; agent says: \($0)" } ?? ""))
        let base = approveBase ?? "http://127.0.0.1:\(port)"
        let ok = await approvals.ask(scope: scope, summary: summary, write: write, alwaysAsk: alwaysAsk) { t in
            Server.notify(cmd, summary: summary, link: "\(base)/_hushporter/approve/\(t)")
        }
        return ok ? (nil, "approved", nil, nil, nil) : ("approval-denied", "\(name): not approved", nil, nil, nil)
    }

    /// GET shows the request; only POST decides. Link previews and prefetchers use GET.
    func approvalPage(_ c: NWConnection, _ raw: HTTP.Raw) {
        let token = String(raw.target.dropFirst("/_hushporter/approve/".count).prefix { $0 != "?" })
        let esc = { (s: String) in Display.safe(s).replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: "\"", with: "&quot;") }
        func page(_ status: Int, _ body: String) {
            let html = Data("<!doctype html><meta name=viewport content='width=device-width'><title>Hushporter</title><body style='font:17px -apple-system;margin:24px'>\(body)</body>".utf8)
            let head = "HTTP/1.1 \(status) OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Length: \(html.count)\r\nConnection: close\r\n\r\n"
            c.send(content: Data(head.utf8) + html, completion: .contentProcessed { _ in c.cancel() })
        }
        guard token.count == 64, let summary = approvals.summary(token) else { return page(404, "<p>This request is gone: already decided or timed out.</p>") }
        if raw.method == "POST" {
            let form = String(decoding: raw.body, as: UTF8.self)
            let ok = form.contains("decision=approve")
            let remember = ok ? TimeInterval(form.split(separator: "&").first { $0.hasPrefix("remember=") }.flatMap { Int($0.dropFirst(9)) } ?? 0) : 0
            approvals.resolve(token, ok, remember: remember)
            return page(200, "<p>\(ok ? "Approved" : "Denied"): \(esc(summary))</p>")
        }
        // Offer the same remember choices the pending approval will accept.
        let choice = approvals.canRemember(token)
            ? "<select name=remember><option value=0>Just this once</option><option value=600>This exact request for 10 minutes</option><option value=3600>This exact request for 1 hour</option></select> "
            : "<input type=hidden name=remember value=0>"
        page(200, """
        <h2>Allow this request?</h2><p><b>\(esc(summary))</b></p>
        <form method=post><input type=hidden name=decision value=approve>\(choice)<button>Approve</button></form>
        <form method=post style='margin-top:16px'><input type=hidden name=decision value=deny><button>Deny</button></form>
        """)
    }
}

/// Streams one upstream response back, scrubbed. Redirects are returned to the agent, never followed, so the
/// real header never travels to a second host. RT-09: the request goes over one pinned connection (PinnedHTTP).
final class Forward: PinnedSink, @unchecked Sendable {
    let conn: NWConnection
    let scrub: Scrubber
    let headerScrub: Scrubber
    let done: (Int) -> Void
    /// A header line for the agent, by upstream status (S9).
    var notice: ((Int) -> String?)?
    /// The key the request carried, for `STI-Notice: key-rejected NAME` on a 401 or 403 (Stand-in 7.5).
    var key: String?
    var status = 502
    /// The response head, held until the first scrubbed body bytes go out or the response ends: a body the check cuts
    /// before any of it went out is withheld, and the head must say so (Stand-in 7.5, `body-withheld`).
    var head: String?
    var responded = false
    /// C46: the response is in a coding the swap point does not decode; its body is never read, and goes out empty.
    var codingWithheld = false
    var noBody = false
    /// A response header dropped because its name held a value (Stand-in 9, `value-reflected`).
    var droppedValueHeader = false
    /// Stand-in 7.5: a header that gives the agent a credential of its own was dropped, or a header value held a shape.
    var credentialHeader = false
    /// Stand-in 7.5: the key's withhold_fields, cut from the body after the scrub.
    var fields: FieldCut?
    /// HIGH-09: true when headerScrub cut the response head, so a clean 502 + body-withheld was emitted and no body may follow.
    var headerWithheld = false

    /// Response headers that hand the agent a credential of its own (Stand-in 7.5): dropped whole.
    static func givesCredential(_ name: String) -> Bool {
        let n = name.lowercased()
        return ["set-cookie", "set-cookie2", "authorization", "authentication-info"].contains(n)
            || ["token", "secret", "session", "passw", "apikey", "api-key", "api_key"].contains { n.contains($0) }
    }
    /// Stand-in 9: what the scrub met in this response (a value form, a key shape, a withheld or cut body), once it is
    /// all scrubbed and before its last bytes go, so the notice line comes before the next request's line.
    var onFound: ((_ value: Bool, _ credential: Bool, _ withheld: Bool) -> Void)?
    /// The pinned exchange delivers on its own thread; the scrubbing and sending happen here, in order for this
    /// response, in parallel with other responses.
    let q = DispatchQueue(label: "hushporter-gate.forward")

    /// RT-09: one connection per request, to an address checked when the request came in (no session pool, no
    /// proxy, no redirects, system anchors only, Stand-in 7.7). A connection the upstream ends is not reused.
    static let idle: TimeInterval = 60

    init(conn: NWConnection, scrub: Scrubber, headerScrub: Scrubber, done: @escaping (Int) -> Void) {
        self.conn = conn; self.scrub = scrub; self.headerScrub = headerScrub; self.done = done
    }

    func start(_ r: PinnedRequest, addresses: [String], check: Bool, dial: @escaping Pinned.Dialer) {
        noBody = r.method.uppercased() == "HEAD"
        Thread.detachNewThread { PinnedHTTP.exchange(r, addresses: addresses, check: check, dial: dial, idle: Forward.idle, sink: self) }
    }

    func head(status: Int, headers: [(String, String)]) { q.async { self.respond(status: status, headers: headers) } }
    func body(_ d: Data) { q.async { self.received(d) } }
    func end(_ error: Error?) { q.async { self.complete(error) } }

    func respond(status code: Int, headers: [(String, String)]) {
        status = code
        let drop: Set<String> = ["content-length", "transfer-encoding", "content-encoding", "connection"]
        // C46 (7.5): gzip, x-gzip and deflate, one coding, are decoded (PinnedHTTP does it) and so scrubbed. Any other
        // coding (br, zstd, a list, a second header, an unknown name) is bytes the scrub cannot read: the body is
        // withheld. Repeated Content-Encoding headers are joined with ", ", so two headers read as a list.
        let ce = headers.filter { Gate.fieldText($0.0) == "content-encoding" }.map { Gate.fieldText($0.1) }
        if !ce.isEmpty, ce.count > 1 || !["", "identity", "gzip", "x-gzip", "deflate"].contains(ce[0]),
           !(noBody || status == 204 || status == 304 || status < 200) { codingWithheld = true }
        var head = "HTTP/1.1 \(status) \(HTTP.asRead(HTTPURLResponse.localizedString(forStatusCode: status)))\r\n"   // one character a byte, as `headers`
        for (k, v) in headers {
            let key = k
            if drop.contains(key.lowercased()) || key.lowercased().hasPrefix("sti-") { continue }
            // A header NAME holding a value is never legitimate, and URLSession changes its case: dropped whole.
            if headerScrub.holdsSecretIgnoringCase(key) { droppedValueHeader = true; continue }
            if Forward.givesCredential(key) { credentialHeader = true; continue }
            // Only the notice is decided here, on the text with the values in it marked. The marks themselves are made when
            // the head goes out (`headerScrub`): values first, then token shapes. A shape marked first took the start of a
            // value that stood right behind text the caller chose, and the rest of the value went out readable.
            let value = headerScrub.valuesMarked(HTTP.raw(v))
            if Shapes.redact(value, standIn: true) != value { credentialHeader = true }
            head += "\(key): \(v)\r\n"
        }
        if let n = notice?(status) { head += "X-Hushporter-Notice: \(HTTP.asRead(n))\r\n" }
        self.head = head
        responded = true
        if codingWithheld { sendHead(withheld: true); return }   // C46: nothing of the body is waited for
        // A stream whose first bytes the scrubber holds (a long token) must not wait for more to show its head: after a
        // short bound the head goes without a notice, as when a stream is cut after it started.
        q.asyncAfter(deadline: .now() + Forward.headBound) { self.sendHead(withheld: false) }
    }

    /// How long the head waits for the first scrubbed bytes (Stand-in 7.5 body-withheld needs it to wait at all).
    static let headBound: TimeInterval = 0.25

    /// Sends the held head once, with the notices it can still carry, in Stand-in's order.
    func sendHead(withheld: Bool) {
        guard var h = head else { return }
        head = nil
        var notices: [String] = []
        if let key, KeyProbe.verdict(status) == .rejected { notices.append("key-rejected \(key)") }
        if credentialHeader { notices.append("credential-withheld") }
        if withheld { notices.append("body-withheld") }
        if !notices.isEmpty { h += "STI-Notice: \(notices.joined(separator: ", "))\r\n" }
        h += "Connection: close\r\n\r\n"
        var safe = headerScrub.feed(HTTP.raw(h))
        safe.append(headerScrub.finish())
        if headerScrub.isCut {
            headerWithheld = true
            status = 502
            let clean = "HTTP/1.1 502 Bad Gateway\r\nSTI-Notice: body-withheld\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            conn.send(content: Data(clean.utf8), completion: .idempotent)
            return
        }
        conn.send(content: safe, completion: .idempotent)
    }

    func received(_ data: Data) {
        if headerWithheld { return }
        if codingWithheld { sendHead(withheld: true); return }   // C46: never read, never sent
        scrub.feed(data) { piece in
            let out = fields?.feed(piece) ?? piece
            guard !out.isEmpty else { return }
            sendHead(withheld: false)
            if !headerWithheld { conn.send(content: out, completion: .idempotent) }
        }
    }

    func complete(_ error: Error?) {
        if error != nil, !responded {
            let body = "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nhushporter-gate: upstream failed\n"
            conn.send(content: Data(body.utf8), completion: .idempotent)
        }
        // Still holding the head: none of the body went out, so a cut stream is a withheld body. The last piece waits, to
        // go with the end of the connection; a long run of NULs before it goes in blocks.
        var tail = Data(), headSent = false
        scrub.finish { piece in
            let out = fields?.feed(piece) ?? piece
            if !headSent { sendHead(withheld: codingWithheld); headSent = true }
            if !tail.isEmpty, !headerWithheld { conn.send(content: tail, completion: .idempotent) }
            tail = out
        }
        if let f = fields { tail.append(f.finish()) }
        if !headSent { sendHead(withheld: scrub.isCut || codingWithheld) }
        if headerWithheld { tail = Data() }
        let value = scrub.markedValue || headerScrub.markedValue || droppedValueHeader
        let credential = scrub.markedShape || headerScrub.markedShape || credentialHeader || fields?.cut == true
        let withheld = scrub.isCut || codingWithheld || headerWithheld
        if value || credential || withheld { onFound?(value, credential, withheld) }
        conn.send(content: tail, isComplete: true, completion: .contentProcessed { [conn] _ in conn.cancel() })
        done(status)
    }
}

public enum HTTP {
    public struct Raw { public var method: String; public var target: String; public var headers: [(String, String)]; public var body: Data }
    public enum Parsed { case incomplete, bad(Int, String), request(Raw) }

    /// Byte length of the request head (including `\r\n\r\n`), or nil if incomplete.
    static func headLength(_ buf: Data) -> Int? {
        guard let end = buf.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        return end.upperBound - buf.startIndex
    }

    /// The body length a complete head declares (0 without Content-Length); nil while the head is incomplete. A bad
    /// value is left to `parse`, which refuses it.
    static func declaredBody(_ buf: Data) -> Int? {
        guard let end = buf.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let head = String(decoding: buf[..<end.lowerBound], as: UTF8.self).lowercased()
        for l in head.components(separatedBy: "\r\n").dropFirst() where l.hasPrefix("content-length:") {
            return Int(l.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)) ?? 0
        }
        return 0
    }

    /// A header value read byte for byte (parse) goes on as the bytes it came in: valid UTF-8 is read as UTF-8 again, so
    /// a client's `café` is not sent as `cafÃ©`.
    static func wire(_ v: String) -> String {
        guard v.unicodeScalars.contains(where: { $0.value > 0x7F }), v.unicodeScalars.allSatisfy({ $0.value <= 0xFF }) else { return v }
        return String(validatingUTF8: v.unicodeScalars.map { CChar(truncatingIfNeeded: $0.value) } + [0]) ?? v
    }

    /// Header text as `parse` reads it, one character a byte, and back. A value goes into a header as its UTF-8 in that shape:
    /// put in as text, `\u{E9}` was sent as the one byte 0xE9 (SPEC 7.5 has UTF-8, 1.0.3).
    static func text(_ d: Data) -> String { String(String.UnicodeScalarView(d.map { Unicode.Scalar($0) })) }
    static func asRead(_ v: String) -> String { v.utf8.allSatisfy { $0 < 0x80 } ? v : text(Data(v.utf8)) }
    static func raw(_ v: String) -> Data {
        v.unicodeScalars.allSatisfy { $0.value <= 0xFF } ? Data(v.unicodeScalars.map { UInt8($0.value) }) : Data(v.utf8)
    }

    public static func parse(_ buf: Data) -> Parsed {
        guard let end = buf.range(of: Data("\r\n\r\n".utf8)) else { return .incomplete }
        // C44: header values are bytes (the proof hashes Content-Type that way): each header byte is one character, so a lone
        // 0xC0 or 0xA0 survives as itself. The request line stays UTF-8, as a target with raw UTF-8 bytes is one string.
        let headBytes = buf[..<end.lowerBound]
        let lineEnd = headBytes.range(of: Data("\r\n".utf8))?.lowerBound ?? headBytes.endIndex
        let startLine = String(decoding: headBytes[..<lineEnd], as: UTF8.self)
        var lines = lineEnd < headBytes.endIndex
            ? (String(data: headBytes[(lineEnd + 2)...], encoding: .isoLatin1) ?? "").components(separatedBy: "\r\n") : []
        let start = startLine.split(separator: " ")
        guard start.count == 3, start[2].hasPrefix("HTTP/1.") else { return .bad(400, "bad request line") }
        var headers: [(String, String)] = []
        for l in lines {
            guard let i = l.firstIndex(of: ":") else { return .bad(400, "bad header") }
            // RFC 9112 §5.1: no whitespace is allowed before ':' in a header field name.
            let rawName = String(l[..<i])
            guard !rawName.isEmpty,
                  rawName.utf8.allSatisfy({ b in
                      (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A)
                          || "!#$%&'*+-.^_`|~".utf8.contains(b)
                  }) else {
                return .bad(400, "bad header name")
            }
            // C44: a value is trimmed of spaces and tabs only, never of a no-break space.
            headers.append((rawName, String(l[l.index(after: i)...]).trimmingCharacters(in: CharacterSet(charactersIn: " \t"))))
        }
        if headers.contains(where: { $0.0.lowercased() == "transfer-encoding" }) { return .bad(411, "chunked request bodies are not supported; send Content-Length") }
        let clHeaders = headers.filter { $0.0.lowercased() == "content-length" }
        guard clHeaders.count <= 1 else { return .bad(400, "multiple Content-Length headers") }
        let len: Int
        if let rawCL = clHeaders.first?.1 {
            guard !rawCL.isEmpty, rawCL.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }), let parsed = Int(rawCL), parsed >= 0 else {
                return .bad(400, "bad Content-Length")
            }
            len = parsed
        } else {
            len = 0
        }
        let body = buf[end.upperBound...]
        if body.count < len { return .incomplete }
        return .request(Raw(method: String(start[0]), target: String(start[1]), headers: headers, body: Data(body.prefix(len))))
    }

    static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8), y = Array(b.utf8)
        guard x.count == y.count, !y.isEmpty else { return false }
        return zip(x, y).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }
}

/// Names, hosts, paths without query, status. Never values or placeholders.
public final class Audit: @unchecked Sendable {
    /// P8: one formatter (thread-safe) for every line; making one per line cost more than writing the line.
    nonisolated(unsafe) static let iso = ISO8601DateFormatter()
    let url: URL?
    let lock = NSLock()
    /// The log, open between lines (opening, seeking and closing it for each line cost about 20 us a line, and a
    /// forwarded request writes two). Appends only. Before each line the file at `url` is compared with the one held
    /// open, so a log that was moved away, deleted or replaced is followed to a new file at the path. A symlink at the
    /// path is never followed, and a log with a second name (a hard link) is never written (the state folder is the
    /// agent's to write in; `OwnFile`): the line fails, so the request is refused.
    private var fd: Int32 = -1
    private var held = (dev: dev_t(0), ino: ino_t(0))
    public init(url: URL?) { self.url = url }
    deinit { if fd >= 0 { close(fd) } }
    /// Takes the values out of what a caller wrote, before a line is cut and written. Whoever holds the values sets it
    /// (`Server`, `PGGate`), before the first line.
    var clean: (String) -> String = { $0 }
    /// false when the line could not be written; the forward path refuses then, so no key is used unlogged.
    @discardableResult
    func write(_ method: String, _ host: String, _ path: String, _ grant: String?, _ status: Int, _ why: String) -> Bool {
        guard let url else { return true }
        // Host and path as they stand in the line, side by side: a value can hold a `/`. Before the query is cut: it can
        // hold a `?` too. The mark holds no space, which ends a field here.
        let target = clean(host + path)
        var why = clean(why)
        // The reason can name the host, and here the host is the first part of a value.
        if target != host + path, !host.isEmpty, clean(host) == host, clean(path) == path { why = why.replacingOccurrences(of: host, with: "[secret]") }
        let line = Data(Audit.line(Date(), clean(method).replacingOccurrences(of: " ", with: ":"), "",
                                   target.replacingOccurrences(of: "[secret ", with: "[secret:"), grant, status, why).utf8)
        lock.lock(); defer { lock.unlock() }
        var now = stat()
        if fd < 0 || lstat(url.path, &now) != 0 || now.st_dev != held.dev || now.st_ino != held.ino {
            if fd >= 0 { close(fd); fd = -1 }
            let f = OwnFile.open(url.path)
            guard f >= 0 else { return false }
            var opened = stat()
            guard fstat(f, &opened) == 0 else { close(f); return false }
            fd = f; held = (opened.st_dev, opened.st_ino)
        }
        // A name added to the held log since the last line (a hard link) stops it too.
        guard OwnFile.isOwnPlain(fd) else { close(fd); fd = -1; return false }
        let ok = line.withUnsafeBytes { b -> Bool in
            var at = 0
            while at < b.count {
                let n = Darwin.write(fd, b.baseAddress! + at, b.count - at)
                if n < 0 { if errno == EINTR { continue }; return false }
                at += n
            }
            return true
        }
        if !ok { close(fd); fd = -1 }
        return ok
    }

    /// Lines an earlier version wrote can hold a value a caller had typed. Each such field is overwritten with `*` where
    /// it stands, so a line another gate appends meanwhile is not lost.
    func cleanEarlierLines(reading size: Int = 1 << 20) {
        guard let url else { return }
        let file = Darwin.open(url.path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
        guard file >= 0 else { return }
        defer { close(file) }
        guard OwnFile.isOwnPlain(file) else { return }
        let holds = { [clean] (b: ArraySlice<UInt8>) in let s = String(decoding: b, as: UTF8.self); return clean(s) != s }
        var block = [UInt8](repeating: 0, count: size), at: off_t = 0
        while true {
            let n = pread(file, &block, block.count, at)
            guard n > 0 else { return }
            guard let last = block[..<n].lastIndex(of: 0x0A) else {
                guard n == block.count, n < 1 << 26 else { return }
                block += [UInt8](repeating: 0, count: n)   // a line longer than the block
                continue
            }
            if holds(block[...last]) {
                for line in block[..<last].split(separator: 0x0A) where holds(line) {
                    // The time of a line stays. A value that spans two fields takes the rest of the line.
                    let fields = line.split(separator: 0x20).dropFirst().filter { holds($0) }
                    for f in fields.isEmpty ? [line.dropFirst(21)] : fields {
                        let stars = [UInt8](repeating: 0x2A, count: f.count)
                        guard pwrite(file, stars, stars.count, at + off_t(f.startIndex)) == stars.count else { return }
                    }
                }
            }
            at += off_t(last + 1)
        }
    }

    /// One line per event: placeholders masked, control characters (a bare CR or LF in a request target would forge
    /// a second line) shown as `?`.
    static func line(_ at: Date, _ method: String, _ host: String, _ path: String, _ grant: String?, _ status: Int, _ why: String) -> String {
        let p = String(path.split(separator: "?", maxSplits: 1).first ?? "")
        let clean = { (s: String) -> String in
            let masked = Gate.pattern.stringByReplacingMatches(in: s, range: NSRange(s.startIndex..., in: s), withTemplate: "$1$2…")
            return String(String.UnicodeScalarView(masked.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? "?" : $0 }))
        }
        return "\(Audit.iso.string(from: at)) \(clean(method)) \(clean(host))\(clean(p)) key=\(grant ?? "-") status=\(status) \(clean(why))\n"
    }
}
