// Stand-in conformance adapter (SPEC 11.1): runs GateCore behind the harness interface so the black-box suite in
// protocol/conformance can judge it. Debug builds only; a release build of this target refuses to run, and
// install.sh never builds or installs it. It maps the suite's key policies onto GateCore grants, serves the manifest
// from GateCore's own placeholders, and answers the test routes GateCore has no equivalent for with 501, so each gap
// shows up as a failing case instead of being papered over here. It never prints a value.
import Foundation

#if DEBUG
import Network
import GateCore

func die(_ why: String) -> Never { FileHandle.standardError.write(Data("standin-harness: \(why)\n".utf8)); exit(2) }

guard let i = CommandLine.arguments.firstIndex(of: "--config"), i + 1 < CommandLine.arguments.count,
      let raw = FileManager.default.contents(atPath: CommandLine.arguments[i + 1]),
      let config = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any] else { die("usage: standin-harness --config FILE") }
guard config["standin_harness"] as? Int == 1 else { die("standin_harness must be 1") }

// Key policies (SPEC 5.3), closed world: an unknown member, a typo or a zero limit stops the start (C21).
let keyMembers: Set = ["name", "value", "locations", "site", "actions", "paths", "limits", "approval", "always_ask", "exp", "note", "body_handles", "deny_paths", "withhold_fields"]
let siteMembers: Set = ["header", "template", "prefix", "query", "sigv4", "mint", "basic"]
let limitMembers: Set = ["per_minute", "quota", "hours", "tz"]
var grants: [Grant] = []
var policies: [String: [String: Any]] = [:]
for case let k as [String: Any] in config["keys"] as? [Any] ?? [] {
    guard let name = k["name"] as? String, let value = k["value"] as? String else { die("a key needs name and value") }
    if let bad = Set(k.keys).subtracting(keyMembers).first { die("\(name): unknown member \(bad)") }
    let locations = k["locations"] as? [String] ?? []
    let hosts = locations.map { $0.hasPrefix("https://") ? String($0.dropFirst(8)) : $0 }
    var g = Grant(name: name, value: value, hosts: hosts)
    if let site = k["site"] as? [String: Any] {
        if let bad = Set(site.keys).subtracting(siteMembers).first { die("\(name): unknown site member \(bad)") }
        if let q = site["query"] { guard let q = q as? String else { die("\(name): site.query is a parameter name") }; g.query = q }
        if let v = site["sigv4"] {
            guard let v = v as? [String: Any], Set(v.keys) == ["access_key_id", "region", "service"], let id = v["access_key_id"] as? String,
                  let rg = v["region"] as? String, let sv = v["service"] as? String else { die("\(name): site.sigv4 is {access_key_id, region, service}") }
            g.sigv4Site = .init(accessKeyId: id, region: rg, service: sv)
        }
        if let b = site["basic"] {
            // The whole site: {basic: {username}} and nothing beside it.
            guard site.count == 1, let b = b as? [String: Any], Set(b.keys) == ["username"], let u = b["username"] as? String else { die("\(name): site.basic is {username}, the whole site") }
            g.basicUsername = u
        }
        if let m = site["mint"] {
            // Stand-in 5.2, closed world: kind, token_url, client_id, body, audience, subject. GateCore checks the rest at start.
            guard let m = m as? [String: Any], Set(m.keys).isSubset(of: ["kind", "token_url", "client_id", "body", "audience", "subject"]), let kind = m["kind"] as? String,
                  let url = m["token_url"] as? String else { die("\(name): site.mint is {kind, token_url, client_id, body, audience, subject}") }
            g.processor = kind; g.tokenURL = url
            if let c = m["client_id"] { guard let c = c as? String else { die("\(name): client_id is a string") }; g.clientId = c }
            if let b = m["body"] { guard let b = b as? String else { die("\(name): body is a string") }; g.mintBody = b }
            if let a = m["audience"] { guard let a = a as? String else { die("\(name): audience is a string") }; g.mintAudience = a }
            if let s = m["subject"] { guard let s = s as? String else { die("\(name): subject is a string") }; g.mintSubject = s }
        }
        if let h = site["header"] as? String { g.header = h }
        if let t = site["template"] as? String { g.format = t.replacingOccurrences(of: "{secret}", with: "{value}") }
        if let p = site["prefix"] as? String { g.placeholderPrefix = p }
    }
    if let b = k["body_handles"] { guard let b = b as? String, ["refuse", "pass"].contains(b) else { die("\(name): body_handles is refuse or pass") }; g.bodyHandles = b }
    if let d = k["deny_paths"] { guard let d = d as? [String] else { die("\(name): deny_paths is a list of paths") }; g.denyPaths = d }
    if let w = k["withhold_fields"] { guard let w = w as? [String] else { die("\(name): withhold_fields is a list of names") }; g.withholdFields = w }
    g.methods = k["actions"] as? [String] ?? []
    g.pathPrefixes = k["paths"] as? [String] ?? []
    if let l = k["limits"] as? [String: Any] {
        if let bad = Set(l.keys).subtracting(limitMembers).first { die("\(name): unknown limit \(bad)") }
        if let n = l["per_minute"] { guard let n = n as? Int, n > 0 else { die("\(name): per_minute must be above 0") }; g.perMinute = n }
        if let n = l["quota"] { guard let n = n as? Int, n > 0 else { die("\(name): quota must be above 0") }; g.quota = n }
        if let h = l["hours"] as? String { g.hours = h }
        if let z = l["tz"] as? String { g.hoursTZ = z }   // GateCore refuses a bad zone, or one without hours
    }
    // Stand-in 8: "each" holds every request of the key, "writes" every one that is not a read.
    if let a = k["approval"] as? String {
        guard ["writes", "each", "none"].contains(a) else { die("\(name): approval \(a)") }
        g.approve = a == "each"; g.approveWrites = a == "writes"
    }
    // SPEC 8.2: a key the user marked "always ask": no pass answer approves it.
    if let v = k["always_ask"] { guard let v = v as? Bool else { die("\(name): always_ask is true or false") }; g.alwaysAsk = v }
    if let e = k["exp"] as? Double { g.expiresAt = Date(timeIntervalSince1970: e) }
    g.note = k["note"] as? String
    grants.append(g)
    policies[name] = k
}

// The `clock` route (SPEC 11.1): an offset from the Mac's clock, so the clock runs on from the time it was set to.
final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var offset: TimeInterval = 0
    func now() -> Date { lock.withLock { Date().addingTimeInterval(offset) } }
    func set(_ t: Double) { lock.withLock { offset = t - Date().timeIntervalSince1970 } }
}
let clock = Clock()
let handleTTL = (config["handle_ttl"] as? Double).map { max(0, $0) } ?? 0

let gate: Gate
do { gate = try Gate(grants: grants, handleTTL: handleTTL, now: clock.now()) } catch { die("refused the key policies: \(error)") }
let audience = config["audience"] as? String ?? ""
let publicURL = config["public_url"] as? String ?? audience
let relay = config["relay"] as? Bool ?? false
// Remote consumers (7.4 step 4): the custodian that signs root grants and statements.
if let cu = config["custodian"] as? [String: Any], let id = cu["id"] as? String, let jwk = cu["jwk"] as? [String: Any],
   let x = jwk["x"] as? String, let y = jwk["y"] as? String {
    gate.remote = GateRemote(custodianID: id, custodianJWK: (x, y), audience: audience, publicURL: publicURL, relay: relay)
} else if relay { die("a relay needs a custodian") }
// Stand-in 9: the receipt log, its key and the head the log must match. A log that does not verify stops the start
// (C30); a relay syncs every line to the disk before the request leaves.
guard let rc = config["receipts"] as? [String: Any], let rpath = rc["path"] as? String,
      let rkey = (rc["key_hex"] as? String).flatMap(Receipts.unhex) else { die("receipts needs path and key_hex") }
var rhead: Receipts.Head?
if let h = rc["head"] as? [String: Any] {
    guard let n = h["count"] as? Int, let l = h["last"] as? String else { die("receipts.head is {count, last}") }
    rhead = .init(count: n, last: l)
}
let receipts: Receipts
do { receipts = try Receipts(path: rpath, key: rkey, head: rhead, sync: relay) } catch { die("\(error)") }
receipts.now = { clock.now() }
let inner: Server
// The gate's own text log is not the receipt log: it stays off here.
do { inner = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil)) } catch { die("\(error)") }
inner.use(receipts: receipts)
inner.reportRejections = false
inner.testClock = { clock.now() }
if let up = config["upstream"] as? String { inner.testUpstream = up + "/{host}" }
// Stand-in 8 and 11.1: each held request's card goes to the approver's URL as JSON; with device keys only a signed
// approval counts (8.1), and a custodian's device list replaces them.
if let ap = config["approver"] as? [String: Any] {
    guard let u = (ap["url"] as? String).flatMap(URL.init(string:)) else { die("approver needs a url") }
    let devices: ApprovalDevices
    do { devices = try ApprovalDevices(jwks: ap["device_keys"] as? [Any] ?? []) } catch { die("approver.device_keys: \(error)") }
    inner.approver = CardApprover(url: u, devices: devices, timeout: 30)
    gate.remote?.devices = devices
}
let innerPort: Int
do { innerPort = try await inner.start() } catch { die("\(error)") }

/// The manifest (SPEC 6) from GateCore's placeholders. No value is ever read into it.
func manifest(only: Set<String>? = nil) -> Data {
    // The handle without the vendor prefix: the prefix is the site's, and the agent sends prefix + handle.
    let now = clock.now()
    let keys: [[String: Any]] = grants.filter { only?.contains($0.name) ?? true }.map { g in
        let p = policies[g.name] ?? [:]
        var site: [String: Any] = ["header": g.header, "template": g.format.replacingOccurrences(of: "{value}", with: "{secret}"), "prefix": g.placeholderPrefix]
        if let q = (p["site"] as? [String: Any])?["query"] { site = ["query": q] }
        if let s = g.sigv4Site { site = ["sigv4": ["region": s.region, "service": s.service]] }
        if let k = g.processor { site["mint"] = ["kind": k] }
        if let u = g.basicUsername { site = ["basic": ["username": u]] }
        var o: [String: Any] = [
            "name": g.name, "handle": String((gate.placeholder(for: g.name, now: now) ?? "").dropFirst(g.placeholderPrefix.count)), "locations": p["locations"] ?? [], "site": site,
            "actions": g.methods, "paths": g.pathPrefixes, "limits": p["limits"] ?? [String: Any](),
            "approval": p["approval"] ?? "none", "exposure": "E0", "base_url": "\(audience)/\(g.hosts.first ?? "")",
        ]
        if let e = p["exp"] { o["exp"] = e }
        if let n = p["note"] { o["note"] = n }
        if g.bodyHandles == "pass" { o["body_handles"] = "pass" }
        if !g.denyPaths.isEmpty { o["deny_paths"] = g.denyPaths }
        if let w = g.withholdFields { o["withhold_fields"] = w }
        if let e = gate.handleExpiry(for: g.name, now: now) { o["handle_exp"] = Int(e.timeIntervalSince1970) }
        return o
    }
    let m: [String: Any] = ["stand_in": "1.0", "audience": audience, "max_body": Server.maxBody, "keys": keys, "receipt_jwk": receipts.publicJWK]
    return (try? JSONSerialization.data(withJSONObject: m, options: [.sortedKeys])) ?? Data("{}".utf8)
}

/// The suite's entry point: the manifest and test routes are answered here, everything else is piped byte for byte
/// to GateCore's own server, so GateCore parses and judges every request exactly as it would in the gate.
final class Front: @unchecked Sendable {
    let q = DispatchQueue(label: "standin-front")
    let listener: NWListener
    // 127.0.0.1 only: `.any` is the dual-stack wildcard on every interface, and macOS can hand out a port another
    // process already holds on 127.0.0.1, so the suite's http://127.0.0.1:P would reach that process instead.
    init() throws {
        let p = NWParameters.tcp
        p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
        listener = try NWListener(using: p)
    }

    func start() async -> Int {
        let ready = AsyncStream<Int>.makeStream()
        listener.stateUpdateHandler = { [listener] s in
            if case .ready = s { ready.continuation.yield(Int(listener.port?.rawValue ?? 0)); ready.continuation.finish() }
            if case .failed = s { ready.continuation.yield(-1); ready.continuation.finish() }
        }
        listener.newConnectionHandler = { [weak self] c in self?.accept(c) }
        listener.start(queue: q)
        for await p in ready.stream { return p }
        return -1
    }

    func accept(_ c: NWConnection) { c.start(queue: q); head(c, Data()) }

    func head(_ c: NWConnection, _ buf: Data) {
        if let end = buf.range(of: Data("\r\n\r\n".utf8)) {
            let line = String(decoding: buf[..<end.lowerBound], as: UTF8.self).split(separator: "\r\n").first ?? ""
            let parts = line.split(separator: " ")
            let target = parts.count > 1 ? String(parts[1]) : ""
            if target.hasPrefix("/.well-known/stand-in") || target.hasPrefix("/.sti-test/") {
                let length = Int(String(decoding: buf[..<end.lowerBound], as: UTF8.self).split(separator: "\r\n")
                    .first { $0.lowercased().hasPrefix("content-length:") }?.split(separator: ":").last?.trimmingCharacters(in: .whitespaces) ?? "0") ?? 0
                return body(c, buf, from: end.upperBound, length: length, target: target)
            }
            return pipe(c, buf)
        }
        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [self] d, _, done, err in
            guard let d, err == nil, !(done && d.isEmpty) else { return c.cancel() }
            head(c, buf + d)
        }
    }

    func body(_ c: NWConnection, _ buf: Data, from: Int, length: Int, target: String) {
        guard buf.count - from >= length else {
            return c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [self] d, _, _, err in
                guard let d, err == nil, !d.isEmpty else { return c.cancel() }
                body(c, buf + d, from: from, length: length, target: target)
            }
        }
        let headLines = String(decoding: buf[..<from], as: UTF8.self).split(separator: "\r\n")
        let header = { (n: String) -> String? in
            headLines.dropFirst().first { $0.lowercased().hasPrefix(n + ":") }.map { String($0.dropFirst(n.count + 1)).trimmingCharacters(in: .whitespaces) }
        }
        let payload = buf.subdata(in: from..<(from + length))
        if !relay, target.hasPrefix("/.well-known/") {
            // The gate's own rules for its own paths (Stand-in 7.1 and 7.6), as Server applies them to the real gate.
            let first = headLines.first.map(String.init) ?? ""
            let method = first.split(separator: " ").first.map(String.init) ?? ""
            let fields: [(String, String)] = headLines.dropFirst().compactMap { l in
                guard let i = l.firstIndex(of: ":") else { return nil }
                return (String(l[..<i]), String(l[l.index(after: i)...]).trimmingCharacters(in: .whitespaces))
            }
            if let why = Server.foreignAddress(method: method, target: target, headers: fields, port: inner.testAddressPort ?? 0) {
                let b = Data(why.utf8)
                let h = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(b.count)\r\nConnection: close\r\n\r\n"
                return c.send(content: Data(h.utf8) + b, completion: .contentProcessed { _ in c.cancel() })
            }
            let path = target.split(separator: "?", maxSplits: 1).first.map(String.init) ?? target
            if path == "/.well-known/stand-in", method != "GET", method != "HEAD" {
                let h = "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                return c.send(content: Data(h.utf8), completion: .contentProcessed { _ in c.cancel() })
            }
            if path != "/.well-known/stand-in", path != "/.well-known/stand-in/statements" {
                return answer(c, 404, Data(#"{"error":"the gate has no such path"}"#.utf8))
            }
        }
        if target == "/.well-known/stand-in/statements" {
            guard let remote = gate.remote else { return answer(c, 400, Data(#"{"error":"no custodian"}"#.utf8)) }
            let why = remote.apply(statement: String(decoding: payload, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines), now: clock.now())
            return why == nil ? answer(c, 200, Data("{}".utf8))
                : answer(c, 400, (try? JSONSerialization.data(withJSONObject: ["error": why!])) ?? Data(), refusal: "bad-statement")
        }
        if target.hasPrefix("/.well-known/stand-in") {
            // A relay's manifest goes only to a grant holder with a fresh proof, and names only the granted keys.
            guard relay, let remote = gate.remote else { return answer(c, 200, manifest()) }
            guard let chain = header("sti-grant") else { return answer(c, 401, Data(#"{"error":"a grant and a proof"}"#.utf8), refusal: "consumer-proof") }
            let (links, _) = remote.verify(chain: chain, proof: header("dpop"), method: "GET", host: ".well-known", target: "/stand-in",
                                           body: Data(), contentType: nil, now: clock.now())
            guard let leaf = links?.last else { return answer(c, 401, Data(#"{"error":"grant refused"}"#.utf8), refusal: "consumer-proof") }
            return answer(c, 200, manifest(only: Set(leaf.details.map(\.identifier))))
        }
        let args = (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any] ?? [:]
        switch target {
        case "/.sti-test/clock":
            guard let t = args["now"] as? Double else { return answer(c, 400, Data(#"{"error":"now"}"#.utf8)) }
            clock.set(t)
            return answer(c, 200, Data("{}".utf8))
        case "/.sti-test/rotate":
            guard let n = args["name"] as? String, gate.rotate(n, now: clock.now()) else { return answer(c, 404, Data(#"{"error":"no such key"}"#.utf8)) }
            return answer(c, 200, Data("{}".utf8))
        case "/.sti-test/receipts-head":
            let h = receipts.head()
            return answer(c, 200, (try? JSONSerialization.data(withJSONObject: ["count": h.count, "last": h.last])) ?? Data())
        case "/.sti-test/export":
            guard let from = args["from"] as? Int, let to = args["to"] as? Int, let ex = receipts.export(from: from, to: to, issuer: audience) else {
                return answer(c, 400, Data(#"{"error":"from and to must name written lines"}"#.utf8))
            }
            return answer(c, 200, (try? JSONSerialization.data(withJSONObject: ["lines": ex.lines, "jws": ex.jws], options: [.withoutEscapingSlashes])) ?? Data())
        default:
            answer(c, 404, Data(#"{"error":"no such test route"}"#.utf8))
        }
    }

    func answer(_ c: NWConnection, _ status: Int, _ body: Data, refusal: String? = nil) {
        let r = refusal.map { "STI-Refusal: \($0)\r\n" + (status == 401 ? "WWW-Authenticate: DPoP algs=\"ES256\"\r\n" : "") } ?? ""
        let head = "HTTP/1.1 \(status) \([200: "OK", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found"][status] ?? "Not Implemented")\r\nContent-Type: application/json\r\n\(r)Content-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        c.send(content: Data(head.utf8) + body, completion: .contentProcessed { _ in c.cancel() })
    }

    func pipe(_ c: NWConnection, _ first: Data) {
        let up = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(integerLiteral: UInt16(innerPort)), using: .tcp)
        up.stateUpdateHandler = { [self] s in
            switch s {
            case .ready: up.send(content: first, completion: .contentProcessed { _ in }); pump(c, up); pump(up, c)
            case .failed, .cancelled: c.cancel()
            default: break
            }
        }
        up.start(queue: q)
    }

    func pump(_ from: NWConnection, _ to: NWConnection) {
        from.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [self] d, _, done, err in
            if let d, !d.isEmpty { to.send(content: d, completion: .contentProcessed { _ in }) }
            if done || err != nil { to.send(content: nil, isComplete: true, completion: .contentProcessed { _ in to.cancel() }); return }
            pump(from, to)
        }
    }
}

let front: Front
do { front = try Front() } catch { die("\(error)") }
let port = await front.start()
guard port > 0 else { die("cannot listen") }
inner.testAddressPort = port
print("listening http://127.0.0.1:\(port)")
fflush(stdout)
while true { try await Task.sleep(for: .seconds(3600)) }
#else
FileHandle.standardError.write(Data("standin-harness is a test adapter and exists only in debug builds\n".utf8))
exit(64)
#endif
