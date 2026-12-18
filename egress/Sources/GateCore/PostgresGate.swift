import Darwin
import Foundation
import Network
import Security
import VaultCore

/// N12: one Postgres server behind a placeholder password. Loopback only; one thread per client connection.
public final class PGGate: @unchecked Sendable {
    public struct Grant: Decodable, Sendable {
        public var name, value, host, user: String
        public var port: Int = 5432
        public var database: String?
        /// "require" (direct TLS, Postgres 17+, the default), or "disable", which only a loopback server may use.
        public var tls: String = "require"
        /// N10: when set, each session logs in as a fresh role that is a member of this one and expires within the
        /// hour; the gate creates it with the stored login and drops it when the session ends.
        public var tempRole: String?
        enum CodingKeys: String, CodingKey { case name, value, host, user, port, database, tls, tempRole }
        public init(from d: Decoder) throws {
            let c = try d.container(keyedBy: CodingKeys.self)
            name = try c.decode(String.self, forKey: .name); value = try c.decode(String.self, forKey: .value)
            host = try c.decode(String.self, forKey: .host); user = try c.decode(String.self, forKey: .user)
            port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 5432
            database = try c.decodeIfPresent(String.self, forKey: .database)
            tls = try c.decodeIfPresent(String.self, forKey: .tls) ?? "require"
            tempRole = try c.decodeIfPresent(String.self, forKey: .tempRole)
        }
    }

    public let grant: Grant
    public let placeholder: String
    let audit: Audit
    /// MD5 and cleartext password logins go only over TLS checked against the system's trust anchors
    /// (`tls: require`): the server proved who it is before it sees anything derived from the password. Without TLS
    /// only SCRAM-SHA-256, which proves the server too. (1.0.1; 1.0.0 sent either over a plain connection.)
    var allowWeakAuth: Bool { grant.tls == "require" }
    /// Vault-lock check: when returning true, new logins are refused and active sessions can be terminated via `closeAllActive()`.
    public var isLocked: (@Sendable () -> Bool)?
    private let activeLock = NSLock()
    private var activeSessions: [ObjectIdentifier: (Conn, Conn)] = [:]
    /// RT-09: how the server's name is resolved (once per connection) and where a checked address is dialed. Test seams.
    var resolve: Pinned.Resolver = AddressGuard.resolve
    var dial: Pinned.Dialer = Pinned.literal
    /// The scrubber's view of the key: its value and every encoded form (base64, hex, URL, JSON and the composed ones).
    let needles: ScrubNeedles
    private let lockedState = NSLock()
    private var lockedNow = false
    #if DEBUG
    /// The leak check's self-signed server: trust it without a chain. Compiled out of release.
    public var insecureTLS = false
    #endif

    /// Immediately drops every active relayed Postgres session (e.g. when the vault locks). Each side is shut down, which
    /// ends the relay's blocked reads; the session's own thread closes the descriptors.
    public func closeAllActive() {
        let pairs = activeLock.withLock {
            let values = Array(activeSessions.values)
            activeSessions.removeAll()
            return values
        }
        for (a, b) in pairs { a.abort(); b.abort() }
    }

    /// RT-05: the vault's lock state from the broker, on the pipe `--lock-fd` names (the same channel `serve` reads):
    /// "U" unlocks, any other line locks. Locking drops every live session and refuses new ones; the pipe's end, a
    /// read error included, locks for good and calls `onEnd` (the broker is gone, so nothing can unlock this gate).
    public func followLock(fd: Int32, onEnd: @escaping @Sendable () -> Void) {
        isLocked = { [weak self] in self.map { g in g.lockedState.withLock { g.lockedNow } } ?? true }
        Thread.detachNewThread { [self] in
            let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            var pending = Data()
            while true {
                let d = h.availableData
                if d.isEmpty { break }
                pending.append(d)
                while let nl = pending.firstIndex(of: 0x0A) {
                    let line = String(decoding: pending[pending.startIndex..<nl], as: UTF8.self)
                    pending.removeSubrange(pending.startIndex...nl)
                    setLocked(line != "U")
                }
            }
            setLocked(true)
            onEnd()
        }
    }

    func setLocked(_ locked: Bool) {
        let changed = lockedState.withLock { () -> Bool in defer { lockedNow = locked }; return lockedNow != locked }
        if locked { closeAllActive() }
        if changed {
            audit.write("CONNECT", grant.host, "/postgres", grant.name, locked ? 423 : 200, locked ? "vault locked: sessions closed" : "vault unlocked")
        }
    }

    public init(grant: Grant, audit: Audit) throws {
        guard grant.value.count >= 8 else { throw GateError.shortValue(grant.name) }
        guard ["require", "disable"].contains(grant.tls) else { throw GateError.badFormat(grant.name) }
        if let r = grant.tempRole, r.range(of: "^[a-z_][a-z0-9_]{0,62}$", options: .regularExpression) == nil { throw GateError.badFormat(grant.name) }
        if grant.tls == "disable", !["127.0.0.1", "::1", "localhost"].contains(grant.host) {
            throw GateError.badIntake("\(grant.name): a remote Postgres server needs TLS")
        }
        self.grant = grant; self.audit = audit
        placeholder = Gate.makePlaceholder(grant.name)
        needles = ScrubNeedles(secrets: [(grant.name, grant.value)])
    }

    /// Listens on 127.0.0.1:port (0 picks one) and returns the port.
    public func start(port: Int) throws -> Int {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = in_port_t(UInt16(port).bigEndian); a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ok = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } } == 0
        guard fd >= 0, ok, listen(fd, 32) == 0 else { throw GateError.badIntake("cannot listen on 127.0.0.1:\(port)") }
        var got = sockaddr_in(); var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &got) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        Thread.detachNewThread { [self] in
            while true {
                let c = accept(fd, nil, nil)
                if c >= 0 { Thread.detachNewThread { self.serve(c) } }
            }
        }
        return Int(UInt16(bigEndian: got.sin_port))
    }

    // MARK: one client

    func serve(_ c: Int32) {
        var noSigPipe: Int32 = 1
        _ = setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        defer { close(c) }
        let client = FDConn(fd: c)
        if isLocked?() == true {
            _ = client.write(PG.error("28000", "hushporter: vault is locked"))
            return
        }
        // Startup: answer SSL and GSS requests with "no" (loopback), then read the real startup packet.
        var params: [(String, String)] = []
        while true {
            guard let len = client.read(4).map({ PG.read32([UInt8]($0), 0) }), len >= 8, len < 10_000, let body = client.read(Int(len) - 4) else { return }
            let code = PG.read32([UInt8](body), 0)
            if code == PG.sslRequest || code == PG.gssRequest { guard client.write(Data("N".utf8)) else { return }; continue }
            guard let p = PG.parseStartup([UInt8](body)) else { return }   // cancel requests and old protocols end here
            params = p; break
        }
        // The agent's password must be the placeholder. Asked in clear: this hop is loopback.
        guard client.write(PG.message("R", PG.u32(3))),
              let (t, pw) = readMessage(client), t == UInt8(ascii: "p") else { return }
        let given = String(decoding: pw.prefix { $0 != 0 }, as: UTF8.self)
        guard constantTimeEqual(given, placeholder) else {
            audit.write("CONNECT", grant.host, "/postgres", grant.name, 403, "wrong password (not the placeholder)")
            _ = client.write(PG.error("28P01", "password authentication failed: use the placeholder from the gate's env file"))
            return
        }
        var user = grant.user, password = grant.value
        var dropRole: String?
        if let role = grant.tempRole {
            guard let (u, pw) = createTempRole(memberOf: role, database: grant.database ?? params.first(where: { $0.0 == "database" })?.1) else {
                _ = client.write(PG.error("28000", "hushporter: could not create a temporary role in \(role)"))
                return
            }
            user = u; password = pw; dropRole = u
        }
        defer { if let r = dropRole { _ = adminQuery("DROP ROLE IF EXISTS \"\(r)\"", database: grant.database ?? params.first(where: { $0.0 == "database" })?.1) } }
        guard let up = connectUpstream() else {
            audit.write("CONNECT", grant.host, "/postgres", grant.name, 502, "upstream unreachable or TLS failed")
            _ = client.write(PG.error("08001", "hushporter: cannot reach \(grant.host):\(grant.port) over \(grant.tls == "require" ? "TLS" : "TCP")"))
            return
        }
        defer { up.close() }
        var sent = params.filter { $0.0 != "user" && $0.0 != "database" }
        sent.insert(("user", user), at: 0)
        if let db = grant.database ?? params.first(where: { $0.0 == "database" })?.1 { sent.insert(("database", db), at: 1) }
        guard up.write(PG.startup(sent)), login(up, client, user: user, password: password) else { return }
        audit.write("CONNECT", grant.host, "/postgres", grant.name, 200, dropRole == nil ? "logged in as \(user)" : "logged in as temporary role \(user) (member of \(grant.tempRole!))")
        relayTracked(client, up, also: dropRole == nil ? [] : [password])
    }

    /// The relay, listed while it runs so a vault lock can end it. A lock that came while the login ran ends it at once.
    func relayTracked(_ client: Conn, _ up: Conn, also: [String] = []) {
        let key = ObjectIdentifier(client)
        activeLock.withLock { activeSessions[key] = (client, up) }
        defer { _ = activeLock.withLock { activeSessions.removeValue(forKey: key) } }
        if isLocked?() == true {
            _ = client.write(PG.error("28000", "hushporter: vault is locked"))
            return
        }
        relay(client, up, also: also)
    }

    /// Answers the server's authentication with the real password; true once the server says AuthenticationOk,
    /// which is passed on to the client along with everything after it.
    func login(_ up: Conn, _ client: Conn?, user: String, password: String) -> Bool {
        var scram = PG.Scram()
        var sawScramStart = false
        var sawScramFinal = false
        var sentPassword = false
        while let (t, body) = readMessage(up) {
            let b = [UInt8](body)
            if t == UInt8(ascii: "E") {
                // The server's own error goes to the client, unless it repeats the value in some form.
                _ = client?.write(leaks(body, also: [password]) ? PG.error("28000", "hushporter: the server's login error was withheld") : frame(t, body))
                return false
            }
            guard t == UInt8(ascii: "R"), b.count >= 4 else { _ = client?.write(PG.error("08P01", "hushporter: unexpected message during login")); return false }
            switch PG.read32(b, 0) {
            case 0:
                if sawScramStart && !sawScramFinal {
                    audit.write("CONNECT", grant.host, "/postgres", grant.name, 403, "server skipped SCRAM SASLFinal proof")
                    _ = client?.write(PG.error("28000", "hushporter: server skipped SCRAM final verification; refused"))
                    return false
                }
                // RT-05: AuthenticationOk counts only after SCRAM proved the server, or a password exchange the grant
                // allows. A server that asks for no authentication at all ("trust") proved nothing: it may not be the
                // server the key is for.
                guard sawScramFinal || sentPassword else {
                    audit.write("CONNECT", grant.host, "/postgres", grant.name, 403, "upstream asked for no authentication")
                    _ = client?.write(PG.error("28000", "hushporter: upstream asked for no authentication; refused"))
                    return false
                }
                guard let client else { return true }   // the gate's own admin login: the caller reads on
                return client.write(frame(t, body))
            case 3:
                // Never send cleartext passwords without TLS and explicit weak-auth opt-in.
                guard allowWeakAuth else {
                    audit.write("CONNECT", grant.host, "/postgres", grant.name, 403, "cleartext password auth refused")
                    _ = client?.write(PG.error("28000", "hushporter: a cleartext password goes only over TLS (tls require); use it, or SCRAM-SHA-256"))
                    return false
                }
                guard up.write(PG.message("p", Array(password.utf8) + [0])) else { return false }
                sentPassword = true
            case 5 where b.count >= 8:
                guard allowWeakAuth else {
                    audit.write("CONNECT", grant.host, "/postgres", grant.name, 403, "MD5 auth refused")
                    _ = client?.write(PG.error("28000", "hushporter: MD5 goes only over TLS (tls require); use it, or SCRAM-SHA-256"))
                    return false
                }
                guard up.write(PG.message("p", Array(PG.md5Password(password, user: user, salt: Array(b[4..<8])).utf8) + [0])) else { return false }
                sentPassword = true
            case 10:
                let mechs = b[4...].split(separator: 0).map { String(decoding: $0, as: UTF8.self) }
                guard mechs.contains("SCRAM-SHA-256") else { _ = client?.write(PG.error("28000", "hushporter: the server offers no SCRAM-SHA-256")); return false }
                sawScramStart = true
                guard up.write(PG.message("p", scram.first())) else { return false }
            case 11:
                guard sawScramStart, let f = scram.final(serverFirst: String(decoding: b[4...], as: UTF8.self), password: password) else {
                    audit.write("CONNECT", grant.host, "/postgres", grant.name, 403, "server SCRAM answer not acceptable")
                    _ = client?.write(PG.error("28000", "hushporter: the server's SCRAM answer is not acceptable; refused"))
                    return false
                }
                guard up.write(PG.message("p", f)) else { return false }
            case 12:
                guard sawScramStart, scram.verify(serverFinal: String(decoding: b[4...], as: UTF8.self)) else {
                    audit.write("CONNECT", grant.host, "/postgres", grant.name, 403, "server failed to prove it knows the password")
                    _ = client?.write(PG.error("28000", "hushporter: the server could not prove it knows the password; refused"))
                    return false
                }
                sawScramFinal = true
            default:
                _ = client?.write(PG.error("28000", "hushporter: unsupported authentication method"))
                return false
            }
        }
        return false
    }

    /// Logs in as the stored user, runs one statement, waits for ReadyForQuery. true when it completed without error.
    func adminQuery(_ sql: String, database: String?) -> Bool {
        guard let up = connectUpstream() else { return false }
        defer { up.close() }
        var p = [("user", grant.user)]
        if let d = database { p.append(("database", d)) }
        guard up.write(PG.startup(p)), login(up, nil, user: grant.user, password: grant.value) else { return false }
        while let (t, _) = readMessage(up), t != UInt8(ascii: "Z") {}   // parameter status, key data, ready
        guard up.write(PG.message("Q", Array(sql.utf8) + [0])) else { return false }
        var ok = true
        while let (t, _) = readMessage(up) {
            if t == UInt8(ascii: "E") { ok = false }
            if t == UInt8(ascii: "Z") { return ok }
        }
        return false
    }

    /// A login role that is a member of `role`, valid for an hour, with a random password only this process knows.
    func createTempRole(memberOf role: String, database: String?) -> (String, String)? {
        var b = [UInt8](repeating: 0, count: 24)
        guard SecRandomCopyBytes(kSecRandomDefault, b.count, &b) == errSecSuccess else { return nil }
        let hex = b.map { String(format: "%02x", $0) }.joined()
        let name = "hp_tmp_" + String(hex.prefix(12)), pw = String(hex.dropFirst(12))
        let until = ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600))
        let sql = "CREATE ROLE \"\(name)\" LOGIN PASSWORD '\(pw)' VALID UNTIL '\(until)' IN ROLE \"\(role)\""
        return adminQuery(sql, database: database) ? (name, pw) : nil
    }

    /// RT-05: the relay reads whole messages both ways. Client to server: Query and Parse whose SQL runs a program or
    /// reads or writes server files are refused, and so is a fast-path FunctionCall. Server to client: an ErrorResponse,
    /// NoticeResponse, ParameterStatus, DataRow, CopyData or NotificationResponse that holds the key's value in any
    /// encoded form the scrubber knows ends the session. Either refusal closes both sides.
    func relay(_ client: Conn, _ up: Conn, also: [String] = []) {
        let done = DispatchSemaphore(value: 0)
        let ended = NSLock()
        nonisolated(unsafe) var cut = false
        let stop = { (message: Data) in
            let first = ended.withLock { () -> Bool in defer { cut = true }; return !cut }
            if first { _ = client.write(message) }
            client.abort(); up.abort()
        }
        Thread.detachNewThread { [self] in
            while let (t, body) = readMessage(client, limit: 1 << 30) {
                if t == UInt8(ascii: "F") {
                    audit.write("QUERY", grant.host, "/postgres", grant.name, 403, "fast-path function call refused")
                    stop(PG.error("42501", "hushporter: fast-path function calls are refused through the gate")); break
                }
                if t == UInt8(ascii: "Q") || t == UInt8(ascii: "P"), let why = PGGate.forbiddenSQL(PGGate.sqlText(t, [UInt8](body))) {
                    audit.write("QUERY", grant.host, "/postgres", grant.name, 403, why)
                    stop(PG.error("42501", "hushporter: refused: \(why)")); break
                }
                guard up.write(frame(t, body)) else { break }
            }
            up.shutdown(); done.signal()
        }
        let watched: Set<UInt8> = Set("ENSDdA".utf8)
        while let (t, body) = readMessage(up, limit: 1 << 30) {
            if watched.contains(t), leaks(body, also: also) {
                audit.write("QUERY", grant.host, "/postgres", grant.name, 502, "the server sent the key's value; session closed")
                stop(PG.error("XX000", "hushporter: the server sent the key's value back; the session is closed")); break
            }
            guard client.write(frame(t, body)) else { break }
        }
        client.shutdown()
        done.wait()
    }

    /// True when `body` holds the key's value (or a session password in `also`) in any form the scrubber knows.
    func leaks(_ body: Data, also: [String] = []) -> Bool {
        let n = also.isEmpty ? needles : ScrubNeedles(secrets: [(grant.name, grant.value)] + also.map { (grant.name, $0) })
        let s = Scrubber(needles: n, shapes: true, standIn: true)
        _ = s.feed(body); _ = s.finish()
        return s.markedValue
    }

    /// The SQL text of a Query ("Q": text) or Parse ("P": statement name, then text).
    static func sqlText(_ t: UInt8, _ b: [UInt8]) -> String {
        var parts = b.split(separator: 0, maxSplits: 2, omittingEmptySubsequences: false)
        if t == UInt8(ascii: "P"), !parts.isEmpty { parts.removeFirst() }
        return parts.first.map { String(decoding: $0, as: UTF8.self) } ?? ""
    }

    /// RT-05: SQL that reaches past the database into the server machine: `COPY ... TO|FROM PROGRAM`, and the file
    /// functions pg_read_file, pg_read_binary_file, lo_import and lo_export. Narrow on purpose: the agent has the
    /// database by design. Comments are taken out under both string rules (standard_conforming_strings on and off),
    /// quoted identifiers are read as plain names, and dollar-quoted bodies are read as SQL too; unicode-escaped
    /// identifiers (U&"...") are refused, since they can spell any name.
    public static func forbiddenSQL(_ sql: String) -> String? {
        if sql.lowercased().range(of: #"u&""#, options: .literal) != nil { return "unicode-escaped identifiers (U&\"...\") are refused" }
        for v in [sqlView(Array(sql.unicodeScalars), backslash: false), sqlView(Array(sql.unicodeScalars), backslash: true)] {
            let t = v.lowercased()
            if t.range(of: #"\bcopy\b[\s\S]*\b(to|from)\s+program\b"#, options: .regularExpression) != nil {
                return "COPY ... PROGRAM runs a command on the database server"
            }
            for f in ["pg_read_file", "pg_read_binary_file", "lo_import", "lo_export"]
            where t.range(of: "\\b\(f)\\s*\\(", options: .regularExpression) != nil {
                return "\(f) reads or writes files on the database server"
            }
        }
        return nil
    }

    /// The SQL with comments replaced by a space (nested block comments too) and identifier quotes dropped; string and
    /// dollar-quoted contents kept (a dollar-quoted body also read as SQL). `backslash`: a backslash escapes inside
    /// every single-quoted string (standard_conforming_strings off), not only E'...'.
    static func sqlView(_ c: [Unicode.Scalar], backslash: Bool) -> String {
        var out = String.UnicodeScalarView(), i = 0
        let n = c.count
        func at(_ k: Int) -> Unicode.Scalar? { k >= 0 && k < n ? c[k] : nil }
        func ident(_ s: Unicode.Scalar?) -> Bool { s.map { CharacterSet.alphanumerics.contains($0) || $0 == "_" || $0 == "$" } ?? false }
        while i < n {
            let ch = c[i]
            if ch == "-" && at(i + 1) == "-" {
                while i < n && c[i] != "\n" { i += 1 }
                out.append(" ")
            } else if ch == "/" && at(i + 1) == "*" {
                var depth = 1; i += 2
                while i < n && depth > 0 {
                    if c[i] == "/" && at(i + 1) == "*" { depth += 1; i += 2 } else if c[i] == "*" && at(i + 1) == "/" { depth -= 1; i += 2 } else { i += 1 }
                }
                out.append(" ")
            } else if ch == "'" {
                let escapes = backslash || ((at(i - 1) == "e" || at(i - 1) == "E") && !ident(i >= 2 ? c[i - 2] : nil))
                i += 1
                while i < n {
                    if escapes && c[i] == "\\" { out.append(c[i]); if let x = at(i + 1) { out.append(x) }; i += 2; continue }
                    if c[i] == "'" { if at(i + 1) == "'" { out.append("'"); i += 2; continue }; i += 1; break }
                    out.append(c[i]); i += 1
                }
                out.append(" ")
            } else if ch == "\"" {
                i += 1
                while i < n {
                    if c[i] == "\"" { if at(i + 1) == "\"" { out.append("\""); i += 2; continue }; i += 1; break }
                    out.append(c[i]); i += 1
                }
            } else if ch == "$", !ident(i > 0 ? c[i - 1] : nil), let tagEnd = (i + 1..<n).first(where: { c[$0] == "$" || !(CharacterSet.alphanumerics.contains(c[$0]) || c[$0] == "_") }),
                      c[tagEnd] == "$", tagEnd == i + 1 || !CharacterSet.decimalDigits.contains(c[i + 1]) {
                let tag = Array(c[i...tagEnd])
                var j = tagEnd + 1, close = n
                while j + tag.count <= n { if Array(c[j..<j + tag.count]) == tag { close = j; break }; j += 1 }
                let body = Array(c[(tagEnd + 1)..<close])
                out.append(" ")
                out.append(contentsOf: String.UnicodeScalarView(body))
                out.append(" ")
                out.append(contentsOf: sqlView(body, backslash: backslash).unicodeScalars)
                out.append(" ")
                i = min(n, close + tag.count)
            } else {
                out.append(ch); i += 1
            }
        }
        return String(out)
    }

    func frame(_ t: UInt8, _ body: Data) -> Data { Data([t] + PG.u32(UInt32(body.count + 4))) + body }

    func readMessage(_ c: Conn, limit: Int = 1 << 24) -> (UInt8, Data)? {
        guard let h = c.read(5) else { return nil }
        let b = [UInt8](h)
        let n = Int(PG.read32(b, 1))
        guard n >= 4, n < limit else { return nil }
        guard let body = n == 4 ? Data() : c.read(n - 4) else { return nil }
        return (b[0], body)
    }

    func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8), y = Array(b.utf8)
        guard x.count == y.count else { return false }
        return zip(x, y).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }

    func connectUpstream() -> Conn? {
        var checkAddr = true
        var skipTrust = false
        #if DEBUG
        if insecureTLS { checkAddr = false; skipTrust = true }
        #endif
        // RT-09: one resolution; any private answer for a public name is refused; the connection goes to a checked
        // literal address and the name is not resolved again. TLS still names the host (SNI and the certificate).
        let host = HostName.normalize(grant.host) ?? grant.host
        let plan = Pinned.plan(host: host, check: checkAddr, resolve: resolve)
        if let why = plan.refusal {
            audit.write("CONNECT", grant.host, "/postgres", grant.name, 403, "address refused: \(why)")
            return nil
        }
        // Direct TLS (Postgres 17+, sslnegotiation=direct): ALPN "postgresql", system anchors only (SystemTrust).
        let tls = grant.tls == "require", name = grant.host
        return Pinned.open(plan.addresses, port: UInt16(grant.port), check: checkAddr && !AddressGuard.isPrivateName(host),
                           parameters: { tls ? Pinned.tls(host: name, alpn: "postgresql", skipTrust: skipTrust) : Pinned.tcp() }, dial: dial, timeout: 15)
    }
}

/// Blocking reads and writes over either side.
protocol Conn: AnyObject {
    func read(_ n: Int) -> Data?
    func readSome() -> Data?
    func write(_ d: Data) -> Bool
    func shutdown()
    func close()
    /// Ends both directions now, waking any blocked read, without giving up the descriptor (its owner closes it).
    func abort()
}

extension Conn {
    func abort() { close() }
}

final class FDConn: Conn {
    let fd: Int32
    init(fd: Int32) { self.fd = fd }
    func read(_ n: Int) -> Data? {
        var out = Data()
        while out.count < n {
            var b = [UInt8](repeating: 0, count: n - out.count)
            let r = Darwin.read(fd, &b, b.count)
            if r <= 0 { return nil }
            out.append(contentsOf: b[0..<r])
        }
        return out
    }
    func readSome() -> Data? {
        var b = [UInt8](repeating: 0, count: 65536)
        let r = Darwin.read(fd, &b, b.count)
        return r > 0 ? Data(b[0..<r]) : nil
    }
    func write(_ d: Data) -> Bool {
        d.withUnsafeBytes { p in
            var off = 0
            while off < d.count { let n = Darwin.write(fd, p.baseAddress! + off, d.count - off); if n <= 0 { return false }; off += n }
            return true
        }
    }
    func shutdown() { Darwin.shutdown(fd, SHUT_WR) }
    func close() { Darwin.close(fd) }
    func abort() { Darwin.shutdown(fd, SHUT_RDWR) }
}

final class NWConn: Conn, @unchecked Sendable {
    let c: NWConnection
    var buffer = Data()
    let q = DispatchQueue(label: "pg-upstream")
    /// How long a read may wait with nothing arriving (nil: no limit). A read that times out cancels the connection.
    var timeout: TimeInterval?
    private(set) var timedOut = false
    init(_ c: NWConnection) { self.c = c }

    private func wait(_ s: DispatchSemaphore) -> Bool {
        guard let t = timeout else { s.wait(); return true }
        if s.wait(timeout: .now() + t) == .success { return true }
        timedOut = true
        c.cancel()
        _ = s.wait(timeout: .now() + 2)   // the cancelled receive completes; its result is ignored
        return false
    }

    func start(timeout: TimeInterval = 15) -> Bool {
        let s = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var ok = false
        c.stateUpdateHandler = { st in
            switch st {
            case .ready: ok = true; s.signal()
            case .failed, .cancelled: s.signal()
            case .waiting: self.c.cancel()
            default: break
            }
        }
        c.start(queue: q)
        _ = s.wait(timeout: .now() + timeout)
        if !ok { c.cancel() }
        return ok
    }

    func readSome() -> Data? {
        if !buffer.isEmpty { defer { buffer = Data() }; return buffer }
        let s = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var got: Data?
        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { d, _, done, err in
            if let d, !d.isEmpty { got = d } else if done || err != nil { got = nil }
            s.signal()
        }
        guard wait(s) else { return nil }
        return got
    }

    func read(_ n: Int) -> Data? {
        while buffer.count < n {
            let s = DispatchSemaphore(value: 0)
            nonisolated(unsafe) var got: Data?
            c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { d, _, _, _ in got = d; s.signal() }
            guard wait(s) else { return nil }
            guard let d = got, !d.isEmpty else { return nil }
            buffer.append(d)
        }
        defer { buffer = Data(buffer.dropFirst(n)) }
        return Data(buffer.prefix(n))
    }

    func write(_ d: Data) -> Bool {
        let s = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var ok = false
        c.send(content: d, completion: .contentProcessed { e in ok = e == nil; s.signal() })
        s.wait()
        return ok
    }

    func shutdown() { c.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in }) }
    func close() { c.cancel() }
    func abort() { c.cancel() }
}
