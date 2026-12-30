import Darwin
import Foundation
import Network
import Security
import VaultCore
import zlib

/// RT-09 (1.0.1): one resolution per upstream connection. The gate resolves the host once, refuses it if any answer is a
/// private or local address (unless the user bound a private name or address on purpose), then connects to one of the
/// checked literal addresses: nothing resolves the name again between the check and the connect, so a DNS answer that
/// changes in between (rebinding) cannot point a key at 127.0.0.1 or the metadata service. TLS still names the host:
/// SNI, and the certificate is checked for the host name against the system's anchors only. No proxy is used.
/// Same design as Stand-in Go `swappoint/egress.go`.
public enum Pinned {
    public typealias Resolver = (String) -> [String]
    /// Where an attempt to one checked address goes. Production: that literal address. Tests record the address here.
    public typealias Dialer = (_ address: String, _ port: UInt16) -> NWEndpoint

    public struct Plan: Sendable {
        public var addresses: [String]
        public var refusal: String?
    }

    /// The addresses to connect to for `host`, from one resolution. `check` refuses a public name with any private answer.
    public static func plan(host: String, check: Bool, resolve: Resolver) -> Plan {
        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        // An address literal is never resolved. A private one is an address the user bound on purpose (isPrivateName).
        if isLiteral(bare) { return Plan(addresses: [bare], refusal: nil) }
        var seen = Set<String>()
        let addrs = resolve(bare).filter { seen.insert($0).inserted }
        if addrs.isEmpty { return Plan(addresses: [], refusal: "\(bare) does not resolve") }
        if check, !AddressGuard.isPrivateName(bare), let bad = addrs.first(where: AddressGuard.isPrivate) {
            return Plan(addresses: [], refusal: "\(bare) resolves to \(bad), a private or local address")
        }
        return Plan(addresses: addrs, refusal: nil)
    }

    static func isLiteral(_ s: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, s, &v4) == 1 || inet_pton(AF_INET6, s, &v6) == 1
    }

    /// The default dialer: the literal address itself, so the connection never asks DNS.
    public static func literal(_ address: String, _ port: UInt16) -> NWEndpoint {
        let p = NWEndpoint.Port(integerLiteral: port)
        if let v4 = IPv4Address(address) { return .hostPort(host: .ipv4(v4), port: p) }
        if let v6 = IPv6Address(address) { return .hostPort(host: .ipv6(v6), port: p) }
        return .hostPort(host: .init(address), port: p)
    }

    /// True when the connection's far end is `address` (and, when checked, still a public one): Go's Control re-check.
    static func connected(_ c: NWConnection, to address: String, check: Bool) -> Bool {
        guard case .hostPort(let h, _)? = c.currentPath?.remoteEndpoint else { return false }
        let far: String
        switch h {
        case .ipv4(let a): far = "\(a)"; if IPv4Address(address)?.rawValue != a.rawValue { return false }
        case .ipv6(let a):
            far = "\(a)"
            let same = IPv6Address(address)?.rawValue == a.rawValue
                || (a.rawValue.prefix(12) == Data([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]) && IPv4Address(address)?.rawValue == a.rawValue.suffix(4))
            if !same { return false }
        default: return false
        }
        let bare = far.split(separator: "%").first.map(String.init) ?? far
        return !check || !AddressGuard.isPrivate(bare)
    }

    #if DEBUG
    /// Tests only: roots to evaluate against instead of the system's, for a local TLS server's throwaway chain.
    nonisolated(unsafe) public static var testAnchors: [SecCertificate] = []
    #endif

    /// The server's certificate for `host` (SSL policy with that name), against the system anchors only (SystemTrust).
    public static func verify(_ t: SecTrust, host: String) -> Bool {
        guard SecTrustSetPolicies(t, SecPolicyCreateSSL(true, host as CFString)) == errSecSuccess else { return false }
        #if DEBUG
        if !testAnchors.isEmpty {
            SecTrustSetAnchorCertificates(t, testAnchors as CFArray)
            SecTrustSetAnchorCertificatesOnly(t, true)
            return SecTrustEvaluateWithError(t, nil)
        }
        if !SystemTrust.testUserTrusted.isEmpty {   // a root a trust setting added: SystemTrust must still refuse it
            SecTrustSetAnchorCertificates(t, SystemTrust.testUserTrusted as CFArray)
            SecTrustSetAnchorCertificatesOnly(t, false)
        }
        #endif
        return SystemTrust.accepts(t)
    }

    /// TLS 1.2 or later, the given ALPN, SNI and certificate check for `host`.
    public static func tls(host: String, alpn: String, skipTrust: Bool = false) -> NWParameters {
        let tls = NWProtocolTLS.Options()
        let o = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(o, .TLSv12)
        sec_protocol_options_add_tls_application_protocol(o, alpn)
        sec_protocol_options_set_tls_server_name(o, host)
        sec_protocol_options_set_verify_block(o, { _, trust, done in
            done(skipTrust || verify(sec_trust_copy_ref(trust).takeRetainedValue(), host: host))
        }, .global())
        let p = NWParameters(tls: tls)
        p.preferNoProxies = true
        return p
    }

    static func tcp() -> NWParameters {
        let p = NWParameters.tcp
        p.preferNoProxies = true
        return p
    }

    /// Connects to the first checked address that answers, in order, each within `timeout`.
    static func open(_ addresses: [String], port: UInt16, check: Bool, parameters: () -> NWParameters, dial: Dialer,
                     timeout: TimeInterval = 10) -> NWConn? {
        for a in addresses {
            if check && AddressGuard.isPrivate(a) { continue }
            let c = NWConnection(to: dial(a, port), using: parameters())
            let conn = NWConn(c)
            guard conn.start(timeout: timeout) else { continue }
            guard connected(c, to: a, check: check) else { conn.close(); continue }
            return conn
        }
        return nil
    }
}

// MARK: HTTP/1.1 over one pinned connection

/// One request the gate sends upstream. `host` is the name for the Host header, SNI and the certificate.
public struct PinnedRequest: Sendable {
    public var method: String
    public var tls: Bool
    public var host: String
    public var port: UInt16
    /// The request target as checked: the percent-encoded path and query.
    public var target: String
    public var headers: [(String, String)]
    public var body: Data

    public init(method: String, tls: Bool, host: String, port: UInt16, target: String, headers: [(String, String)], body: Data) {
        self.method = method; self.tls = tls; self.host = host; self.port = port; self.target = target; self.headers = headers; self.body = body
    }

    /// From a URL the gate built and checked (G4).
    public init?(_ r: URLRequest) {
        guard let u = r.url, let host = u.host, let scheme = u.scheme?.lowercased(), ["http", "https"].contains(scheme) else { return nil }
        let q = u.query(percentEncoded: true).map { "?" + $0 } ?? ""
        let path = u.path(percentEncoded: true)
        self.init(method: r.httpMethod ?? "GET", tls: scheme == "https", host: host, port: UInt16(u.port ?? (scheme == "https" ? 443 : 80)),
                  target: (path.isEmpty ? "/" : path) + q, headers: (r.allHTTPHeaderFields ?? [:]).map { ($0.key, HTTP.asRead($0.value)) }, body: r.httpBody ?? Data())
    }

    /// Bytes a header value goes out as: a value read byte for byte (one character per byte, HTTP.parse) goes as those
    /// bytes again; anything else as UTF-8.
    static func bytes(_ v: String) -> Data {
        let w = HTTP.wire(v)
        if w != v { return Data(w.utf8) }
        if v.unicodeScalars.allSatisfy({ $0.value <= 0xFF }) { return Data(v.unicodeScalars.map { UInt8($0.value) }) }
        return Data(v.utf8)
    }

    /// The request head and body. nil when a name or value would split the head (CR, LF or NUL).
    func wire() -> Data? {
        let hop: Set<String> = ["host", "content-length", "transfer-encoding", "connection", "keep-alive", "te", "upgrade",
                                "proxy-connection", "accept-encoding", "trailer", "expect"]
        let bad = { (s: String) in s.unicodeScalars.contains { $0 == "\r" || $0 == "\n" || $0 == "\0" } }
        guard !bad(method), !bad(target), !method.isEmpty, target.hasPrefix("/") else { return nil }
        var out = Data("\(method) \(target) HTTP/1.1\r\n".utf8)
        let hostHeader = (host.contains(":") ? "[\(host)]" : host) + ((tls && port == 443) || (!tls && port == 80) ? "" : ":\(port)")
        out += Data("Host: \(hostHeader)\r\n".utf8)
        var names = Set<String>()
        for (k, v) in headers {
            let n = k.lowercased()
            if hop.contains(n) { continue }
            guard !bad(k), !bad(v), !k.isEmpty, !k.contains(":") else { return nil }
            names.insert(n)
            out += Data("\(k): ".utf8) + PinnedRequest.bytes(v) + Data("\r\n".utf8)
        }
        if !names.contains("user-agent") { out += Data("User-Agent: hushporter-gate\r\n".utf8) }
        if !names.contains("accept") { out += Data("Accept: */*\r\n".utf8) }
        // Not packed: how small an answer packs depends on the value when it stands beside text the caller chose, and the
        // sizes of the pieces that go on would tell it. A server that packs all the same is still read (C46).
        out += Data("Accept-Encoding: identity\r\n".utf8)
        if !body.isEmpty || ["POST", "PUT", "PATCH"].contains(method.uppercased()) { out += Data("Content-Length: \(body.count)\r\n".utf8) }
        out += Data("Connection: close\r\n\r\n".utf8)
        return out + body
    }
}

/// What a pinned exchange hands back, in order: one head, body bytes (decoded from gzip or deflate), then the end.
protocol PinnedSink: AnyObject {
    func head(status: Int, headers: [(String, String)])
    func body(_ d: Data)
    func end(_ error: Error?)
}

public enum PinnedError: Error, CustomStringConvertible {
    case refused(String), connect, badRequest, badResponse(String), timeout
    public var description: String {
        switch self {
        case .refused(let w): return "address refused: \(w)"
        case .connect: return "could not connect"
        case .badRequest: return "bad request"
        case .badResponse(let w): return "bad response: \(w)"
        case .timeout: return "timed out"
        }
    }
}

enum PinnedHTTP {
    static let maxHead = 64 * 1024

    /// Sends `r` over a connection to one of `addresses` and streams the answer to `sink`. Blocks the calling thread.
    /// No redirect is followed, no proxy is used, and the connection is closed afterwards.
    static func exchange(_ r: PinnedRequest, addresses: [String], check: Bool, dial: Pinned.Dialer, idle: TimeInterval,
                         sink: PinnedSink) {
        guard let req = r.wire() else { return sink.end(PinnedError.badRequest) }
        let params = { r.tls ? Pinned.tls(host: r.host, alpn: "http/1.1") : Pinned.tcp() }
        guard let conn = Pinned.open(addresses, port: r.port, check: check, parameters: params, dial: dial) else {
            return sink.end(PinnedError.connect)
        }
        defer { conn.close() }
        conn.timeout = idle
        guard conn.write(req) else { return sink.end(PinnedError.connect) }
        var reader = Reader(conn: conn)
        do {
            var status = 0, headers: [(String, String)] = []
            repeat {   // 1xx informational heads are read and dropped
                (status, headers) = try readHead(&reader)
                if status == 101 { throw PinnedError.badResponse("protocol switch") }
            } while status < 200
            sink.head(status: status, headers: headers)
            let named = { (n: String) in headers.filter { $0.0.lowercased() == n }.map { $0.1.trimmingCharacters(in: .whitespaces) } }
            if r.method.uppercased() == "HEAD" || status == 204 || status == 304 { return sink.end(nil) }
            let codings = named("content-encoding").flatMap { $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() } }.filter { !$0.isEmpty && $0 != "identity" }
            var inflater: Inflater? = nil
            if codings.count == 1, ["gzip", "x-gzip", "deflate"].contains(codings[0]) { inflater = Inflater(gzip: codings[0] != "deflate") }
            let emit = { (d: Data) throws in
                guard !d.isEmpty else { return }
                if let i = inflater { let o = try i.feed(d); if !o.isEmpty { sink.body(o) } } else { sink.body(d) }
            }
            let te = named("transfer-encoding").joined(separator: ",").lowercased()
            if !te.isEmpty {
                guard te.split(separator: ",").last.map({ $0.trimmingCharacters(in: .whitespaces) }) == "chunked" else {
                    while let d = try reader.some() { try emit(d) }   // a coding other than chunked last: the body runs to the close
                    try inflater?.finish()
                    return sink.end(nil)
                }
                while true {
                    let line = try reader.line()
                    let size = line.split(separator: ";").first.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
                    guard !size.isEmpty, size.count <= 15, let n = Int(size, radix: 16), n >= 0 else { throw PinnedError.badResponse("chunk size") }
                    if n == 0 { break }
                    var left = n
                    while left > 0 { let d = try reader.upTo(left); left -= d.count; try emit(d) }
                    guard try reader.line().isEmpty else { throw PinnedError.badResponse("chunk end") }
                }
                while try !reader.line().isEmpty {}   // trailers: read and dropped
            } else if let cl = named("content-length").first {
                let all = Set(named("content-length").flatMap { $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) } })
                guard all.count == 1, cl.allSatisfy(\.isNumber), let n = Int(all.first!), n >= 0 else { throw PinnedError.badResponse("Content-Length") }
                var left = n
                while left > 0 { let d = try reader.upTo(left); left -= d.count; try emit(d) }
            } else {
                while let d = try reader.some() { try emit(d) }
            }
            try inflater?.finish()
            sink.end(nil)
        } catch {
            sink.end(error)
        }
    }

    static func readHead(_ r: inout Reader) throws -> (Int, [(String, String)]) {
        let head = try r.head(limit: maxHead)
        var lines = head.split(separator: Data("\r\n".utf8), omittingEmptySubsequences: false).map { Data($0) }
        guard !lines.isEmpty else { throw PinnedError.badResponse("empty head") }
        let start = String(decoding: lines.removeFirst(), as: UTF8.self)
        let parts = start.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/1."), parts[1].count == 3, let status = Int(parts[1]), (100...599).contains(status) else {
            throw PinnedError.badResponse("status line")
        }
        var headers: [(String, String)] = []
        for l in lines where !l.isEmpty {
            let s = HTTP.text(l)   // each byte one character, as in a request: what goes on to the caller is these bytes again
            guard let i = s.firstIndex(of: ":"), i != s.startIndex, !s[..<i].contains(where: { $0 == " " || $0 == "\t" }) else {
                throw PinnedError.badResponse("header line")
            }
            headers.append((String(s[..<i]), String(s[s.index(after: i)...]).trimmingCharacters(in: CharacterSet(charactersIn: " \t"))))
        }
        guard headers.count <= 256 else { throw PinnedError.badResponse("too many headers") }
        return (status, headers)
    }

    /// Buffered reads over one connection.
    struct Reader {
        let conn: NWConn
        var buf = Data()
        init(conn: NWConn) { self.conn = conn }

        mutating func fill() throws -> Bool {
            guard let d = conn.readSome() else {
                if conn.timedOut { throw PinnedError.timeout }
                return false
            }
            buf.append(d); return true
        }
        mutating func head(limit: Int) throws -> Data {
            let sep = Data("\r\n\r\n".utf8)
            while true {
                if let r = buf.range(of: sep) {
                    let h = Data(buf[buf.startIndex..<r.lowerBound]); buf = Data(buf[r.upperBound...]); return h
                }
                guard buf.count <= limit else { throw PinnedError.badResponse("head too large") }
                guard try fill() else { throw PinnedError.badResponse("closed before the head ended") }
            }
        }
        mutating func line() throws -> String {
            while true {
                if let r = buf.range(of: Data("\r\n".utf8)) {
                    let l = String(decoding: buf[buf.startIndex..<r.lowerBound], as: UTF8.self); buf = Data(buf[r.upperBound...]); return l
                }
                guard buf.count <= 8192 else { throw PinnedError.badResponse("line too long") }
                guard try fill() else { throw PinnedError.badResponse("closed mid-body") }
            }
        }
        mutating func upTo(_ n: Int) throws -> Data {
            if buf.isEmpty { guard try fill() else { throw PinnedError.badResponse("closed mid-body") } }
            let d = Data(buf.prefix(n)); buf = Data(buf.dropFirst(d.count)); return d
        }
        mutating func some() throws -> Data? {
            if !buf.isEmpty { defer { buf = Data() }; return buf }
            return try fill() ? some() : nil
        }
    }
}

/// gzip, or deflate (zlib-wrapped, or raw as some servers send it), decoded as it streams.
final class Inflater {
    var s = z_stream()
    var started = false
    let gzip: Bool
    var ended = false
    init(gzip: Bool) { self.gzip = gzip }
    deinit { if started { inflateEnd(&s) } }

    func begin(_ first: Data) throws {
        var bits: Int32 = 15 + 16
        if !gzip {
            let b = [UInt8](first.prefix(2))
            // RFC 1950 header: CM 8 and a check of the two bytes; otherwise raw deflate.
            bits = b.count == 2 && b[0] & 0x0F == 8 && (UInt16(b[0]) << 8 | UInt16(b[1])) % 31 == 0 ? 15 : -15
        }
        guard inflateInit2_(&s, bits, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else { throw PinnedError.badResponse("inflate") }
        started = true
    }

    func feed(_ d: Data) throws -> Data {
        if !started { try begin(d) }
        if ended { return Data() }
        var out = Data()
        var input = [UInt8](d)
        var chunk = [UInt8](repeating: 0, count: 65536)
        try input.withUnsafeMutableBufferPointer { inp in
            s.next_in = inp.baseAddress; s.avail_in = uInt(inp.count)
            repeat {
                let produced: Int = try chunk.withUnsafeMutableBufferPointer { o in
                    s.next_out = o.baseAddress; s.avail_out = uInt(o.count)
                    let r = inflate(&s, Z_NO_FLUSH)
                    guard r == Z_OK || r == Z_STREAM_END || r == Z_BUF_ERROR else { throw PinnedError.badResponse("bad compressed body") }
                    if r == Z_STREAM_END { ended = true }
                    return o.count - Int(s.avail_out)
                }
                out.append(contentsOf: chunk[0..<produced])
                if ended { break }
            } while s.avail_in > 0 || s.avail_out == 0
        }
        return out
    }

    /// A body cut short of its compressed end is an error, as URLSession treated it.
    func finish() throws {
        if started && !ended { throw PinnedError.badResponse("compressed body ended early") }
    }
}
