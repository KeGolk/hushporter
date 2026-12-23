import Foundation
import Network
import Testing
@testable import GateCore

/// A plain-HTTP upstream on 127.0.0.1 that answers by path: `/status/N` answers N, `/padded` a body holding a numeric
/// entity padded with 40 zeros (SPEC 7.5: the stream is cut where it stands), `/late-padded` 4 KB of clean lines first
/// and the padded entity 300 ms later (lines, since a long run of letters reads as one unfinished token and is held).
final class NoticeUpstream: @unchecked Sendable {
    let listener: NWListener
    let q = DispatchQueue(label: "notice-upstream")
    var port: Int { Int(listener.port?.rawValue ?? 0) }
    static let padded = "&#" + String(repeating: "0", count: 40) + "65;"
    static let clean = String(repeating: "a clean line\n", count: 320)

    init() throws {
        listener = try NWListener(using: .loopback())
        listener.newConnectionHandler = { [q] c in
            c.start(queue: q)
            c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { d, _, _, _ in
                let line = String(decoding: d ?? Data(), as: UTF8.self).components(separatedBy: "\r\n").first ?? ""
                let path = line.split(separator: " ").dropFirst().first.map(String.init) ?? "/"
                let status = path.contains("/status/") ? Int(path.components(separatedBy: "/status/").last?.prefix(3) ?? "") ?? 200 : 200
                let send = { (s: String, done: Bool) in c.send(content: Data(s.utf8), isComplete: done, completion: .contentProcessed { _ in if done { c.cancel() } }) }
                let head = "HTTP/1.1 \(status) X\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                if path.hasSuffix("/token-chunked") {
                    // 400 bytes that read as one unfinished token: URLSession delivers them, the scrubber holds them all.
                    let first = String(repeating: "t", count: 400)
                    send("HTTP/1.1 200 X\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n190\r\n" + first + "\r\n", false)
                    q.asyncAfter(deadline: .now() + 2) { send("5\r\n rest\r\n0\r\n\r\n", true) }
                } else if path.hasSuffix("/big-chunked") || path.hasSuffix("/mid-chunked") {
                    // A first chunk of 600 (or 300) bytes of event lines now, the rest 2 s later.
                    let first = String(repeating: "data: x\n\n", count: path.hasSuffix("/big-chunked") ? 60 : 30)
                    send("HTTP/1.1 200 X\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + String(first.utf8.count, radix: 16) + "\r\n" + first + "\r\n", false)
                    q.asyncAfter(deadline: .now() + 2) { send("5\r\nrest\n\r\n0\r\n\r\n", true) }
                } else if path.contains("/coded-") {
                    // C46: a body in a coding the swap point does not decode; `two` sends two Content-Encoding headers.
                    let how = path.components(separatedBy: "/coded-").last ?? ""
                    let value = ["list": "gzip, identity", "nbsp": "gzip\u{a0}"][how] ?? how
                    let enc = how == "two" ? "Content-Encoding: gzip\r\nContent-Encoding: identity\r\n" : "Content-Encoding: \(value)\r\n"
                    send("HTTP/1.1 200 X\r\nContent-Type: text/plain\r\n\(enc)Connection: close\r\n\r\nraw coded bytes", true)
                } else if path.hasSuffix("/reflect") {
                    // Stand-in 9 notices: the Authorization the gate sent, echoed in the body.
                    let auth = String(decoding: d ?? Data(), as: UTF8.self).components(separatedBy: "\r\n").first { $0.lowercased().hasPrefix("authorization:") } ?? ""
                    send(head + "you sent " + auth, true)
                } else if path.contains("/echo-header/") {
                    // The text after the last slash in a header of its own, with VALUE read as what the gate sent.
                    let auth = String(decoding: d ?? Data(), as: UTF8.self).components(separatedBy: "\r\n").first { $0.lowercased().hasPrefix("authorization:") } ?? ""
                    let value = auth.components(separatedBy: "Bearer ").last ?? ""
                    let text = (path.components(separatedBy: "/").last ?? "").replacingOccurrences(of: "VALUE", with: value)
                    send("HTTP/1.1 200 X\r\nContent-Type: text/plain\r\nX-Echo: \(text)\r\nConnection: close\r\n\r\nok", true)
                } else if path.hasSuffix("/late-padded") {
                    send(head + NoticeUpstream.clean, false)
                    q.asyncAfter(deadline: .now() + 0.3) { send(NoticeUpstream.padded + String(repeating: "b", count: 4096), true) }
                } else if path.hasSuffix("/padded") || path.contains("padded") {
                    send(head + "before " + NoticeUpstream.padded + " after", true)
                } else {
                    send(head + "plain body", true)
                }
            }
        }
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
        listener.start(queue: q)
        _ = ready.wait(timeout: .now() + 5)
    }
    deinit { listener.cancel() }
}

/// Stand-in 7.5 (item 4): `STI-Notice: key-rejected NAME` on a 401 or 403 to a request that carried a value, and a body
/// withheld (status and scrubbed headers, `STI-Notice: body-withheld`, an empty body) when the check finds a value
/// before any of it went out. Several notices share one header, in the order key-rejected, credential-withheld,
/// body-withheld. A real Server on 127.0.0.1 in front of a local upstream (testUpstream, debug builds only).
@Suite(.serialized) struct NoticeTests {
    let secret = "sk-test-" + String(repeating: "n", count: 24)

    func start() async throws -> (Server, Gate, NoticeUpstream, Int) {
        let gate = try Gate(grants: [Grant(name: "GITHUB_TOKEN", value: secret, hosts: ["api.example.test"])])
        let up = try NoticeUpstream()
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
        s.reportRejections = false
        s.testUpstream = "http://127.0.0.1:\(up.port)/{host}"
        return (s, gate, up, try await s.start())
    }

    /// One GET through the gate, with the key's handle unless `key` is false; the head (lowercased names) and the body.
    func get(_ port: Int, _ gate: Gate, _ path: String, key: Bool = true) throws -> (status: String, headers: [String: String], body: String) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var tv = timeval(tv_sec: 30, tv_usec: 0)   // a busy Mac answers late; no test waits for this
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        let auth = key ? "Authorization: Bearer \(try #require(gate.placeholder(for: "GITHUB_TOKEN")))\r\n" : ""
        let req = Data("GET /api.example.test\(path) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(auth)\r\n".utf8)
        _ = req.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        var out = Data(), buf = [UInt8](repeating: 0, count: 65536)
        while true { let n = recv(fd, &buf, buf.count, 0); if n <= 0 { break }; out.append(contentsOf: buf[0..<n]) }
        let text = String(decoding: out, as: UTF8.self)
        let parts = text.components(separatedBy: "\r\n\r\n")
        var lines = (parts.first ?? "").components(separatedBy: "\r\n")
        let status = lines.isEmpty ? "" : lines.removeFirst()
        var headers: [String: String] = [:]
        for l in lines { if let i = l.firstIndex(of: ":") { headers[l[..<i].lowercased(), default: ""] += l[l.index(after: i)...].trimmingCharacters(in: .whitespaces) } }
        return (status, headers, parts.dropFirst().joined(separator: "\r\n\r\n"))
    }

    @Test func a401Or403ToARequestWithAKeyNamesTheKey() async throws {
        let (s, gate, up, port) = try await start()
        for code in [401, 403] {
            let r = try get(port, gate, "/status/\(code)")
            #expect(r.status.hasPrefix("HTTP/1.1 \(code)"), "\(r.status)")
            #expect(r.headers["sti-notice"] == "key-rejected GITHUB_TOKEN", "\(code): \(r.headers["sti-notice"] ?? "no STI-Notice")")
            #expect(r.body == "plain body")
        }
        _ = (s, up)
    }

    /// A header holds text the caller chose and the value right after it: the text must not take the value's first
    /// characters into a token's shape and leave the rest readable, and the notice must not tell what they are.
    @Test func aValueRightAfterTextShapedLikeATokenIsMaskedInAHeader() async throws {
        let up = try NoticeUpstream()
        func letters(_ n: Int) -> String { String((0..<n).map { _ in "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz".randomElement()! }) }
        for value in [letters(40), "+/" + letters(38)] {
            let gate = try Gate(grants: [Grant(name: "GITHUB_TOKEN", value: value, hosts: ["api.example.test"])])
            let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: nil))
            s.reportRejections = false
            s.testUpstream = "http://127.0.0.1:\(up.port)/{host}"
            let port = try await s.start()
            for (kind, lead) in [("AIza and 34", "AIza" + letters(34)), ("AIza and 30", "AIza" + letters(30)), ("ghp_ and 30", "ghp_" + letters(30)), ("npm_ and 20", "npm_" + letters(20))] {
                let r = try get(port, gate, "/echo-header/\(lead)VALUE")
                #expect(r.headers["x-echo"] == lead + "[secret GITHUB_TOKEN]", "\(kind): the header is not the text and the mark")
                #expect(r.headers["sti-notice"] == nil, "\(kind): \(r.headers["sti-notice"] ?? "")")
            }
            // A token of its own is still marked, and said so.
            let r = try get(port, gate, "/echo-header/ghp_\(letters(36))")
            #expect(r.headers["x-echo"] == "[credential]" && r.headers["sti-notice"] == "credential-withheld")
        }
        _ = up
    }

    @Test func aCleanResponseOrOneWithoutAKeyHasNoNotice() async throws {
        let (s, gate, up, port) = try await start()
        let ok = try get(port, gate, "/status/200")
        #expect(ok.status.hasPrefix("HTTP/1.1 200") && ok.headers["sti-notice"] == nil && ok.body == "plain body", "\(ok)")
        let nokey = try get(port, gate, "/status/401", key: false)
        #expect(nokey.status.hasPrefix("HTTP/1.1 401") && nokey.headers["sti-notice"] == nil, "\(nokey)")
        _ = (s, up)
    }

    @Test func aBodyCutBeforeAnyOfItWentOutIsWithheldWithANotice() async throws {
        let (s, gate, up, port) = try await start()
        let r = try get(port, gate, "/padded")
        #expect(r.status.hasPrefix("HTTP/1.1 200"), "\(r.status)")
        #expect(r.headers["sti-notice"] == "body-withheld", "\(r.headers["sti-notice"] ?? "no STI-Notice")")
        #expect(r.body.isEmpty, "the body went out: \(r.body.prefix(40))")
        #expect(r.headers["content-type"] == "text/plain", "the scrubbed headers still go out")
        _ = (s, up)
    }

    @Test func bothNoticesShareOneHeaderInTheSpecsOrder() async throws {
        let (s, gate, up, port) = try await start()
        let r = try get(port, gate, "/status/401/padded")
        #expect(r.status.hasPrefix("HTTP/1.1 401"), "\(r.status)")
        #expect(r.headers["sti-notice"] == "key-rejected GITHUB_TOKEN, body-withheld", "\(r.headers["sti-notice"] ?? "no STI-Notice")")
        #expect(r.body.isEmpty)
        _ = (s, up)
    }

    /// C46 (7.5): a response in a coding the swap point does not decode (br, zstd, a list, two headers, an unknown name) goes
    /// out with its headers, `STI-Notice: body-withheld` and an empty body; the coding header never goes on.
    @Test func aResponseInACodingNotDecodedIsWithheld() async throws {
        let (s, gate, up, port) = try await start()
        // URLSession itself tries a coding it knows (br, gzip) and answers 502 when these bytes are not that coding: the
        // body then never goes out either. What must hold for every one: the bytes never reach the agent, nor the header.
        for how in ["br", "zstd", "x-br", "list", "two", "nbsp"] {
            let r = try get(port, gate, "/coded-\(how)")
            #expect(!r.body.contains("raw coded bytes"), "\(how): the body went out: \(r.body.prefix(40))")
            #expect(r.headers["content-encoding"] == nil, "\(how): the coding header went on")
            if r.status.hasPrefix("HTTP/1.1 200") {
                #expect(r.headers["sti-notice"] == "body-withheld" && r.body.isEmpty, "\(how): \(r.headers["sti-notice"] ?? "no STI-Notice")")
            } else { #expect(r.status.hasPrefix("HTTP/1.1 502"), "\(how): \(r.status)") }
        }
        // A name URLSession does not know is never decoded, so it reaches the check and is withheld, not failed.
        let unknown = try get(port, gate, "/coded-foo")
        #expect(unknown.status.hasPrefix("HTTP/1.1 200") && unknown.headers["sti-notice"] == "body-withheld" && unknown.body.isEmpty, "\(unknown)")
        let id = try get(port, gate, "/coded-identity")
        #expect(id.headers["sti-notice"] == nil && id.body == "raw coded bytes", "identity is read as it is: \(id)")
        _ = (s, up)
    }

    /// Seconds from sending the request to the first byte back, or nil after 5 s.
    func firstByte(_ port: Int, _ gate: Gate, _ path: String) throws -> Double? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var tv = timeval(tv_sec: 30, tv_usec: 0)   // a busy Mac answers late; no test waits for this
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        let req = Data("GET /api.example.test\(path) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(try #require(gate.placeholder(for: "GITHUB_TOKEN")))\r\n\r\n".utf8)
        let t0 = Date()
        _ = req.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        var b = [UInt8](repeating: 0, count: 1)
        return recv(fd, &b, 1, 0) == 1 ? Date().timeIntervalSince(t0) : nil
    }

    /// Holding the head for the withheld case must not hold a stream's head: the agent sees the status within a short
    /// bound even when the body that would pass the scrubber's hold comes 2 s later.
    /// Measured 2026-10-29, before and after item 4: URLSession itself delivers no response before its first body byte,
    /// and sniffs a text/plain body up to a few hundred bytes (chunked or not, nosniff or not), so an event stream whose
    /// first event comes 2 s later reaches the agent after 2 s either way; that is not the gate's hold. With a first chunk the scrubber holds whole (a long token), the gate's
    /// hold alone would wait 2 s: the head goes after a short bound instead.
    @Test(arguments: ["/big-chunked", "/mid-chunked", "/token-chunked"]) func aStreamsHeadIsNotHeldPastAShortBound(path: String) async throws {
        let (s, gate, up, port) = try await start()
        let t = try firstByte(port, gate, path)
        #expect(t.map { $0 < 1.0 } == true, "\(path): the first byte came after \(t.map { String(format: "%.2f s", $0) } ?? "more than 5 s")")
        print("time to first byte \(path): \(t.map { String(format: "%.3f s", $0) } ?? "none in 5 s")")
        _ = (s, up)
    }

    @Test func aStreamCutAfterItStartedKeepsItsHeadAndStops() async throws {
        let (s, gate, up, port) = try await start()
        let r = try get(port, gate, "/late-padded")
        #expect(r.status.hasPrefix("HTTP/1.1 200"), "\(r.status)")
        // The head went with the first text, before the cut was known: it cannot say body-withheld.
        #expect(r.headers["sti-notice"] == nil, "\(r.headers["sti-notice"] ?? "")")
        #expect(!r.body.isEmpty && NoticeUpstream.clean.hasPrefix(r.body), "\(r.body.count) bytes, not just the clean start")
        _ = (s, up)
    }
}
