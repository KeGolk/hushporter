import Foundation
import Network
import Testing
@testable import VaultCore

extension NWParameters {
    /// A test listener bound to 127.0.0.1 on a port the system picks. Never `on: .any`: that is the dual-stack wildcard,
    /// and macOS hands it a port another process already holds on 127.0.0.1, so a client of 127.0.0.1:P reaches that
    /// process instead (the fillcheck flake, local CI 2026-10-29).
    static func loopback(_ p: NWParameters = .tcp) -> NWParameters {
        p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
        return p
    }
}

/// A loopback HTTP server that records each request's head and answers with `reply(head)`.
final class TinyHTTP: @unchecked Sendable {
    let listener: NWListener
    let q = DispatchQueue(label: "tiny-http")
    private let lock = NSLock()
    private var heads: [String] = []
    var seen: [String] { lock.withLock { heads } }
    var port: Int { Int(listener.port?.rawValue ?? 0) }

    init(reply: @escaping @Sendable (String) -> String) throws {
        listener = try NWListener(using: .loopback())
        listener.newConnectionHandler = { [weak self] c in
            guard let self else { return }
            c.start(queue: self.q)
            c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { d, _, _, _ in
                let head = String(decoding: d ?? Data(), as: UTF8.self)
                self.lock.withLock { self.heads.append(head) }
                c.send(content: Data(reply(head).utf8), completion: .contentProcessed { _ in c.cancel() })
            }
        }
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
        listener.start(queue: q)
        _ = ready.wait(timeout: .now() + 5)
    }
    deinit { listener.cancel() }
}

struct FetchTests {
    /// 7.7 (b): the HIBP key goes to haveibeenpwned.com only. A redirect to another host comes back as the answer.
    @Test func aRedirectToAnotherHostNeverCarriesTheKey() throws {
        let key = "hibp-" + UUID().uuidString
        let other = try TinyHTTP { _ in "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok" }
        let first = try TinyHTTP { _ in "HTTP/1.1 302 Found\r\nLocation: http://localhost:\(other.port)/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" }
        let url = URL(string: "http://127.0.0.1:\(first.port)/api/v3/breachedaccount/x")!

        // Positive control: the old path (URLSession.shared) follows the redirect and hands the key to the other host.
        var req = URLRequest(url: url, timeoutInterval: 5)
        req.setValue(key, forHTTPHeaderField: "hibp-api-key")
        let sem = DispatchSemaphore(value: 0)
        URLSession.shared.dataTask(with: req) { _, _, _ in sem.signal() }.resume()
        sem.wait()
        #expect(other.seen.contains { $0.contains(key) }, "the control did not reach the other host")

        let before = other.seen.count
        let (code, _) = Fetch.get(url, headers: ["hibp-api-key": key], followRedirects: false, timeout: 5)
        #expect(code == 302)
        #expect(other.seen.count == before, "the redirect was followed")
        #expect(first.seen.last?.contains(key) == true)
    }

    /// Static files may still follow a redirect; no cookie is ever sent or kept.
    @Test func filesFollowRedirectsWithoutCookies() throws {
        let other = try TinyHTTP { _ in "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata" }
        let first = try TinyHTTP { _ in "HTTP/1.1 302 Found\r\nSet-Cookie: s=1\r\nLocation: http://127.0.0.1:\(other.port)/f\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" }
        let (code, d) = Fetch.get(URL(string: "http://127.0.0.1:\(first.port)/f")!, followRedirects: true, timeout: 5)
        #expect(code == 200 && d == Data("data".utf8))
        #expect(!other.seen.contains { $0.lowercased().contains("cookie:") })
    }
}
