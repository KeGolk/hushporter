import Foundation
import Network

/// The loopback listener that takes the gate's approval cards (SPEC 8). It answers only `POST /card/<token>` from
/// 127.0.0.1 or ::1, parses the card strictly, hands it to a presenter (the panel, in the app) one card at a time,
/// and writes the person's answer back as the HTTP answer. The token is a secret: it is compared in constant time and
/// never written to a log, a file or a response.
public final class ApproverListener: @unchecked Sendable {
    /// Shows one card and calls `done` exactly once with the choice. `seconds` is how long it may stay open. The
    /// listener never calls it for a card that did not pass every check, and never for a second card until `done`.
    public typealias Presenter = @Sendable (ApprovalCard, TimeInterval, @escaping @Sendable (ApproverChoice) -> Void) -> Void

    struct Waiting {
        let id: Int
        let card: ApprovalCard
        let arrived: Date
        let reply: @Sendable (Int, Data) -> Void
    }

    let token: String
    let presenter: Presenter
    let clock: @Sendable () -> Date
    let queue = DispatchQueue(label: "hushporter.approver")
    let listener: NWListener
    let lock = NSLock()
    var waiting: [Waiting] = []
    var showing = false
    var nextID = 0
    var boundPort = 0

    public init(token: String, presenter: @escaping Presenter, clock: @escaping @Sendable () -> Date = { Date() }) throws {
        precondition(ApproverLink.isHex64(token), "the approver token is 64 hex digits")
        self.token = token; self.presenter = presenter; self.clock = clock
        let params = NWParameters.tcp
        // Loopback only, on a port the system picks. Never `.any`: macOS can hand that a port another process already
        // holds on 127.0.0.1 (the fillcheck flake, 2026-10-29).
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
        listener = try NWListener(using: params)
    }

    /// Starts listening and returns the port. Blocks until the listener is ready, so call it off the listener's queue.
    public func start() throws -> Int {
        let ready = DispatchSemaphore(value: 0)
        let box = PortBox()
        listener.stateUpdateHandler = { [listener] s in
            switch s {
            case .ready: box.port = Int(listener.port?.rawValue ?? 0); ready.signal()
            case .failed, .cancelled: box.port = -1; ready.signal()
            default: break
            }
        }
        listener.newConnectionHandler = { [weak self] c in self?.accept(c) }
        listener.start(queue: queue)
        guard ready.wait(timeout: .now() + 5) == .success, box.port > 0 else { listener.cancel(); throw ApproverListenerError.cannotListen }
        boundPort = box.port
        return box.port
    }

    final class PortBox: @unchecked Sendable { var port = 0 }

    public var port: Int { boundPort }
    public func stop() { listener.cancel() }

    /// The line the broker adds to the gate's stdin.
    public func intakeLine() -> String { ApproverLink.intakeLine(port: boundPort, token: token) }

    // MARK: connections

    func accept(_ c: NWConnection) {
        // The bind is loopback; a peer that is not is cut off without a word or a look at what it sends.
        guard ApproverLink.isLoopback(c.endpoint) else { c.cancel(); return }
        c.start(queue: queue)
        let state = Conn()
        // A client that stops sending is dropped; a card is a few KB on loopback.
        queue.asyncAfter(deadline: .now() + 10) { if !state.handed { c.cancel() } }
        read(c, Data(), state)
    }

    final class Conn: @unchecked Sendable { var handed = false }

    static let maxHead = 16 * 1024

    func read(_ c: NWConnection, _ buf: Data, _ state: Conn) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [self] data, _, done, err in
            var buf = buf
            if let data { buf.append(data) }
            if err != nil || (done && data == nil) { c.cancel(); return }
            guard let end = buf.range(of: Data("\r\n\r\n".utf8)) else {
                if buf.count > Self.maxHead { respond(c, 431, Data()) } else { read(c, buf, state) }
                return
            }
            let head = String(decoding: buf[buf.startIndex..<end.lowerBound], as: UTF8.self)
            let lines = head.components(separatedBy: "\r\n")
            let first = lines[0].split(separator: " ", omittingEmptySubsequences: false).map(String.init)
            // Path and token first: anything else is a 404 before a byte of body is read.
            guard first.count == 3, ApproverLink.routes(method: first[0], target: first[1], token: token) else { return respond(c, 404, Data()) }
            var length: Int?
            for l in lines.dropFirst() {
                guard let colon = l.firstIndex(of: ":") else { return respond(c, 400, Data()) }
                let k = l[..<colon].lowercased(), v = l[l.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if k == "transfer-encoding" { return respond(c, 400, Data()) }
                if k == "content-length" {
                    guard length == nil, !v.isEmpty, v.utf8.allSatisfy({ (0x30...0x39).contains($0) }), v.count <= 9, let n = Int(v) else { return respond(c, 400, Data()) }
                    length = n
                }
            }
            guard let length else { return respond(c, 411, Data()) }
            guard length <= ApproverLink.maxBody else { return respond(c, 413, Data()) }
            gather(c, body: Data(buf[end.upperBound...]), length: length, state)
        }
    }

    func gather(_ c: NWConnection, body: Data, length: Int, _ state: Conn) {
        if body.count >= length {
            state.handed = true
            return card(c, Data(body.prefix(length)))
        }
        c.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [self] data, _, done, err in
            var body = body
            if let data { body.append(data) }
            if err != nil || (done && data == nil) { c.cancel(); return }
            gather(c, body: body, length: length, state)
        }
    }

    func respond(_ c: NWConnection, _ status: Int, _ body: Data) {
        let reason = [200: "OK", 400: "Bad Request", 404: "Not Found", 408: "Request Timeout", 411: "Length Required", 413: "Payload Too Large",
                      431: "Request Header Fields Too Large"][status] ?? "Error"
        var out = Data("HTTP/1.1 \(status) \(reason)\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8)
        out.append(body)
        c.send(content: out, completion: .contentProcessed { _ in c.cancel() })
    }

    // MARK: cards, one at a time

    func card(_ c: NWConnection, _ body: Data) {
        let parsed: ApprovalCard
        do { parsed = try ApproverCardJSON.parse(body) } catch { return respond(c, 400, Data()) }
        let arrived = clock()
        let id: Int = lock.withLock { nextID += 1; return nextID }
        let item = Waiting(id: id, card: parsed, arrived: arrived) { [self] status, data in respond(c, status, data) }
        lock.withLock { waiting.append(item) }
        // A card still waiting when it could no longer be shown for `minShow` seconds is answered 408 then.
        queue.asyncAfter(deadline: .now() + (ApproverLink.showSeconds - ApproverLink.minShow)) { [self] in
            let gone: Waiting? = lock.withLock {
                guard let i = waiting.firstIndex(where: { $0.id == id }) else { return nil }
                return waiting.remove(at: i)
            }
            gone?.reply(408, Data())
        }
        pump()
    }

    /// Starts the next card unless one is showing.
    func pump() {
        while true {
            let next: Waiting? = lock.withLock {
                guard !showing, !waiting.isEmpty else { return nil }
                showing = true
                return waiting.removeFirst()
            }
            guard let next else { return }
            guard let seconds = ApproverLink.panelSeconds(arrived: next.arrived, now: clock()) else {
                next.reply(408, Data())
                lock.withLock { showing = false }
                continue
            }
            let once = Once()
            presenter(next.card, seconds) { [self] choice in
                guard once.first() else { return }
                let a = ApproverLink.answer(choice, for: next.card)
                next.reply(a.status, a.body)
                lock.withLock { showing = false }
                queue.async { self.pump() }
            }
            return
        }
    }

    final class Once: @unchecked Sendable {
        private let l = NSLock(); private var used = false
        func first() -> Bool { l.withLock { defer { used = true }; return !used } }
    }
}

public enum ApproverListenerError: Error { case cannotListen }
