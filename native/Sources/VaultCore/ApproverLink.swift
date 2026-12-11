import CryptoKit
import Foundation
import Network

/// The Mac side of the approval card (SPEC 8): the pure parts. `hushporter gate` listens on a loopback port; the gate
/// child POSTs each held request's card to `http://127.0.0.1:PORT/card/TOKEN`, and the answer is the decision.
/// Nothing here shows a window or reads a key; the panel is `ApproverListener`'s presenter.

/// What the person chose on the card, or that nobody did.
public enum ApproverChoice: Equatable, Sendable {
    case once
    /// Approve this many reads of the exact request (a read card only).
    case remember(Int)
    case deny
    /// The panel closed without an answer.
    case timedOut
    /// Pass step 2: approved once, with no panel, by the use pass with this id (the receipt carries it).
    case passed(String)

    /// The view's answer: "once", "remember N", "deny", or nil when the panel timed out. Anything else is a denial.
    public init(viewAnswer: String?) {
        guard let a = viewAnswer else { self = .timedOut; return }
        if a == "once" { self = .once; return }
        let parts = a.split(separator: " ")
        if parts.count == 2, parts[0] == "remember", let n = Int(parts[1]), n >= 1 { self = .remember(n); return }
        self = .deny
    }
}

public enum ApproverLink {
    /// The listener answers nothing larger than this (a card is well under 40 KiB even with a long path).
    public static let maxBody = 64 * 1024
    /// 64 lowercase hex digits.
    public static func isHex64(_ s: String) -> Bool {
        s.utf8.count == 64 && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// The path that takes a card: `/card/` and the token.
    public static func path(token: String) -> String { "/card/" + token }

    /// The one line the broker adds to the gate's stdin. The URL carries the token, so it is never in argv or the
    /// environment (SPEC 8). Parsed by GateCore's `Intake`.
    public static func intakeLine(port: Int, token: String) -> String {
        #"{"approver":"http://127.0.0.1:\#(port)\#(path(token: token))"}"#
    }

    /// Compares without stopping at the first difference: both sides are hashed, and the hashes are folded byte by
    /// byte, so how long the comparison takes does not tell how much of a guess was right.
    public static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let x = Array(SHA256.hash(data: Data(a.utf8))), y = Array(SHA256.hash(data: Data(b.utf8)))
        var diff: UInt8 = 0
        for i in 0..<x.count { diff |= x[i] ^ y[i] }
        return diff == 0
    }

    /// Whether the peer of an accepted connection is this Mac's loopback. The bind is loopback already; this is the
    /// second lock. A host name or any other address is not.
    public static func isLoopback(_ endpoint: NWEndpoint) -> Bool {
        guard case .hostPort(let host, _) = endpoint else { return false }
        switch host {
        case .ipv4(let a): return a == IPv4Address.loopback
        case .ipv6(let a): return a == IPv6Address.loopback
        default: return false
        }
    }

    /// What the listener does with a request line and target, before it reads any body. Only `POST /card/<token>`
    /// goes on; every other method, path or token is the same 404, so a guess learns nothing.
    public static func routes(method: String, target: String, token: String) -> Bool {
        let want = path(token: token)
        // Both checks always run; the token comparison is the constant-time one.
        let m = method == "POST"
        let t = constantTimeEqual(target, want)
        return m && t
    }

    /// The deadline rule. A card is answered or timed out within `showSeconds` of its arrival, whether it waited for
    /// the panel before it or not; a card that would have less than `minShow` seconds left when its turn comes is
    /// answered 408 without being shown (too short to read, let alone to touch the sensor).
    public static let showSeconds: TimeInterval = 110
    public static let minShow: TimeInterval = 10

    /// How long the panel may stay open for a card that arrived at `arrived`, or nil when too little time is left.
    public static func panelSeconds(arrived: Date, now: Date) -> TimeInterval? {
        let left = min(showSeconds, arrived.addingTimeInterval(showSeconds).timeIntervalSince(now))
        return left >= minShow ? left : nil
    }

    /// The status and JSON body for a choice (the shape CardApprover reads: `{decision, digest, remember?, uses?}`).
    /// A remembered approval is for reads only (SPEC 8): a write card answered "remember" is approved once.
    /// The count is held to 1...20 as the gate holds it. A timeout is a 408 with no body.
    public static func answer(_ choice: ApproverChoice, for card: ApprovalCard) -> (status: Int, body: Data) {
        func json(_ o: [String: Any]) -> Data {
            (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])) ?? Data()
        }
        switch choice {
        case .timedOut: return (408, Data())
        case .deny: return (200, json(["decision": "deny", "digest": card.digest]))
        case .once: return (200, json(["decision": "allow", "digest": card.digest]))
        case .passed(let id): return (200, json(["decision": "allow", "digest": card.digest, "pass": id]))
        case .remember(let n):
            guard card.isRead else { return (200, json(["decision": "allow", "digest": card.digest])) }
            return (200, json(["decision": "allow", "digest": card.digest, "remember": 3600, "uses": min(max(n, 1), 20)]))
        }
    }
}

/// Why a card did not parse. The text is for tests; the listener answers 400 and says nothing more.
public struct ApproverCardError: Error, Equatable, CustomStringConvertible {
    public let description: String
    init(_ d: String) { description = d }
}

/// The card JSON the gate POSTs (`CardApprover.json`), read strictly: exactly the SPEC 8 fields, each of its type,
/// and a `digest` that is the digest of the card rebuilt from the other fields. A card that fails any of it is shown
/// to nobody.
public enum ApproverCardJSON {
    static let fields: Set<String> = ["name", "consumer", "method", "origin", "path", "body_sha256", "body_bytes", "agent_says", "exposure", "digest"]

    public static func parse(_ data: Data) throws -> ApprovalCard {
        guard let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { throw ApproverCardError("not a JSON object") }
        guard Set(o.keys) == fields else { throw ApproverCardError("the fields are not exactly the card's") }
        func str(_ k: String, max: Int) throws -> String {
            guard let s = o[k] as? String, !s.isEmpty, s.utf8.count <= max else { throw ApproverCardError("\(k) is not a short string") }
            return s
        }
        let name = try str("name", max: 64)
        guard KeyName.isValid(name) else { throw ApproverCardError("name is not a key name") }
        let consumer = try str("consumer", max: 512)
        guard consumer == "local" || (consumer.hasPrefix("grant:") && consumer.count > "grant:".count) else { throw ApproverCardError("consumer") }
        let method = try str("method", max: 16)
        guard method == method.uppercased(), method.utf8.allSatisfy({ ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2D }) else {
            throw ApproverCardError("method")
        }
        let origin = try str("origin", max: 300)
        guard origin.hasPrefix("https://"), origin.count > "https://".count, !origin.dropFirst("https://".count).contains("/") else {
            throw ApproverCardError("origin is not https:// and a host")
        }
        let path = try str("path", max: 32 * 1024)
        let sha = try str("body_sha256", max: 64)
        guard ApproverLink.isHex64(sha) else { throw ApproverCardError("body_sha256") }
        guard let n = o["body_bytes"] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue == Double(n.intValue), n.intValue >= 0 else {
            throw ApproverCardError("body_bytes is not a whole number")
        }
        let says: (text: String, removed: Int)?
        if o["agent_says"] is NSNull { says = nil }
        else if let s = o["agent_says"] as? String, s.utf8.count <= 4000 {
            // The gate cleaned it; this side does it again, and counts what it takes out for the card to say.
            says = AgentSays.cleanCounting(s)
        } else { throw ApproverCardError("agent_says") }
        let exposure = try str("exposure", max: 4)
        guard exposure.range(of: "^E[0-9]$", options: .regularExpression) != nil else { throw ApproverCardError("exposure") }
        let digest = try str("digest", max: 64)
        let card = ApprovalCard(name: name, consumer: consumer, method: method, origin: origin, path: path, bodySHA256: sha,
                                bodyBytes: n.intValue, agentSays: says?.text, agentSaysHidden: says?.removed ?? 0, exposure: exposure)
        guard ApproverLink.isHex64(digest), digest == card.digest else { throw ApproverCardError("the digest is not the card's") }
        return card
    }
}

#if DEBUG
/// Debug builds only: `HUSHPORTER_TEST_APPROVER_ANSWER=once|remember:N|deny|timeout` answers every card at once with no
/// panel, so the listener can be checked with no person, no Touch ID and no window. Compiled out of release builds.
public enum ApproverTestHook {
    public static func choice(_ s: String) -> ApproverChoice? {
        switch s {
        case "once": return .once
        case "deny": return .deny
        case "timeout": return .timedOut
        default:
            guard s.hasPrefix("remember:"), let n = Int(s.dropFirst("remember:".count)), n >= 1 else { return nil }
            return .remember(n)
        }
    }

    /// The presenter the variable asks for, or nil when it is not set (a bad value stops the process).
    public static func presenter(environment: [String: String] = ProcessInfo.processInfo.environment) -> ApproverListener.Presenter? {
        guard let v = environment["HUSHPORTER_TEST_APPROVER_ANSWER"] else { return nil }
        guard let c = choice(v) else {
            FileHandle.standardError.write(Data("hushporter: HUSHPORTER_TEST_APPROVER_ANSWER must be once, remember:N, deny or timeout\n".utf8))
            exit(64)
        }
        return presenter(answering: c)
    }

    public static func presenter(answering c: ApproverChoice) -> ApproverListener.Presenter {
        { _, _, done in done(c) }
    }
}
#endif
