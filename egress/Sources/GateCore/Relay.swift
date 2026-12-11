import Foundation

/// S15: one revocable relay token per consumer (a cloud session, a server), each narrowing what the gate does for it.
/// `except` beats `only`; a consumer can never reach a key or host the gate itself would not.
public struct RelayConsumer: Codable, Equatable, Sendable {
    public var name: String
    public var token: String
    public var only: [String]?
    public var except: [String]?
    public var hosts: [String]?
    /// S20: the thumbprint of the consumer's key; set, every request needs a DPoP proof signed by it.
    public var dpop: String?

    public init(name: String, token: String, only: [String]? = nil, except: [String]? = nil, hosts: [String]? = nil, dpop: String? = nil) {
        self.name = name; self.token = token; self.only = only; self.except = except; self.hosts = hosts; self.dpop = dpop
    }

    /// Why this consumer may not send `grant` to `host`, or nil.
    public func refusal(grant: String?, host: String) -> String? {
        if let g = grant {
            if except?.contains(g) == true { return "relay \(name) may not use \(g)" }
            if let o = only, !o.isEmpty, !o.contains(g) { return "relay \(name) may use only \(o.joined(separator: ", "))" }
        }
        if let h = hosts, !h.isEmpty, !h.contains(host) { return "relay \(name) may not reach \(host)" }
        return nil
    }

    /// The token file: one token (the 0.4 single relay), or a JSON list of consumers.
    public static func load(_ text: String) -> [RelayConsumer]? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.hasPrefix("[") {
            guard let list = try? JSONDecoder().decode([RelayConsumer].self, from: Data(t.utf8)), !list.isEmpty,
                  list.allSatisfy({ $0.token.count >= 32 }) else { return nil }
            return list
        }
        return t.count >= 32 ? [RelayConsumer(name: "relay", token: t)] : nil
    }

    /// The consumer whose token was sent. Every token is compared, in constant time each.
    public static func match(_ given: String, in list: [RelayConsumer]) -> RelayConsumer? {
        var hit: RelayConsumer?
        for c in list where HTTP.constantTimeEqual(given, c.token) { hit = c }
        return hit
    }
}
