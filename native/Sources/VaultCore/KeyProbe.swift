import Foundation

/// What a bound host's answer says about a key (S9), and a cheap authenticated request to test one (S10).
public enum KeyProbe {
    public enum Verdict: Equatable, Sendable { case alive, rejected, unclear }

    public static func verdict(_ status: Int) -> Verdict {
        switch status {
        case 200..<300: return .alive
        case 401, 403: return .rejected
        default: return .unclear
        }
    }

    /// The sentence the gate sends the agent and the app shows. Names and hosts only.
    public static func rejection(key: String, host: String, status: Int) -> String {
        "\(host) rejected \(key) (\(status)): the key may be expired, revoked or missing a permission. Test it with: hushporter check \(key)"
    }

    /// A GET that needs a valid key and changes nothing, per known host. Other hosts get "/", whose answer may not say.
    // ponytail: a fixed table; add a row when a key's host is missing (Slack is left out: it answers 200 with ok:false).
    static let paths: [String: (String, [String: String])] = [
        "api.github.com": ("/user", ["Accept": "application/vnd.github+json"]),
        "api.openai.com": ("/v1/models", [:]),
        "api.anthropic.com": ("/v1/models", ["anthropic-version": "2023-06-01"]),
        "api.stripe.com": ("/v1/balance", [:]),
        "huggingface.co": ("/api/whoami-v2", [:]),
        "api.cloudflare.com": ("/client/v4/user/tokens/verify", [:]),
        "generativelanguage.googleapis.com": ("/v1beta/models", [:]),
        "api.mistral.ai": ("/v1/models", [:]),
        "openrouter.ai": ("/api/v1/key", [:]),
        "api.groq.com": ("/openai/v1/models", [:]),
    ]

    public static func probe(host: String) -> (path: String, headers: [String: String], known: Bool) {
        guard let p = paths[host.lowercased()] else { return ("/", [:], false) }
        return (p.0, p.1, true)
    }

    /// S10 health: keys the gate log shows a 2xx for. Gate lines read `TIME METHOD HOSTPATH key=NAME status=N why`.
    public static func accepted(gateLog: String) -> Set<String> {
        var out = Set<String>()
        for line in gateLog.split(whereSeparator: \.isNewline) {
            let f = line.split(separator: " ")
            guard let k = f.first(where: { $0.hasPrefix("key=") })?.dropFirst(4), k != "-",
                  let st = f.first(where: { $0.hasPrefix("status=") }).flatMap({ Int($0.dropFirst(7)) }),
                  verdict(st) == .alive else { continue }
            out.insert(String(k))
        }
        return out
    }

    /// Keys bound to a host that no host has ever accepted: no 2xx through the gate and no passing `check NAME`.
    public static func unproven(boundKeys: [String], gateLog: String, checkedAlive: Set<String>) -> [String] {
        let ok = accepted(gateLog: gateLog).union(checkedAlive)
        return boundKeys.filter { !ok.contains($0) }.sorted()
    }
}
