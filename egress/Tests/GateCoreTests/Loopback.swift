import Network

extension NWParameters {
    /// A test listener bound to 127.0.0.1 on a port the system picks. Never `on: .any`: that is the dual-stack wildcard,
    /// and macOS hands it a port another process already holds on 127.0.0.1, so a client of 127.0.0.1:P reaches that
    /// process instead (the fillcheck flake, local CI 2026-10-29).
    static func loopback(_ p: NWParameters = .tcp) -> NWParameters {
        p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
        return p
    }
}
