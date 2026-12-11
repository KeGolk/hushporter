import Foundation

/// S11: connecting an account with the OAuth device flow (RFC 8628). The user's own OAuth app supplies the client
/// id; no client secret exists or is needed. The user types a short code on the provider's site, our panel stores
/// the refresh token with Touch ID, and the gate mints access tokens from it (S7).
public enum DeviceFlow {
    public struct Provider: Sendable, Equatable {
        public var id, title, deviceURL, tokenURL, defaultName: String
        public var hosts: [String]
        public var defaultScope: String
    }

    /// Presets: where the codes come from, where tokens are minted, which hosts the key may reach.
    public static let providers: [Provider] = [
        Provider(id: "github", title: "GitHub", deviceURL: "https://github.com/login/device/code",
                 tokenURL: "https://github.com/login/oauth/access_token", defaultName: "GITHUB_OAUTH",
                 hosts: ["api.github.com", "uploads.github.com"], defaultScope: ""),
    ]

    public static func provider(_ id: String) -> Provider? { providers.first { $0.id == id } }

    public struct Code: Sendable, Equatable {
        public var deviceCode, userCode, verificationURI: String
        public var interval, expiresIn: Int
        public init(deviceCode: String, userCode: String, verificationURI: String, interval: Int, expiresIn: Int) {
            self.deviceCode = deviceCode; self.userCode = userCode; self.verificationURI = verificationURI; self.interval = interval; self.expiresIn = expiresIn
        }
    }

    public struct Tokens: Sendable, Equatable {
        public var access: String
        public var refresh: String?
        public var expiresIn: Int?
        public init(access: String, refresh: String?, expiresIn: Int?) { self.access = access; self.refresh = refresh; self.expiresIn = expiresIn }
    }

    public enum Poll: Sendable, Equatable { case pending, slowDown(Int), done(Tokens), failed(String) }

    public static func form(_ pairs: [(String, String)]) -> Data {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        return Data(pairs.map { "\($0.0)=\($0.1.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")" }.joined(separator: "&").utf8)
    }

    public static func codeRequest(_ p: Provider, clientId: String, scope: String) -> URLRequest {
        var r = URLRequest(url: URL(string: p.deviceURL)!)
        r.httpMethod = "POST"
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        r.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        r.httpBody = form([("client_id", clientId)] + (scope.isEmpty ? [] : [("scope", scope)]))
        return r
    }

    public static func pollRequest(_ p: Provider, clientId: String, deviceCode: String) -> URLRequest {
        var r = URLRequest(url: URL(string: p.tokenURL)!)
        r.httpMethod = "POST"
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        r.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        r.httpBody = form([("client_id", clientId), ("device_code", deviceCode), ("grant_type", "urn:ietf:params:oauth:grant-type:device_code")])
        return r
    }

    public static func parseCode(_ d: Data) -> Code? {
        guard let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              let dc = j["device_code"] as? String, let uc = j["user_code"] as? String,
              let v = (j["verification_uri"] ?? j["verification_url"]) as? String, v.hasPrefix("https://") else { return nil }
        return Code(deviceCode: dc, userCode: uc, verificationURI: v, interval: j["interval"] as? Int ?? 5, expiresIn: j["expires_in"] as? Int ?? 900)
    }

    public static func parsePoll(_ d: Data, interval: Int) -> Poll {
        guard let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return .failed("the provider sent no JSON") }
        if let t = j["access_token"] as? String, !t.isEmpty {
            return .done(Tokens(access: t, refresh: j["refresh_token"] as? String, expiresIn: j["expires_in"] as? Int))
        }
        switch j["error"] as? String {
        case "authorization_pending": return .pending
        case "slow_down": return .slowDown(j["interval"] as? Int ?? interval + 5)
        case "expired_token", "token_expired": return .failed("the code expired; start again")
        case "access_denied": return .failed("you declined on the provider's page")
        case "device_flow_disabled": return .failed("device flow is off for this OAuth app; tick Enable Device Flow in its settings")
        case "incorrect_client_credentials": return .failed("the provider does not know this client id")
        case let e?: return .failed(e)
        case nil: return .failed("no token in the answer")
        }
    }

    /// The gate rule for what came back: a refresh token is minted from (and rotated); a token without one is sent as is.
    public static func rule(_ p: Provider, clientId: String, tokens: Tokens) -> GateRule {
        var g = GateRule()
        g.header = "Authorization"; g.format = "Bearer {value}"
        if tokens.refresh != nil { g.processor = "oauth_refresh"; g.tokenURL = p.tokenURL; g.clientId = clientId }
        return g
    }
}
