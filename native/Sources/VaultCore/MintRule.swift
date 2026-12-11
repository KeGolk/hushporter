import Foundation

extension GateRule {
    /// Replace the mint part of a rule. A refusal leaves all its settings intact.
    public mutating func setMint(_ args: [String]) -> String? {
        let usage = "usage: hushporter rule NAME mint KIND TOKEN_URL CLIENT_ID [BODY] [--audience HTTPS_ISSUER] [--subject SUBJECT]"
        let kinds = ["oauth_refresh", "github_app", "oauth_client_credentials", "oauth_jwt_bearer", "cloudflare_child"]
        guard args.count >= 3, kinds.contains(args[0]) else { return usage }
        guard URL(string: args[1])?.scheme == "https" else { return "the token URL must be https" }

        let options = ["--audience", "--subject"]
        var tail = args.dropFirst(3)
        var body: String?
        // A lone trailing word has always been the positional body, including a scope beginning with "--".
        if let first = tail.first, tail.count == 1 || !options.contains(first) { body = tail.popFirst() }
        var claims: [String: String] = [:]
        while let flag = tail.popFirst() {
            guard options.contains(flag), claims[flag] == nil, let argument = tail.popFirst() else { return usage }
            claims[flag] = argument
        }
        if let refusal = MintAssertion.refusal(kind: args[0], audience: claims["--audience"], subject: claims["--subject"]) {
            return refusal
        }
        processor = args[0]
        tokenURL = args[1]
        clientId = args[2]
        mintBody = body
        mintAudience = claims["--audience"]
        mintSubject = claims["--subject"]
        return nil
    }
}

/// Stand-in 5.2 assertion claim rules, used when saving a Mac policy and when taking in a gate grant.
public enum MintAssertion {
    public static func refusal(kind: String, audience: String?, subject: String?,
                               acceptsURL: (String) -> Bool = { _ in true }) -> String? {
        guard audience != nil || subject != nil else { return nil }
        guard kind == "oauth_jwt_bearer" else { return "audience and subject are for oauth_jwt_bearer" }
        if let audience {
            // A bare issuer is valid. Keep its original spelling as the claim, and pass the URL form to the gate.
            let whole = audience.hasPrefix("https://") && !audience.dropFirst("https://".count).contains("/") ? audience + "/" : audience
            guard whole.utf8.count <= 2048, whole.utf8.allSatisfy({ (0x21...0x7e).contains($0) }),
                  let u = URL(string: whole), u.absoluteString == whole, u.scheme == "https", let host = u.host, !host.isEmpty,
                  u.user == nil, u.password == nil, u.query == nil, u.fragment == nil,
                  !u.path(percentEncoded: true).split(separator: "/").contains(where: { segment in
                      let decoded = String(segment).removingPercentEncoding
                      return decoded == "." || decoded == ".."
                  }), acceptsURL(whole) else {
                return "audience is an https issuer identifier, with no query or fragment"
            }
        }
        if let subject, !((1...256).contains(subject.utf8.count) && subject.utf8.allSatisfy({ (0x21...0x7e).contains($0) })) {
            return "subject is 1 to 256 printable ASCII characters"
        }
        return nil
    }
}
