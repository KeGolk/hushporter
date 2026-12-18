import Foundation

/// H4: where a curl command line sends a request. A key bound to curl for some hosts goes out automatically only when
/// every URL in the command is on those hosts and nothing in it can send the request, or what it carries, elsewhere.
/// Anything this cannot read for sure asks. The broker also starts curl with `-q` first, so no .curlrc applies.
public enum CurlArgs {
    public enum Verdict: Equatable { case hosts([String]), ask(String) }

    /// Options that take a value (the next argument, or the rest of a short cluster), from `curl --help all` (8.7.1).
    /// An option missing here reads as a flag, so its value is checked as a URL and asks: the safe way to be wrong.
    static let shortValue: Set<Character> = ["E", "C", "b", "d", "F", "P", "H", "m", "U", "Q", "r", "e", "X", "Y", "y", "t", "z", "T", "u", "A"]
    static let longValue: Set<String> = [
        "alt-svc", "aws-sigv4", "cert", "cert-type", "ciphers", "connect-timeout", "continue-at",
        "cookie", "create-file-mode", "crlfile", "curves", "data", "data-ascii", "data-binary", "data-raw",
        "data-urlencode", "delegation", "dns-interface", "dns-ipv4-addr", "dns-ipv6-addr", "egd-file",
        "etag-compare", "expect100-timeout", "form", "form-string", "ftp-account", "ftp-alternative-to-user",
        "ftp-method", "ftp-port", "ftp-ssl-ccc-mode", "happy-eyeballs-timeout-ms", "haproxy-clientip", "header",
        "hostpubmd5", "hostpubsha256", "hsts", "interface", "json", "keepalive-time", "key", "key-type", "krb",
        "limit-rate", "local-port", "login-options", "mail-auth", "mail-from", "mail-rcpt", "max-filesize", "max-redirs",
        "max-time", "netrc-file", "noproxy", "oauth2-bearer", "parallel-max", "pass",
        "pinnedpubkey", "proto", "proto-default", "proto-redir", "pubkey", "quote", "random-file", "range", "rate",
        "referer", "request", "request-target", "retry", "retry-delay", "retry-max-time", "sasl-authzid", "service-name",
        "speed-limit", "speed-time", "telnet-option", "tftp-blksize", "time-cond", "tls-max", "tls13-ciphers",
        "tlsauthtype", "tlspassword", "tlsuser", "trace-config", "upload-file", "url-query", "user", "user-agent",
        "variable",
    ]
    /// Send the request through another host or socket, read options from a file, drop or override TLS trust, follow
    /// redirects, run several requests, or write headers/body/cookies/output to an unscrubbed file (`CRIT-08`, `RT-11`).
    static let shortRisky: Set<Character> = ["x", "K", "k", ":", "L", "o", "O", "J", "c", "D", "w"]
    static let longRisky: Set<String> = [
        "proxy", "preproxy", "config", "connect-to", "resolve", "insecure", "proxy-insecure", "location", "location-trusted",
        "cacert", "capath", "output", "output-dir", "remote-name", "remote-name-all", "remote-header-name",
        "cookie-jar", "etag-save", "dump-header", "write-out",
        "doh-url", "doh-insecure", "unix-socket", "abstract-unix-socket", "next", "dns-servers", "ipfs-gateway", "engine",
        "trace", "trace-ascii", "libcurl", "stderr",
    ]

    public static func targets(_ args: [String]) -> Verdict {
        var hosts: [String] = []
        var urls: [String] = []
        var i = 0, options = true
        while i < args.count {
            let a = args[i]
            i += 1
            if options, a == "--" { options = false; continue }
            if options, a.hasPrefix("--") {
                let name = String(a.dropFirst(2))
                if longRisky.contains(name) || name.hasPrefix("proxy") || name.hasPrefix("socks") || name.hasPrefix("expand-") {
                    return .ask("curl \(a)")
                }
                if name == "url" {
                    guard i < args.count else { return .ask("curl --url without a value") }
                    urls.append(args[i]); i += 1
                } else if longValue.contains(name) {
                    i += 1
                }
                continue
            }
            if options, a.hasPrefix("-"), a.count > 1 {
                var rest = Substring(a.dropFirst())
                while let c = rest.first {
                    rest = rest.dropFirst()
                    if shortRisky.contains(c) { return .ask("curl -\(c)") }
                    if shortValue.contains(c) {
                        if rest.isEmpty { i += 1 }
                        break
                    }
                }
                continue
            }
            urls.append(a)
        }
        guard !urls.isEmpty else { return .ask("curl with no URL") }
        for u in urls {
            guard let h = host(u) else { return .ask("curl URL \(u) cannot be read for sure") }
            hosts.append(h)
        }
        return .hosts(hosts)
    }

    /// The host of a URL as curl reads it: explicit HTTPS scheme only (any case). Plaintext HTTP, schemeless URLs,
    /// globs ({a,b}, [1-9]), percent signs, backslashes, user info (`@`), spaces and non-ASCII are refused (`CRIT-08`).
    static func host(_ raw: String) -> String? {
        guard !raw.isEmpty, raw.unicodeScalars.allSatisfy({ $0.isASCII && $0.value > 0x20 && $0.value < 0x7F }),
              !raw.contains(where: { "{}[]\\%@".contains($0) }) else { return nil }
        guard let r = raw.range(of: "://") else { return nil }
        let scheme = raw[..<r.lowerBound].lowercased()
        guard scheme == "https" else { return nil }
        let s = scheme + raw[r.lowerBound...]
        guard let c = URLComponents(string: s), let h = c.host, !h.isEmpty, c.user == nil, c.password == nil else { return nil }
        var host = h.lowercased()
        if host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty, host.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" }) else { return nil }
        return host
    }
}
