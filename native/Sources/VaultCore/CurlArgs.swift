import Foundation

/// H4: where a curl command line sends a request. A key bound to curl for some hosts goes out automatically only when
/// every URL in the command is on those hosts and nothing in it can send the request, or what it carries, elsewhere.
/// Anything this cannot read for sure asks. The broker also starts curl with `-q` first, so no .curlrc applies.
public enum CurlArgs {
    public enum Verdict: Equatable { case hosts([String]), ask(String) }

    /// Options that take a value (the next argument, or the rest of a short cluster), from `curl --help all` (8.7.1).
    /// An option missing here reads as a flag, so its value is checked as a URL and asks: the safe way to be wrong.
    static let shortValue: Set<Character> = ["E", "C", "b", "c", "d", "D", "F", "P", "H", "m", "o", "U", "Q", "r", "e", "X", "Y", "y", "t", "z", "T", "u", "A", "w"]
    static let longValue: Set<String> = [
        "alt-svc", "aws-sigv4", "cacert", "capath", "cert", "cert-type", "ciphers", "connect-timeout", "continue-at",
        "cookie", "cookie-jar", "create-file-mode", "crlfile", "curves", "data", "data-ascii", "data-binary", "data-raw",
        "data-urlencode", "delegation", "dns-interface", "dns-ipv4-addr", "dns-ipv6-addr", "dump-header", "egd-file",
        "etag-compare", "etag-save", "expect100-timeout", "form", "form-string", "ftp-account", "ftp-alternative-to-user",
        "ftp-method", "ftp-port", "ftp-ssl-ccc-mode", "happy-eyeballs-timeout-ms", "haproxy-clientip", "header",
        "hostpubmd5", "hostpubsha256", "hsts", "interface", "json", "keepalive-time", "key", "key-type", "krb",
        "limit-rate", "local-port", "login-options", "mail-auth", "mail-from", "mail-rcpt", "max-filesize", "max-redirs",
        "max-time", "netrc-file", "noproxy", "oauth2-bearer", "output", "output-dir", "parallel-max", "pass",
        "pinnedpubkey", "proto", "proto-default", "proto-redir", "pubkey", "quote", "random-file", "range", "rate",
        "referer", "request", "request-target", "retry", "retry-delay", "retry-max-time", "sasl-authzid", "service-name",
        "speed-limit", "speed-time", "telnet-option", "tftp-blksize", "time-cond", "tls-max", "tls13-ciphers",
        "tlsauthtype", "tlspassword", "tlsuser", "trace-config", "upload-file", "url-query", "user", "user-agent",
        "variable", "write-out",
    ]
    /// Send the request through another host or socket, read options from a file, drop the TLS check, run several
    /// requests, or write the request itself (headers and all) to a file.
    static let shortRisky: Set<Character> = ["x", "K", "k", ":"]
    static let longRisky: Set<String> = [
        "proxy", "preproxy", "config", "connect-to", "resolve", "insecure", "proxy-insecure", "location-trusted",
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

    /// The host of a URL as curl reads it: scheme in any case, none means http. Globs ({a,b}, [1-9]), percent signs,
    /// backslashes, user info (`@`), spaces and non-ASCII are refused rather than guessed at.
    static func host(_ raw: String) -> String? {
        guard !raw.isEmpty, raw.unicodeScalars.allSatisfy({ $0.isASCII && $0.value > 0x20 && $0.value < 0x7F }),
              !raw.contains(where: { "{}[]\\%@".contains($0) }) else { return nil }
        var s = raw
        if let r = s.range(of: "://") {
            let scheme = s[..<r.lowerBound].lowercased()
            guard scheme == "http" || scheme == "https" else { return nil }
            s = scheme + s[r.lowerBound...]
        } else {
            s = "http://" + s
        }
        guard let c = URLComponents(string: s), let h = c.host, !h.isEmpty, c.user == nil, c.password == nil else { return nil }
        var host = h.lowercased()
        if host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty, host.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" }) else { return nil }
        return host
    }
}
