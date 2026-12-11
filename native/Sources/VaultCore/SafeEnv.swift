import Foundation

/// The environment a program gets with a key: the caller's, minus every variable that can steer the program to
/// another host or load code into it (a proxy, a CA bundle, *_BASE_URL, DYLD_*, NODE_OPTIONS...), with PATH reset.
/// The caller is the agent, so it controls that environment. Keys are added after this, by the broker.
/// Not covered: config files the caller can write (~/.config/gh, .npmrc, .curlrc); that is the egress proxy's job.
public enum SafeEnv {
    static let exact: Set<String> = [
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY", "SOCKS_PROXY", "GH_HOST", "GH_ENTERPRISE_TOKEN_HOST",
        "GITHUB_API_URL", "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED", "SSL_CERT_FILE",
        "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "CURL_HOME", "SSLKEYLOGFILE", "NETRC", "GIT_SSL_NO_VERIFY", "GIT_SSL_CAINFO",
        "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_EXEC_PATH", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "PERL5OPT", "PERL5LIB",
        "RUBYOPT", "RUBYLIB", "BASH_ENV", "ENV", "ZDOTDIR", "LD_PRELOAD", "LD_LIBRARY_PATH", "XDG_CONFIG_HOME",
    ]
    static let prefixes = ["DYLD_", "LD_", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_", "NPM_CONFIG_"]
    static let suffixes = ["_BASE_URL", "_API_URL", "_API_BASE", "_ENDPOINT", "_PROXY", "_CA_BUNDLE", "_CA_CERTS"]
    /// No rule may let these through: each one runs foreign code inside the program.
    public static let neverAllowed = ["DYLD_", "LD_", "NODE_OPTIONS"]
    public static let systemPath = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]

    public static func isSteering(_ name: String) -> Bool {
        let n = name.uppercased()
        return exact.contains(n) || prefixes.contains { n.hasPrefix($0) } || suffixes.contains { n.hasSuffix($0) }
    }

    public static func isAllowable(_ name: String) -> Bool {
        let n = name.uppercased()
        return !neverAllowed.contains { n == $0 || n.hasPrefix($0) }
    }

    /// H5: the whole environment for a program that gets a secret it must never share (bw gets the Bitwarden master
    /// password): only what it needs to run, plus `extra`. Nothing the caller chose: no NODE_*, DYLD_*, proxies.
    public static func minimal(_ env: [String: String], dirs: [String], extra: [String: String]) -> [String: String] {
        var out: [String: String] = [:]
        for k in ["HOME", "USER", "LANG", "TMPDIR"] { if let v = env[k] { out[k] = v } }
        var path: [String] = []
        for d in systemPath + dirs where !d.isEmpty && !path.contains(d) { path.append(d) }
        out["PATH"] = path.joined(separator: ":")
        for (k, v) in extra { out[k] = v }
        return out
    }

    /// `dirs`: where the program was found and where it really lives, so `#!/usr/bin/env node` and sibling tools
    /// still resolve. A user-writable one (/opt/homebrew/bin) can hold a fake sibling: the residual risk, stated.
    public static func clean(_ env: [String: String], dirs: [String], allow: [String] = []) -> (env: [String: String], stripped: [String]) {
        let allowed = Set(allow.map { $0.uppercased() }.filter(isAllowable))
        var out: [String: String] = [:]
        var stripped: [String] = []
        for (k, v) in env {
            if k == "PATH" { continue }
            if isSteering(k) && !allowed.contains(k.uppercased()) { stripped.append(k) } else { out[k] = v }
        }
        var path: [String] = []
        for d in systemPath + dirs where !d.isEmpty && !path.contains(d) { path.append(d) }
        out["PATH"] = path.joined(separator: ":")
        return (out, stripped.sorted())
    }

    /// What a listed program (ListedProgram.names) keeps of the caller's environment, besides LC_*: a denylist missed
    /// GIT_EDITOR, GIT_EXTERNAL_DIFF, GIT_PROXY_COMMAND and BROWSER, and each ran a program with the key (2026-10-29).
    static let listedKeep: Set<String> = ["HOME", "USER", "LOGNAME", "LANG", "TERM", "TMPDIR", "TZ", "NO_COLOR"]
    /// Per program, the variables its users set that run nothing and steer nothing.
    static let listedKeepFor: [String: Set<String>] = [
        "git": ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE"],
        "gh": ["GH_REPO"],
        "aws": ["AWS_REGION", "AWS_DEFAULT_REGION", "AWS_DEFAULT_OUTPUT"],
        "psql": ["PGDATABASE", "PGUSER", "PGAPPNAME", "PGCONNECT_TIMEOUT"],
        "mysql": [], "mariadb": [], "sqlite3": [],
    ]

    /// X4 (SPEC 7.8): every program that gets a key has its environment built, never filtered: the listed six with
    /// their names above, any other with the SPEC set alone, plus what the key's rule allows.
    public static func built(_ env: [String: String], name: String, dirs: [String], allow: [String] = []) -> (env: [String: String], dropped: [String]) {
        listed(env, name: name, dirs: dirs, allow: allow)
    }

    /// The environment of a listed program, built from the lists above, PATH reset, plus what the key's rule allows
    /// (`allow`, approved with Touch ID; never DYLD_*, LD_* or NODE_OPTIONS). `dropped`: the names left out.
    public static func listed(_ env: [String: String], name: String, dirs: [String], allow: [String] = []) -> (env: [String: String], dropped: [String]) {
        let keep = listedKeep.union(listedKeepFor[name] ?? []).union(allow.map { $0.uppercased() }.filter(isAllowable))
        var out: [String: String] = [:]
        var dropped: [String] = []
        for (k, v) in env where k != "PATH" {
            if keep.contains(k.uppercased()) || k.hasPrefix("LC_") { out[k] = v } else { dropped.append(k) }
        }
        var path: [String] = []
        for d in systemPath + dirs where !d.isEmpty && !path.contains(d) { path.append(d) }
        out["PATH"] = path.joined(separator: ":")
        return (out, dropped.sorted())
    }
}
