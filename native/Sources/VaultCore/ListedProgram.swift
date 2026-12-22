import Darwin
import Foundation

/// Programs that get a key only for the subcommands its rule lists (Ivan's choice, 2026-10-29): each can run a shell
/// or another program from its arguments, its configuration or typed input, so "allowed" has to mean a named
/// subcommand, run once, with nothing that hands control elsewhere.
///
/// Arguments are read the way each program reads them (2026-10-29 escapes: an exact-match check passed `-c'\! cmd'`,
/// `--command=...` and `.sh`): short options in clusters with attached values, `--name=value`, long options
/// abbreviated as getopt_long allows, and anything not known refused.
public enum ListedProgram {
    public static let names: Set<String> = ["psql", "mysql", "mariadb", "sqlite3", "git", "gh", "aws"]

    /// The protocol review, 2026-10-29: a key bound to `mariadb`, `mysqldump` or `mariadb-dump` had no rules at all.
    /// Every MySQL and MariaDB client name is listed: `mariadb` gets mysql's rules, the other tools are refused.
    public static func isListed(_ name: String) -> Bool { names.contains(name) || mysqlFamily(name) }
    static func mysqlFamily(_ name: String) -> Bool { name.hasPrefix("mysql") || name.hasPrefix("mariadb") }

    /// A typical list entry, for the message that says how to add one.
    public static func example(_ name: String) -> String {
        ["git": "push", "gh": "api", "aws": "s3 ls", "psql": "-c", "mysql": "-e", "mariadb": "-e", "sqlite3": "app.db"][name] ?? "SUBCOMMAND"
    }

    /// Why this run is refused after its subcommand matched the list, or nil.
    public static func refusal(_ name: String, _ args: [String]) -> String? {
        // The programs read bytes; psql's arguments stay as given, since one can name a file, and its texts are made
        // flat where they are read.
        let flat = args.map(FlatText.of)
        switch name {
        case "git": return gitRefusal(flat)
        case "gh": return ghRefusal(flat)
        case "aws": return awsRefusal(flat)
        case "psql": return psqlRefusal(args)
        case "mysql", "mariadb": return mysqlRefusal(flat)
        case "sqlite3": return sqliteRefusal(flat)
        case let n where mysqlFamily(n): return "\(n): of the MySQL and MariaDB tools only mysql and mariadb run with a key, and only with -e SQL"
        default: return nil
        }
    }

    /// What a run reads from a file it was given, read once.
    public enum Pinned: Equatable { case none, pinned(args: [String], bytes: [UInt8]), refused(String) }

    /// RT-11 (3): psql opens its `-f` file again after the check, so the file could be swapped in between. The runner
    /// reads the file once, checks those bytes, and gives psql `-f -` with the same bytes on standard input.
    public static func pinnedInput(_ name: String, _ args: [String]) -> Pinned {
        guard name == "psql", case .options(let opts, _) = getopt(args, short: psqlShort, long: psqlLong, program: "psql") else { return .none }
        let files = opts.filter { $0.name == "file" }
        guard !files.isEmpty else { return .none }
        guard files.count == 1, let path = files[0].value, !isNonRegularPath(path),
              let data = readRegularFileBoundedData(path, maxBytes: 1 << 20) else {
            return .refused("psql -f: one readable regular file <= 1 MiB (stdin, /dev/fd and FIFOs are refused)")
        }
        if let why = psqlMeta(String(decoding: data, as: UTF8.self)) { return .refused("psql -f: \(why)") }
        // The same walk as getopt, rewriting the one file option to `-f -`.
        var out: [String] = []
        var i = 0
        while i < args.count {
            let a = args[i]
            if a == "--" { out += args[i...]; break }
            if a.hasPrefix("--") {
                let body = a.dropFirst(2)
                let given = String(body.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)[0])
                let full = psqlLong[given] != nil ? given : (psqlLong.keys.first { $0.hasPrefix(given) } ?? given)
                let inline = body.contains("=")
                if full == "file" {
                    out += ["-f", "-"]
                    if !inline { i += 1 }
                } else {
                    out.append(a)
                    if psqlLong[full] == true, !inline, i + 1 < args.count { out.append(args[i + 1]); i += 1 }
                }
            } else if a.hasPrefix("-"), a.count > 1 {
                var rest = Substring(a.dropFirst()), before = ""
                var done = false
                while let c = rest.first, !done {
                    rest = rest.dropFirst()
                    guard let (full, takes) = psqlShort[c] else { break }
                    if !takes { before.append(c); continue }
                    done = true
                    if full == "file" {
                        if !before.isEmpty { out.append("-" + before) }
                        out += ["-f", "-"]
                        if rest.isEmpty { i += 1 }
                    } else {
                        out.append(a)
                        if rest.isEmpty, i + 1 < args.count { out.append(args[i + 1]); i += 1 }
                    }
                }
                if !done { out.append(a) }
            } else {
                out.append(a)
            }
            i += 1
        }
        return .pinned(args: out, bytes: [UInt8](data))
    }

    // MARK: option parsing

    /// One option as the program reads it: its canonical long name and its value, if it takes one.
    struct Opt { let name: String; let value: String? }
    enum Parsed { case options([Opt], positional: [String]), refused(String) }

    /// getopt_long, as psql uses it: `-abc` is three flags, a value-taking short option takes the rest of its word or
    /// the next word, `--name=value` or `--name value`, a long name may be abbreviated when only one option starts so,
    /// and non-options may come anywhere (they are permuted). `--` ends the options. Unknown or ambiguous: refused.
    static func getopt(_ args: [String], short: [Character: (String, Bool)], long: [String: Bool], program: String) -> Parsed {
        var opts: [Opt] = [], positional: [String] = []
        var i = 0
        while i < args.count {
            let a = args[i]
            if a == "--" { positional += args[(i + 1)...]; break }
            if a.hasPrefix("--") {
                let body = a.dropFirst(2)
                let given = String(body.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)[0])
                let inline = body.contains("=") ? String(body.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)[1]) : nil
                let matches = long.keys.filter { $0 == given } + (long[given] == nil ? long.keys.filter { $0.hasPrefix(given) } : [])
                guard matches.count == 1, let full = matches.first, !given.isEmpty else {
                    return .refused("\(program) \(a.split(separator: "=").first ?? ""): an option it cannot be sure of")
                }
                if long[full] == true {
                    if let inline { opts.append(Opt(name: full, value: inline)) }
                    else { guard i + 1 < args.count else { return .refused("\(program) --\(full) needs a value") }; opts.append(Opt(name: full, value: args[i + 1])); i += 1 }
                } else {
                    guard inline == nil else { return .refused("\(program) --\(full) takes no value") }
                    opts.append(Opt(name: full, value: nil))
                }
            } else if a.hasPrefix("-"), a.count > 1 {
                var rest = Substring(a.dropFirst())
                while let c = rest.first {
                    rest = rest.dropFirst()
                    guard let (full, takes) = short[c] else { return .refused("\(program) -\(c): an option it cannot be sure of") }
                    if takes {
                        if !rest.isEmpty { opts.append(Opt(name: full, value: String(rest))) }
                        else { guard i + 1 < args.count else { return .refused("\(program) -\(c) needs a value") }; opts.append(Opt(name: full, value: args[i + 1])); i += 1 }
                        break
                    }
                    opts.append(Opt(name: full, value: nil))
                }
            } else {
                positional.append(a)
            }
            i += 1
        }
        return .options(opts, positional: positional)
    }

    // MARK: psql

    static let psqlShort: [Character: (String, Bool)] = [
        "c": ("command", true), "d": ("dbname", true), "f": ("file", true), "v": ("set", true), "F": ("field-separator", true),
        "h": ("host", true), "L": ("log-file", true), "o": ("output", true), "p": ("port", true), "P": ("pset", true),
        "R": ("record-separator", true), "T": ("table-attr", true), "U": ("username", true),
        "a": ("echo-all", false), "b": ("echo-errors", false), "e": ("echo-queries", false), "E": ("echo-hidden", false),
        "l": ("list", false), "n": ("no-readline", false), "q": ("quiet", false), "s": ("single-step", false),
        "S": ("single-line", false), "A": ("no-align", false), "H": ("html", false), "t": ("tuples-only", false),
        "x": ("expanded", false), "z": ("field-separator-zero", false), "0": ("record-separator-zero", false),
        "w": ("no-password", false), "W": ("password", false), "X": ("no-psqlrc", false), "1": ("single-transaction", false),
    ]
    static let psqlLong: [String: Bool] = {
        var m: [String: Bool] = ["variable": true, "csv": false]
        for (_, (n, v)) in psqlShort { m[n] = v }
        return m
    }()

    static func psqlRefusal(_ args: [String]) -> String? {
        guard let f = args.first, ["-c", "--command", "-f", "--file"].contains(f) else {
            return "psql runs only with -c SQL or -f FILE (never interactive); list it as 'psql -c'"
        }
        let opts: [Opt]
        switch getopt(args, short: psqlShort, long: psqlLong, program: "psql") {
        case .refused(let why): return why
        case .options(let o, let positional):
            opts = o
            if positional.contains(where: { !psqlLocalConninfo($0) }) {
                return "psql: a connection string can name another server; use -h, -p and a plain database name"
            }
        }
        // RT-11 (3): getopt keeps the last -h or -p, so a second one beats the host a listed command names; a
        // connection string or URI as the database names its own server.
        for n in ["host", "port", "file"] where opts.filter({ $0.name == n }).count > 1 {
            return "psql takes one --\(n) (a later one would replace the first)"
        }
        for o in opts {
            switch o.name {
            case "dbname":
                if let v = o.value, !psqlLocalConninfo(v) { return "psql: a connection string can name another server; use -h, -p and a plain database name" }
            case "command": if let why = psqlMeta(o.value ?? "") { return why }
            case "set", "variable": if let why = psqlMeta(o.value ?? "") { return why }
            case "file":
                guard let p = o.value, !isNonRegularPath(p),
                      let text = readRegularFileBounded(p, maxBytes: 1 << 20) else {
                    return "psql -f: the file must be a readable regular file <= 1 MiB (stdin, /dev/fd and FIFOs are refused)"
                }
                if let why = psqlMeta(text) { return why }
            case "output", "log-file":
                if (o.value ?? "").trimmingCharacters(in: .whitespaces).hasPrefix("|") { return "psql --\(o.name) |command runs a program" }
                return "psql --\(o.name) writes to a file the output scrub never sees; let psql print"
            case "single-step", "list": return "psql --\(o.name) waits for typed input or lists databases"
            default: break
            }
        }
        return nil
    }

    /// A database argument that is a plain name, or a `key=value` connection string whose every host is a socket
    /// directory (an absolute path) and that names no `hostaddr` or `service` (a service file can name any host). A URI
    /// is never local enough to check, so it is refused.
    static func psqlLocalConninfo(_ given: String) -> Bool {
        let v = FlatText.of(given)
        if v.contains("://") { return false }
        guard v.contains("=") else { return true }
        let pair = try! NSRegularExpression(pattern: #"([A-Za-z_]+)\s*=\s*('(?:[^'\\]|\\.)*'|\S*)"#)
        var hosts = 0
        for m in pair.matches(in: v, range: NSRange(v.startIndex..., in: v)) {
            guard let kr = Range(m.range(at: 1), in: v), let vr = Range(m.range(at: 2), in: v) else { return false }
            let key = v[kr].lowercased()
            var val = String(v[vr])
            if val.hasPrefix("'"), val.hasSuffix("'"), val.count >= 2 { val = String(val.dropFirst().dropLast()) }
            switch key {
            case "hostaddr", "service": return false
            case "host":
                hosts += 1
                if val.split(separator: ",", omittingEmptySubsequences: false).contains(where: { !$0.hasPrefix("/") }) { return false }
            default: break
            }
        }
        return hosts <= 1
    }

    static func isNonRegularPath(_ p: String) -> Bool {
        p == "-" || p == "/dev/stdin" || p.hasPrefix("/dev/fd/") || p.hasPrefix("/proc/self/fd/")
    }

    /// Reads up to `maxBytes` from a regular file without blocking on FIFOs/devices (`CRIT-08`).
    static func readRegularFileBounded(_ path: String, maxBytes: Int) -> String? {
        readRegularFileBoundedData(path, maxBytes: maxBytes).flatMap { String(data: $0, encoding: .utf8) }
    }

    static func readRegularFileBoundedData(_ path: String, maxBytes: Int) -> Data? {
        let fd = open(path, O_RDONLY | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= off_t(maxBytes) else { return nil }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 16384)
        while true {
            let n = read(fd, &buf, buf.count)
            if n < 0 { return nil }
            if n == 0 { break }
            out.append(buf, count: n)
            if out.count > maxBytes { return nil }
        }
        return out
    }

    /// psql meta-commands that run a shell or an editor, pipe output to one, change or read the environment, or read
    /// another file. Backquotes in a meta-command's arguments run a shell, so any backquote next to a backslash does.
    static func psqlMeta(_ given: String) -> String? {
        let sql = FlatText.of(given)
        if sql.range(of: #"\\(!|setenv\b|getenv\b|i\b|ir\b|include|include_relative|e\b|ef\b|ev\b|edit\b)"#, options: .regularExpression) != nil {
            return "psql \\!, \\e, \\setenv, \\getenv and \\i run a shell or an editor, reach the environment or read another file"
        }
        // \c (\connect) logs in to another server with the same password.
        if sql.range(of: #"\\(c|connect)\b"#, options: .regularExpression) != nil { return "psql \\c connects to another server with the key" }
        if sql.contains("\\"), sql.contains("`") { return "a backquote in a psql meta-command runs a shell" }
        if sql.range(of: #"\\[A-Za-z]+[^\n]*\|"#, options: .regularExpression) != nil { return "a psql meta-command that pipes to a program" }
        if sql.range(of: #"\\copy\b[^\n]*\bprogram\b"#, options: [.regularExpression, .caseInsensitive]) != nil { return "psql \\copy ... program runs a program" }
        return nil
    }

    // MARK: mysql

    /// mysql's option names: `_` and `-` alike, `--loose-` and `--enable-`/`--disable-`/`--skip-` around a name, and
    /// any unambiguous prefix of a name. These load code, run a program, read another config or another login.
    static let mysqlDenied = ["pager", "tee", "defaults-file", "defaults-extra-file", "defaults-group-suffix", "plugin-dir",
                              "default-auth", "login-path", "init-command", "load-data-local-dir", "local-infile", "system-command"]

    static func mysqlRefusal(_ args: [String]) -> String? {
        guard let f = args.first, ["-e", "--execute"].contains(f) else {
            return "mysql runs only with -e SQL (never interactive); list it as 'mysql -e'"
        }
        if args.contains(where: { $0.contains("\n") || $0.contains("\r") }) { return "mysql SQL with a line break is not run with a key (a client command can follow a comment line)" }
        var sql: [String] = []
        var hosts = 0, ports = 0
        var i = 0
        while i < args.count {
            let a = args[i]
            if a == "--" { break }
            if a.hasPrefix("--") {
                let rawOpt = String(a.dropFirst(2).split(separator: "=", maxSplits: 1)[0]).lowercased().replacingOccurrences(of: "_", with: "-")
                var n = rawOpt, off = false
                for p in ["loose-", "enable-", "disable-", "skip-", "maximum-"] where n.hasPrefix(p) {
                    n = String(n.dropFirst(p.count))
                    if p == "disable-" || p == "skip-" { off = true }
                }
                if n.isEmpty { return "mysql \(a): an option it cannot be sure of" }
                // RT-11 (3): every spelling mysql reads (loose-, abbreviated, _ for -) that turns TLS off or down.
                let inline = a.contains("=") ? String(a.split(separator: "=", maxSplits: 1)[1]).lowercased() : nil
                let falsy = ["0", "off", "false"]
                if n.hasPrefix("ssl"), off { return "mysql \(a) disables TLS protection" }
                if n == "ssl", let v = inline, falsy.contains(v) { return "mysql \(a) disables TLS protection" }
                if n.count >= 5, "ssl-verify-server-cert".hasPrefix(n), let v = inline, falsy.contains(v) { return "mysql \(a) disables TLS protection" }
                if n.count >= 5, "ssl-mode".hasPrefix(n) {
                    let val = (inline ?? (i + 1 < args.count ? args[i + 1].lowercased() : "")).replacingOccurrences(of: "-", with: "_")
                    if !["required", "verify_ca", "verify_identity"].contains(val) {
                        return "mysql --ssl-mode=\(val) does not require TLS"
                    }
                }
                if n.count >= 2, "host".hasPrefix(n) { hosts += 1 }
                if n.count >= 2, "port".hasPrefix(n) { ports += 1 }
                if mysqlDenied.contains(where: { $0.hasPrefix(n) || n.hasPrefix($0) }) || n.hasPrefix("plugin") || n.hasPrefix("defaults") {
                    return "mysql --\(n) can run or load another program, or read another configuration"
                }
                if "execute".hasPrefix(n) {
                    if a.contains("=") { sql.append(String(a.split(separator: "=", maxSplits: 1)[1])) }
                    else if i + 1 < args.count { sql.append(args[i + 1]); i += 1 }
                } else if !a.contains("="), ["user", "host", "port", "database", "socket", "password"].contains(where: { $0.hasPrefix(n) }), i + 1 < args.count, n != "password" {
                    i += 1
                }
            } else if a.hasPrefix("-"), a.count > 1 {
                // Short options: e, u, h, P, D, S take a value (the rest of the word or the next one); p and # only attached.
                var rest = Substring(a.dropFirst())
                while let c = rest.first {
                    rest = rest.dropFirst()
                    if "euhPDS".contains(c) {
                        if c == "h" { hosts += 1 }
                        if c == "P" { ports += 1 }
                        let v = rest.isEmpty ? (i + 1 < args.count ? args[i + 1] : "") : String(rest)
                        if rest.isEmpty { i += 1 }
                        if c == "e" { sql.append(v) }
                        break
                    }
                    if c == "p" || c == "#" { break }
                }
            }
            i += 1
        }
        if hosts > 1 || ports > 1 { return "mysql takes one --host and one --port (a later one would replace the first)" }
        // Anywhere, not only at a line start: mysql reads a client command after a comment (/* x */system), so a
        // backslash or a command word anywhere refuses the run.
        for s in sql where s.contains("\\") || s.range(of: #"\b(system|pager|nopager|edit|source|tee|notee|connect|delimiter)\b"#, options: [.regularExpression, .caseInsensitive]) != nil {
            return "mysql SQL with a backslash or a client command word (system, pager, edit, source, tee, connect, delimiter) is not run with a key"
        }
        return nil
    }

    // MARK: sqlite3

    static let sqliteFlags: Set<String> = ["bail", "batch", "column", "csv", "json", "line", "list", "markdown", "table", "box",
                                           "html", "header", "noheader", "readonly", "nofollow", "echo", "quote", "tabs", "ascii", "safe"]
    static let sqliteValued: Set<String> = ["separator", "newline", "nullvalue"]
    /// Dot commands sqlite3 accepts abbreviated (`.sh` is `.shell`): refused when the word starts any of these.
    static let sqliteDots = ["shell", "system", "once", "output", "import", "load", "read", "excel", "nonce", "log", "testctrl",
                             "dbconfig", "open", "cd", "backup", "save", "restore", "clone"]

    static func sqliteRefusal(_ args: [String]) -> String? {
        var positional: [String] = []
        var i = 0
        while i < args.count {
            let a = args[i]
            if a.hasPrefix("-"), a.count > 1 {
                let n = String(a.drop { $0 == "-" })
                if sqliteValued.contains(n) { i += 2; continue }
                guard sqliteFlags.contains(n) else { return "sqlite3 \(a) is not an option it runs with a key (-cmd, -init and -nonce run commands)" }
            } else { positional.append(a) }
            i += 1
        }
        guard positional.count >= 2 else { return "sqlite3 runs only with a database and SQL (never interactive)" }
        for text in positional.dropFirst() {
            for line in text.split(whereSeparator: { $0 == "\n" || $0 == "\r" || $0 == ";" }) {
                let t = line.trimmingCharacters(in: .whitespaces)
                guard t.hasPrefix(".") else { continue }
                let word = String(t.dropFirst().prefix { !$0.isWhitespace }).lowercased()
                if word.isEmpty || sqliteDots.contains(where: { $0.hasPrefix(word) }) {
                    return "sqlite3 .\(word): a dot command that runs a program or reaches outside the database (they abbreviate)"
                }
            }
            if text.range(of: #"\b(edit|load_extension|writefile|readfile|fts3_tokenizer)\s*\("#, options: [.regularExpression, .caseInsensitive]) != nil {
                return "sqlite3 edit(), load_extension(), readfile(), writefile() and fts3_tokenizer() run an editor, load code or reach a file"
            }
        }
        return nil
    }

    // MARK: git, gh, aws

    /// The only git commands that get a key: the network ones. Everything else can run a filter, a textconv or a merge
    /// driver that the repository's config and attributes name, and .git/info/attributes is read whatever
    /// GIT_ATTR_SOURCE says (Apple git 2.54, 2026-10-29). None of these needs a key.
    static let gitNetwork: Set<String> = ["push", "fetch", "ls-remote", "clone"]

    static func gitRefusal(_ args: [String]) -> String? {
        guard let sub = args.first, gitNetwork.contains(sub) else {
            return "git \(args.first ?? "") can run programs the repository's config names (filters, diff and merge drivers); with a key, git runs only push, fetch, ls-remote and clone"
        }
        for a in args {
            // git takes any unambiguous prefix of a long option (--upl is --upload-pack), so a prefix is refused too.
            if a.hasPrefix("--"), a.count > 2 {
                let given = String(a.dropFirst(2).split(separator: "=", maxSplits: 1).first ?? "")
                if ["config", "config-env", "exec-path", "template"].contains(where: { $0.hasPrefix(given) }) { return "git --\(given) can make git run another program" }
                if ["receive-pack", "upload-pack", "exec"].contains(where: { $0.hasPrefix(given) }) { return "git --\(given) runs a program named in its value" }
                // A submodule's URL and its checkout come from the cloned tree's .gitmodules, not from the caller.
                if sub == "clone", ["recurse-submodules", "recursive"].contains(where: { $0.hasPrefix(given) }) { return "git clone --\(given) clones and checks out what the repository's .gitmodules names" }
            }
            // -c sets config and clone's -u names the upload-pack program, also inside a cluster (-qc, -ccore.x=y, -qu).
            if a.count > 1, a.hasPrefix("-"), !a.hasPrefix("--"), a.dropFirst().contains(where: { $0 == "c" || (sub == "clone" && $0 == "u") }) {
                return "git \(sub) \(a.prefix(3)) sets config or names a program"
            }
            // A keyed git carries an HTTPS token: no ssh client runs with it (ssh reads ~/.ssh/config, whose
            // ProxyCommand runs a program). protocol.ssh.allow=never stops a remote name that points at ssh too.
            if isSSHRemote(a) { return "git with a key uses HTTPS remotes only: \(a.prefix(40)) would start ssh or another transport program" }
        }
        return nil
    }

    /// ssh://, git+ssh://, ssh+git://, ext:: and the scp form user@host:path. A refspec (main:main) has no @ first.
    static func isSSHRemote(_ a: String) -> Bool {
        let l = a.lowercased()
        if ["ssh://", "git+ssh://", "ssh+git://", "ext::", "fd::"].contains(where: { l.hasPrefix($0) }) { return true }
        guard !a.hasPrefix("-"), !a.contains("://"), let colon = a.firstIndex(of: ":") else { return false }
        let before = a[..<colon]
        return before.contains("@") && !before.contains("/")
    }

    static func ghRefusal(_ args: [String]) -> String? {
        // gh finds its command past options, skipping an unknown option and the word after it: `gh -h github.com auth
        // token` prints the token (Stand-in X2, 2026-11-21).
        if let f = args.first, f.hasPrefix("-") { return "gh \(f) before the command hides which command runs" }
        // gh repo clone, gh repo fork and gh gist clone hand what follows -- to git, where -c and --upload-pack run a
        // program. Any -- is refused (X2).
        if args.contains("--") { return "gh passes what follows -- to git (repo clone, repo fork, gist clone), which can run a program" }
        if let f = args.first, ["alias", "extension", "ext", "extensions"].contains(f) { return "gh \(f) runs whatever it is set to" }
        if let f = args.first, ["auth", "codespace", "cs"].contains(f) { return "gh \(f) prints the token or starts ssh" }
        for (idx, a) in args.enumerated() {
            if a == "--hostname" || a.hasPrefix("--hostname=") { return "gh --hostname sends the request, and a key, to another host" }
            // gh's jq reads the environment ($ENV, env), where the key is.
            // In any form: -q FILTER, -qFILTER, -iq FILTER, -iqFILTER (short clusters), --jq FILTER, --jq=FILTER.
            var candidates: [String] = [a]
            if a.hasPrefix("--jq=") {
                candidates.append(String(a.dropFirst(5)))
            } else if a == "--jq", idx + 1 < args.count {
                candidates.append(args[idx + 1])
            } else if a.hasPrefix("-"), !a.hasPrefix("--") {
                let body = a.dropFirst()
                if let qIdx = body.firstIndex(of: "q"), body[..<qIdx].allSatisfy({ $0.isASCII && $0.isLetter }) {
                    let tail = String(body[body.index(after: qIdx)...])
                    if !tail.isEmpty { candidates.append(tail) }
                    else if idx + 1 < args.count { candidates.append(args[idx + 1]) }
                }
            }
            if candidates.contains(where: { $0.range(of: #"\$ENV\b|\benv\b|\$__loc__"#, options: .regularExpression) != nil }) {
                return "gh --jq can read the environment, which holds the key"
            }
        }
        return nil
    }

    static func awsRefusal(_ args: [String]) -> String? {
        // Global options may come before the command (`aws --region r configure`), and the CLI takes the command's name
        // only whole and in this case (X2).
        if args.contains("configure") { return "aws configure reads and writes credentials, so it never gets a key" }
        // The aws CLI takes an unambiguous prefix of a long option (--p is --profile, --e is --endpoint-url), as argparse does.
        for a in args where a.hasPrefix("--") && a.count >= 3 {
            let given = String(a.dropFirst(2).split(separator: "=", maxSplits: 1).first ?? "").lowercased()
            guard !given.isEmpty else { continue }
            for o in ["profile", "endpoint-url", "ca-bundle", "no-verify-ssl"] where o.hasPrefix(given) {
                return "aws --\(o) picks other credentials, another endpoint or another trust"
            }
        }
        return nil
    }

    // MARK: environment and leading arguments

    /// Set after the caller's environment is reduced to SafeEnv.listed: no config file the agent can write gets to run
    /// something.
    public static func env(_ name: String) -> [String: String] {
        switch name {
        case "git":
            // GIT_CONFIG_COUNT entries win over every config file, the repository's included.
            // SPEC 7.8's fifteen, in its order (a local-path remote would start the receiving side, with its own hooks,
            // as a subprocess: protocol.file never; a repository config must not turn TLS checks off: http.sslVerify),
            // then Hushporter's own after them.
            let spec = [("core.hooksPath", "/dev/null"), ("core.sshCommand", "ssh"), ("core.pager", "cat"), ("core.askPass", ""),
                        ("core.fsmonitor", "false"), ("credential.helper", ""), ("diff.external", ""), ("protocol.ext.allow", "never"),
                        ("protocol.file.allow", "never"), ("sequence.editor", "true"), ("core.editor", "true"), ("gpg.program", "false"),
                        ("gpg.ssh.program", "false"), ("gpg.x509.program", "false"), ("http.sslVerify", "true")]
            let ours = [// git:// carries no credentials, and core.gitProxy runs a command for it (G9).
                        ("protocol.git.allow", "never"),
                        // A keyed git carries an HTTPS token, and ssh would read ~/.ssh/config (ProxyCommand).
                        ("protocol.ssh.allow", "never"),
                        // A clone's template could plant info/attributes naming a filter from ~/.gitconfig.
                        ("init.templateDir", "/var/empty"), ("gpg.ssh.defaultKeyCommand", "false"),
                        // ~/.gitconfig could name an attributes file whose filter a clone's checkout runs (G15).
                        ("core.attributesFile", "/dev/null"),
                        // CRIT-08 / RT-11: repo .git/config could set http.proxy, http.sslCAInfo, or unknown transports. The CA file is
                        // the root-owned system bundle: an empty value stops every HTTPS fetch ("error setting certificate verify
                        // locations", seen on the first 1.0.1 build).
                        ("http.proxy", ""), ("http.sslCAInfo", "/etc/ssl/cert.pem"),
                        ("protocol.allow", "never"), ("protocol.https.allow", "always")]
            let pairs = spec + ours
            var e = ["GIT_CONFIG_COUNT": String(pairs.count), "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                     // A clone checks out the remote's tree: its .gitattributes would pick a filter. The empty tree has none.
                     "GIT_ATTR_SOURCE": "4b825dc642cb6eb9a060e54bf8d69288fbee4904"]
            for (i, p) in pairs.enumerated() { e["GIT_CONFIG_KEY_\(i)"] = p.0; e["GIT_CONFIG_VALUE_\(i)"] = p.1 }
            return e
        case "psql": return ["PSQLRC": "/dev/null", "PAGER": "cat", "PSQL_PAGER": "cat", "PSQL_EDITOR": "/usr/bin/false"]
        case "mysql", "mariadb": return ["MYSQL_HISTFILE": "/dev/null", "PAGER": "cat"]
        case "gh":
            // No config.yml the agent wrote (browser, editor, pager, http_unix_socket), and gh's own git runs get git's.
            var e = env("git")
            for (k, v) in ["GH_PAGER": "cat", "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1", "GH_CONFIG_DIR": "/var/empty",
                           "GH_BROWSER": "/usr/bin/false", "GH_EDITOR": "/usr/bin/false"] { e[k] = v }
            return e
        case "aws":
            // No ~/.aws/config (a profile's credential_process), credentials file or ~/.aws/cli/alias the agent wrote.
            return ["AWS_PAGER": "", "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "HOME": "/var/empty"]
        default: return [:]
        }
    }

    /// Arguments placed before the caller's: sqlite3 reads ~/.sqliterc (which can hold .shell) and runs in safe mode,
    /// and mysql reads ~/.my.cnf (a pager, an init-command) unless told otherwise; --no-defaults must come first.
    public static func leadingArgs(_ name: String) -> [String] {
        switch name {
        case "sqlite3": ["-safe", "-init", "/dev/null"]
        case "mysql", "mariadb": ["--no-defaults"]
        default: []
        }
    }
}
