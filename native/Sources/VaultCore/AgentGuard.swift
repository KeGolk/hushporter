import Foundation

/// RT-13 (4d). The Claude Code mod (hooks/register.tsx) is the full guard; this is the same set of checks for the
/// agents that have a pre-tool hook of their own (Codex CLI, Cursor, Gemini CLI), run as
/// `/usr/local/libexec/hushporter/hushporter agents hook AGENT EVENT` with the agent's JSON on stdin. It refuses the
/// commands and file reads that would put a secret into the agent's context, and, where the agent lets a hook replace
/// a tool's output (Codex PostToolUse, Gemini AfterTool), hands back the output with every vault value scrubbed.
///
/// Not ported (docs/THREAT-MODEL.md, "Other agents"): glob, `cd` and session-folder resolution of the files a command
/// reaches, decoy credentials, the 0.4.52 helper version check, and Cursor output scrubbing (Cursor offers no
/// output rewrite). Messages and rules follow register.tsx; when one changes, change both.
public enum AgentGuard {
    public static let bin = "/usr/local/libexec/hushporter/hushporter"

    // MARK: rules (from hooks/register.tsx)

    static let screen = re(#"\bscreencapture(?:ui)?\b|\bshortcuts\s+run\b|Screenshot\.app"#, ci: true)
    static let leaks: [(NSRegularExpression, String)] = [
        (re(#"\bgit\s+credential(?:-\S+)?\s+(?:fill|get)\b"#), "prints a stored git password or token"),
        (re(#"\bsecurity\s+(?:find-(?:generic|internet)-password\b[^|;&]*\s-[wg]\b|dump-keychain\b[^|;&]*\s-d\b|export\b)"#), "prints keychain secrets"),
        (re(#"\becho\b[^|;&]*\|\s*sudo\s+(?:-\S+\s+)*-S\b"#), "pipes a password into sudo"),
        (re(#"\b(?:cat|head|tail|less|more|bat|grep|rg|ag|awk|sed|strings|xxd|hexdump|od|base64|cut|sort|nl|tac|jq|plutil|diff|cp|scp|rsync|curl)\b[^|;&]*(?:~|\$HOME|/Users/[^/\s]+)/\.secrets\b"#), "prints or copies a plain-text secrets file"),
        (re(#"\b(?:cat|head|tail|less|more|bat|grep|rg|ag|awk|sed|strings|xxd|hexdump|od|base64|cut|sort|nl|tac|cp|scp|rsync|curl|tar|zip|python\d*|node|perl|ruby|ln|dd|mv|tee|openssl)\b[^|;&]*\.ssh/(?!known_hosts(?:\.old)?\b|config\b|authorized_keys\b)[^\s;&|'"]+(?<!\.pub)(?=$|[\s;&|'"])"#), "prints or copies a private SSH key"),
        (re(#"(?:\$\(\s*<|<\s*)(?:[^\s|;&'"]*/)?\.ssh/(?!known_hosts(?:\.old)?\b|config\b|authorized_keys\b)[^\s|;&)'"]+(?<!\.pub)(?=$|[\s|;&)'"])"#), "prints or copies a private SSH key"),
        (re(#"(?<![\w.-])rclone\s[^|;&\n]*?(?<=\s)config(?=\s|$)(?!\s+(?:-\S+\s+)*(?:redacted|file|paths|providers|touch|userinfo|disconnect|delete|encryption|create|update|reconnect|unset)(?=\s|$))(?![^|;&\n]*\s(?:-h|--help)(?=\s|$))"#), "prints the rclone config with its cloud tokens (`rclone config redacted` shows it without them)"),
        (re(#"(?<![\w.-])rclone\s[^|;&\n]*?\sconfig/(?:dump|get)(?=\s|$)"#), "prints the rclone config with its cloud tokens (`rclone config redacted` shows it without them)"),
        (re(#"(?<![\w.-])rclone\s[^|;&\n]*?(?<=\s)reveal(?=\s|$)(?![^|;&\n]*\s(?:-h|--help)(?=\s|$))"#), "prints a password kept in the rclone config"),
        (re(#"(?<![\w.-])rclone\s[^|;&\n]*?(?<=\s)authorize(?=\s|$)(?![^|;&\n]*\s(?:-h|--help)(?=\s|$))"#), "prints a new cloud token for rclone"),
        (re(#"(?<![\w.-])rclone\s[^|;&\n]*?\s--dump(?:-bodies(?=\s|$)|[=\s]\s*\S*(?:auth|bodies|requests|responses|curl))"#), "prints rclone's HTTP traffic, cloud tokens included"),
    ]
    static let rcloneFile = re(#"(?:^|/)\.?rclone\.conf(?!ig)[^/]*$"#, ci: true)
    static let rcloneDir = re(#"(?:^|/)\.config/rclone(?:/|$)"#, ci: true)
    static let rcloneNamed = re(#"/\.?rclone\.conf(?!ig)|\.config/rclone(?![\w.-])"#, ci: true)
    static let secretsDir = re(#"\.secrets\b|(?:^|[\s/~'"=:])\.s[a-z?*\[\]{},]{0,8}[?*\[{]"#, ci: true)
    static let importCmd = re(#"^\s*/usr/local/libexec/hushporter/hushporter\s+import(?:\s+[^\s;&|<>$`()\\'"]+)+\s*$"#)
    static let sourceCmd = re(#"^\s*(?:source|\.)\s+[^\s;&|<>$`()\\'"*?\[{]+\s*&&\s*([^;&|<>`$()\\]+)$"#)
    static let dumps = re(#"\b(?:printenv|env|export|set|declare|typeset|echo|printf|cat|python\d*|node|perl|ruby|sh|bash|zsh)\b"#)
    static let clipboard = re(#"(?<!\bset\s)\bthe\s+clipboard\b(?!\s+to\b)|\bclipboard\s+info\b|\b(?:stringForType|dataForType|readObjectsForClasses|propertyListForType|pasteboardItems)"#, ci: true)
    static let clipboardTool = re(#"(?:read|get|paste)[_-]?clipboard|clipboard[_-]?(?:read|get|paste)"#, ci: true)
    static let importDir = re(#"Application(?:\\?\s|%20|\?|\*)Support/Hushporter/import(?:/|$|[\s'"*?])"#, ci: true)
    static let exportName = re(#"\.1pu[x?*\[{]|\.1p[?*\[{]|(?:^|[\s/'"])(?:chrome )?passwords[^/\s'"]*\.csv|(?:^|[\s/'"])passwords[*?]|bitwarden_export_|lastpass_export|proton[ _-]?pass|\.kdb[x?*\[{]|\.opvault\b|dashlane"#, ci: true)
    static let beforeProgram = re(#"^(?:[A-Za-z_][A-Za-z0-9_]*=.*|if|then|elif|else|while|until|do|!|\{)$"#, dotAll: true)
    static let interpreter = re(#"^(?:python\d*(?:\.\d+)*|node|perl|ruby|sh|bash|zsh|osascript|swift)$"#)
    static let inlineSSHKey = re(#"\.ssh/(?!known_hosts(?:\.old)?\b|config\b|authorized_keys\b)[^\s'"`\\]+(?<!\.pub)"#, ci: true)
    static let rcloneMeta: Set<String> = ["chmod", "chown", "ls", "stat", "test", "[", "[[", "mkdir"]
    static let sshOK: Set<String> = ["ssh", "scp", "sftp", "ssh-add", "ls", "stat", "chmod"]

    static func re(_ p: String, ci: Bool = false, dotAll: Bool = false) -> NSRegularExpression {
        var o: NSRegularExpression.Options = []
        if ci { o.insert(.caseInsensitive) }
        if dotAll { o.insert(.dotMatchesLineSeparators) }
        return try! NSRegularExpression(pattern: p, options: o)
    }
    static func has(_ r: NSRegularExpression, _ s: String) -> Bool { r.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil }
    static func count(_ r: NSRegularExpression, _ s: String) -> Int { r.numberOfMatches(in: s, range: NSRange(s.startIndex..., in: s)) }

    public static func isRcloneConf(_ p: String) -> Bool { has(rcloneFile, p) || has(rcloneDir, p) }
    public static func isSecretsPath(_ p: String) -> Bool {
        has(re(#"(?:^|/)\.secrets(?:/|$)"#, ci: true), p) || isRcloneConf(p)
    }
    public static func isSSHKey(_ path: String) -> Bool {
        var clean = path
        while clean.hasSuffix("/") { clean.removeLast() }
        return has(re(#"(?:^|/)\.ssh/.+$"#, ci: true), clean)
            && !has(re(#"(?:^|/)\.ssh/(?:known_hosts(?:\.old)?|config|authorized_keys)$"#, ci: true), clean)
            && !clean.lowercased().hasSuffix(".pub")
    }
    public static func exportNameIn(_ s: String) -> String? {
        if has(importDir, s) { return "is Hushporter's import folder, which holds password manager exports" }
        if has(exportName, s) { return "looks like a password manager export" }
        return nil
    }

    // MARK: shell words (quotes taken off, so `pb""paste` and `cat ~/.sec""rets/k` read as what they run)

    /// Simple commands of a shell line, each a list of words with quotes and backslashes taken off. Separators are
    /// ; & | newline ( ) and backquotes outside quotes.
    public static func segments(_ command: String) -> [[String]] {
        var segs: [[String]] = [], words: [String] = [], word = "", inWord = false
        var quote: Character? = nil
        var it = command.replacingOccurrences(of: "\\\n", with: "").makeIterator()
        func endWord() { if inWord { words.append(word) }; word = ""; inWord = false }
        func endSeg() { endWord(); if !words.isEmpty { segs.append(words) }; words = [] }
        while let c = it.next() {
            if let q = quote {
                if c == q { quote = nil }
                else if c == "\\" && q == "\"", let n = it.next() { word.append(n) }
                else { word.append(c) }
                continue
            }
            switch c {
            case "'", "\"": quote = c; inWord = true
            case "\\": if let n = it.next() { word.append(n); inWord = true }
            case " ", "\t": endWord()
            case ";", "&", "|", "\n", "(", ")", "`": endSeg()
            default: word.append(c); inWord = true
            }
        }
        endSeg()
        return segs
    }

    // MARK: checks

    public enum Verdict: Equatable, Sendable { case allow, deny(String) }

    /// A shell command an agent is about to run.
    public static func shell(_ given: String) -> Verdict {
        let command = FlatText.of(given)   // a shell reads bytes
        if let why = leakOf(command) {
            return .deny("hushporter: refused, this command \(why), which would put a secret in the transcript. Give the key to the program with `\(bin) run NAME -- program`, or ask the user.")
        }
        if !has(importCmd, command) {
            for seg in segments(command) {
                for w in seg {
                    let v = w.contains("=") && !w.hasPrefix("/") ? String(w[w.index(after: w.firstIndex(of: "=")!)...]) : w
                    if let exp = exportNameIn(v) ?? exportNameIn(w) {
                        return .deny("hushporter: refused, this command touches a password manager export (\(w): it \(exp)); reading it would put every password in it into the transcript. Import it instead: `\(bin) import FILE`.")
                    }
                }
            }
        }
        return .allow
    }

    static func leakOf(_ command: String) -> String? {
        let imports = has(importCmd, command)
        let src = sourceCmd.firstMatch(in: command, range: NSRange(command.startIndex..., in: command))
        let allowSource: Bool = {
            guard let m = src, let r = Range(m.range(at: 1), in: command) else { return false }
            return !has(dumps, String(command[r]))
        }()
        if has(secretsDir, command) && !imports && !allowSource { return "reaches a plain-text secrets file" }
        if reachesRcloneConf(command) { return "reaches the rclone config (cloud tokens in plain text; `rclone config redacted` shows it without them)" }
        let bare = command.replacingOccurrences(of: "\\\n", with: "")
        if has(re(#"\bpbpaste\b"#), bare) || has(clipboard, command) { return "reads the clipboard, where the user may have just copied a key" }
        if has(screen, command) { return "captures the screen, where the vault may be showing a value" }
        for (r, why) in leaks where has(r, bare) { return why }
        let dequoted = segments(command).map { $0.joined(separator: " ") }.joined(separator: " ; ")
        for (r, why) in leaks where has(r, dequoted) { return why }
        if has(re(#"\bsecurity\s+(?:(?:find|delete|add)-(?:generic|internet)-password|dump-keychain|export|import|set-generic-password-partition-list)\b"#), dequoted),
           has(re(#"hushporter|askpass-vault"#, ci: true), dequoted) { return "touches the vault directly" }
        for words in segments(command) {
            var p = 0
            while p < words.count, has(beforeProgram, words[p]) { p += 1 }
            func base(_ i: Int) -> String { i < words.count ? (words[i] as NSString).lastPathComponent : "" }
            if base(p) == "hushporter", p + 1 < words.count, words[p + 1] == "run", let d = words[(p + 2)...].firstIndex(of: "--") { p = d + 1 }
            let prog = base(p).lowercased()
            let rest = p + 1 < words.count ? Array(words[(p + 1)...]) : []
            if prog == "pbpaste" { return "reads the clipboard, where the user may have just copied a key" }
            if prog == "screencapture" || prog == "screencaptureui" || (prog == "shortcuts" && rest.first?.lowercased() == "run") {
                return "captures the screen, where the vault may be showing a value"
            }
            for w in words {
                let v = w.contains("=") && !w.hasPrefix("/") ? String(w[w.index(after: w.firstIndex(of: "=")!)...]) : w
                if !imports && !allowSource && has(re(#"(?:^|/)\.secrets(?:/|$)"#, ci: true), v) { return "reaches a plain-text secrets file" }
                if isSSHKey(v) && !sshOK.contains(prog) { return "prints or copies a private SSH key" }
                if has(interpreter, prog) && has(inlineSSHKey, w) { return "prints or copies a private SSH key" }
            }
        }
        return nil
    }

    /// Conservative port of reachesRcloneConf: every word naming the config must be the argument of a program that only
    /// checks its mode or presence, or rclone's own `--config`. Anything else, or a name the words do not account for,
    /// counts as reaching it.
    static func reachesRcloneConf(_ command: String) -> Bool {
        let flat = command.replacingOccurrences(of: "\\\n", with: "").replacingOccurrences(of: "'", with: "")
            .replacingOccurrences(of: "\"", with: "").replacingOccurrences(of: "\\", with: "")
        let all = count(rcloneNamed, flat)
        guard all > 0 else { return false }
        var allowed = 0
        for words in segments(command) {
            let names = words.map { count(rcloneNamed, $0) }
            guard names.contains(where: { $0 > 0 }) else { continue }
            var p = 0
            while p < words.count, has(beforeProgram, words[p]) { p += 1 }
            let prog = p < words.count ? (words[p] as NSString).lastPathComponent : ""
            for (i, w) in words.enumerated() where names[i] > 0 {
                let ok = i < p ? prog == "rclone" && w.hasPrefix("RCLONE_CONFIG=")
                    : rcloneMeta.contains(prog) || (prog == "rclone" && (w.hasPrefix("--config=") || (i > 0 && words[i - 1] == "--config")))
                if !ok { return true }
                allowed += names[i]
            }
        }
        return allowed < all
    }

    /// A file an agent is about to read, search, list or edit. `head` is the file's first 4 KB when the caller has it.
    public static func path(_ p: String, head: Data? = nil) -> Verdict {
        if isSSHKey(p) {
            return .deny("hushporter: refused, \(p) is a private SSH key and reading it would put it in the transcript. Sign through the guarded agent instead: `\(bin) ssh-agent`.")
        }
        if isRcloneConf(p) {
            return .deny("hushporter: refused, \(p) names the rclone config, which holds cloud tokens in plain text; reading it would put them in the transcript. `rclone config redacted` shows it with the secrets cut.")
        }
        if isSecretsPath(p) || has(secretsDir, p) {
            return .deny("hushporter: refused, \(p) holds plain-text secrets and reading it would put them in the transcript. Use `\(bin) run NAME -- program`, or ask the user to move it into the vault.")
        }
        if let why = exportNameIn(p) ?? head.flatMap(exportSignature) {
            return .deny("hushporter: refused, \(p) \(why); reading it would put every password in it into the transcript. Import it instead: `\(bin) import FILE`.")
        }
        return .allow
    }

    /// A tool by name: clipboard readers of any MCP server.
    public static func toolName(_ name: String) -> Verdict {
        has(clipboardTool, name)
            ? .deny("hushporter: refused, reading the clipboard could hand over a key the user just copied. Use keys by name with `\(bin) run NAME -- program`.")
            : .allow
    }

    /// The same signatures as register.tsx exportSignature, from a file's first 4 KB.
    public static func exportSignature(_ head: Data) -> String? {
        let b = [UInt8](head.prefix(4096))
        if b.starts(with: [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5]) { return "is a KeePass database" }
        let text = String(decoding: b, as: UTF8.self)
        if b.starts(with: [0x50, 0x4b, 0x03, 0x04]) {
            let latin = String(b.map { Character(Unicode.Scalar($0)) })
            return latin.range(of: #"export\.(?:data|attributes)"#, options: .regularExpression) != nil ? "is a 1Password export" : nil
        }
        var t = Substring(FlatText.of(text.hasPrefix("\u{FEFF}") ? String(text.unicodeScalars.dropFirst()) : text))
        t = t.drop(while: \.isWhitespace)
        if t.hasPrefix("{") && t.contains("\"items\"") { return "is a password manager export (JSON with items)" }
        let first = (t.split(maxSplits: 1, omittingEmptySubsequences: false, whereSeparator: { $0 == "\n" || $0 == "\r" }).first ?? "")
            .split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "\"")).trimmingCharacters(in: .whitespaces).lowercased() }
            .joined(separator: ",")
        let headers = ["title,url,username,password,notes,otpauth", "title,url,username,password,notes",
                       "name,url,username,password,note", "name,url,username,password",
                       "url,username,password,httprealm,formactionorigin,guid,timecreated,timelastused,timepasswordchanged",
                       "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp"]
        return headers.contains(first) ? "is a password manager export (CSV)" : nil
    }

    // MARK: agents

    public enum Agent: String, CaseIterable, Sendable {
        case codex, cursor, gemini
        public var name: String { switch self { case .codex: "Codex CLI"; case .cursor: "Cursor"; case .gemini: "Gemini CLI" } }
    }

    /// Every path-like string a tool's input names: values of keys that name a path or a glob, at any depth.
    static func paths(in input: Any?) -> [String] {
        var out: [String] = []
        func walk(_ v: Any?, _ key: String) {
            if let d = v as? [String: Any] { for (k, x) in d { walk(x, k) } }
            else if let a = v as? [Any] { for x in a { walk(x, key) } }
            else if let s = v as? String {
                let k = key.lowercased()
                if k.contains("path") || k == "pattern" || k == "file" || k == "files" || k == "dir" || k == "directory" || k == "include" { out.append(s) }
            }
        }
        walk(input, "")
        return out
    }

    /// The decision before a tool runs, for the payload an agent sends. `head` reads a file's first 4 KB.
    public static func before(_ agent: Agent, payload: [String: Any], head: (String) -> Data?) -> Verdict {
        switch agent {
        case .cursor:
            if let cmd = payload["command"] as? String, payload["tool_name"] == nil { return shellAndFiles(cmd, cwd: payload["cwd"] as? String, head: head) }
            if let p = payload["file_path"] as? String {
                let content = (payload["content"] as? String).map { Data($0.utf8) }
                return path(p, head: content ?? head(p))
            }
            if let tool = payload["tool_name"] as? String {
                if case .deny(let m) = toolName(tool) { return .deny(m) }
                let input = (payload["tool_input"] as? String).flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) }
                return pathsVerdict(paths(in: input), head: head)
            }
            return .allow
        case .codex, .gemini:
            let tool = payload["tool_name"] as? String ?? ""
            let input = payload["tool_input"]
            if case .deny(let m) = toolName(tool) { return .deny(m) }
            if ["Bash", "run_shell_command", "shell", "exec_command", "local_shell"].contains(tool) || (agent == .codex && tool == "apply_patch") {
                if tool == "apply_patch" { return .allow }
                let cmd = (input as? [String: Any])?["command"]
                let cwd = ((input as? [String: Any])?["dir_path"] as? String) ?? (payload["cwd"] as? String)
                if let s = cmd as? String { return shellAndFiles(s, cwd: cwd, head: head) }
                if let a = cmd as? [String] { return shellAndFiles(a.joined(separator: " "), cwd: cwd, head: head) }
                return .allow
            }
            return pathsVerdict(paths(in: input), head: head)
        }
    }

    /// A shell command, and the files its plain words name (relative to `cwd`) by their first 4 KB: an export under an
    /// innocent name is caught as the mod catches it. Globs, `cd` and variables are not resolved (see the type's note).
    static func shellAndFiles(_ command: String, cwd: String?, head: (String) -> Data?) -> Verdict {
        if case .deny(let m) = shell(command) { return .deny(m) }
        let home = NSHomeDirectory()
        for seg in segments(command) {
            for w in seg.dropFirst() where !w.hasPrefix("-") && !w.isEmpty && w.rangeOfCharacter(from: CharacterSet(charactersIn: "*?[{$")) == nil {
                var p = w.hasPrefix("~/") ? home + w.dropFirst() : w
                if !p.hasPrefix("/") { guard let cwd else { continue }; p = (cwd as NSString).appendingPathComponent(p) }
                if let h = head(p), let why = exportSignature(h) {
                    return .deny("hushporter: refused, this command touches a password manager export (\(w) \(why)); reading it would put every password in it into the transcript. Import it instead: `\(bin) import FILE`.")
                }
            }
        }
        return .allow
    }

    static func pathsVerdict(_ ps: [String], head: (String) -> Data?) -> Verdict {
        for p in ps { if case .deny(let m) = path(p, head: head(p)) { return .deny(m) } }
        return .allow
    }

    /// The stdout an agent's pre-tool hook prints for a verdict (nil: print nothing).
    public static func beforeOutput(_ agent: Agent, _ v: Verdict) -> Data? {
        let obj: [String: Any]?
        switch (agent, v) {
        case (.codex, .allow): obj = nil
        case (.codex, .deny(let m)):
            obj = ["hookSpecificOutput": ["hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": m]]
        case (.cursor, .allow): obj = ["permission": "allow"]
        case (.cursor, .deny(let m)): obj = ["permission": "deny", "user_message": m, "agent_message": m]
        case (.gemini, .allow): obj = ["decision": "allow"]
        case (.gemini, .deny(let m)): obj = ["decision": "deny", "reason": m]
        }
        return obj.flatMap { try? JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys, .withoutEscapingSlashes]) }
    }

    /// The text of a tool's output in an after-tool payload, for scrubbing.
    public static func outputText(_ agent: Agent, payload: [String: Any]) -> String? {
        func flat(_ v: Any?) -> String? {
            if let s = v as? String { return s }
            guard let v, JSONSerialization.isValidJSONObject(v), let d = try? JSONSerialization.data(withJSONObject: v, options: [.sortedKeys, .withoutEscapingSlashes]) else { return nil }
            return String(decoding: d, as: UTF8.self)
        }
        switch agent {
        case .codex: return flat(payload["tool_response"] ?? payload["tool_output"] ?? payload["output"])
        case .gemini:
            if let r = payload["tool_response"] as? [String: Any] { return flat(r["llmContent"]) ?? flat(r) }
            return flat(payload["tool_response"])
        case .cursor: return nil
        }
    }

    /// The stdout an after-tool hook prints when the output held a vault value: the scrubbed text replaces it.
    public static func afterOutput(_ agent: Agent, scrubbed: String) -> Data? {
        let note = "hushporter: this tool's output held a key; it is shown here with each one replaced by its [secret NAME] mark.\n"
        let obj: [String: Any]
        switch agent {
        case .codex: obj = ["decision": "block", "reason": note + scrubbed]
        case .gemini: obj = ["decision": "deny", "reason": note + scrubbed]
        case .cursor: return nil
        }
        return try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes])
    }
}

/// Where each agent keeps its hooks, and the entries `hushporter agents connect` adds and `--undo` takes out. An entry
/// is ours when its command starts with `<bin> agents hook `; nothing else in the file is touched, and the file as it
/// was is kept next to it as `.hushporter-backup` before the first change.
public enum AgentHooks {
    public static func command(_ a: AgentGuard.Agent, _ event: String) -> String { "\(AgentGuard.bin) agents hook \(a.rawValue) \(event)" }
    static let ours = "\(AgentGuard.bin) agents hook "

    /// The agent's folder (present when it is installed) and its hooks file.
    public static func location(_ a: AgentGuard.Agent, home: URL) -> (dir: URL, file: URL) {
        switch a {
        case .codex: let d = home.appendingPathComponent(".codex"); return (d, d.appendingPathComponent("hooks.json"))
        case .cursor: let d = home.appendingPathComponent(".cursor"); return (d, d.appendingPathComponent("hooks.json"))
        case .gemini: let d = home.appendingPathComponent(".gemini"); return (d, d.appendingPathComponent("settings.json"))
        }
    }

    public enum State: Equatable, Sendable { case notInstalled, guarded, unguarded, unreadable }

    public static func state(_ a: AgentGuard.Agent, home: URL) -> State {
        let (dir, file) = location(a, home: home)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dir.path, isDirectory: &isDir), isDir.boolValue else { return .notInstalled }
        guard let d = try? Data(contentsOf: file) else { return .unguarded }
        guard let obj = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] else { return .unreadable }
        let wanted = events(a)
        let hooks = obj["hooks"] as? [String: Any] ?? [:]
        return wanted.allSatisfy { ev in hasOurs(hooks[ev.name], a) } ? .guarded : .unguarded
    }

    struct Event { let name: String; let arg: String }
    static func events(_ a: AgentGuard.Agent) -> [Event] {
        switch a {
        case .codex: [Event(name: "PreToolUse", arg: "pre"), Event(name: "PostToolUse", arg: "post")]
        case .cursor: [Event(name: "beforeShellExecution", arg: "pre"), Event(name: "beforeReadFile", arg: "pre"), Event(name: "beforeMCPExecution", arg: "pre")]
        case .gemini: [Event(name: "BeforeTool", arg: "pre"), Event(name: "AfterTool", arg: "post")]
        }
    }

    static func entry(_ a: AgentGuard.Agent, _ ev: Event) -> [String: Any] {
        let cmd = command(a, ev.arg)
        switch a {
        case .codex: return ["hooks": [["type": "command", "command": cmd, "timeout": 30, "statusMessage": "Hushporter check"]]]
        case .cursor: return ["command": cmd, "failClosed": true]
        case .gemini: return ["matcher": "*", "hooks": [["type": "command", "command": cmd, "name": "hushporter", "timeout": 30000]]]
        }
    }

    static func isOurs(_ v: Any) -> Bool {
        if let d = v as? [String: Any] {
            if let c = d["command"] as? String, c.hasPrefix(ours) { return true }
            if let hs = d["hooks"] as? [Any] { return hs.contains(where: isOurs) }
        }
        return false
    }
    static func hasOurs(_ list: Any?, _ a: AgentGuard.Agent) -> Bool { (list as? [Any])?.contains(where: isOurs) ?? false }

    public enum Change: Equatable, Sendable { case changed, unchanged, notInstalled, byHand(String) }

    /// Add our entries. A file that is not plain JSON (Gemini allows comments) is left alone: the snippet says what to add.
    public static func add(_ a: AgentGuard.Agent, home: URL) throws -> Change {
        let (dir, file) = location(a, home: home)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dir.path, isDirectory: &isDir), isDir.boolValue else { return .notInstalled }
        let existing = try? Data(contentsOf: file)
        var obj: [String: Any] = [:]
        if let existing, !existing.isEmpty {
            guard let o = (try? JSONSerialization.jsonObject(with: existing)) as? [String: Any] else { return .byHand(snippet(a)) }
            obj = o
        }
        var hooks = obj["hooks"] as? [String: Any] ?? [:]
        var changed = false
        for ev in events(a) where !hasOurs(hooks[ev.name], a) {
            hooks[ev.name] = (hooks[ev.name] as? [Any] ?? []) + [entry(a, ev)]
            changed = true
        }
        guard changed else { return .unchanged }
        obj["hooks"] = hooks
        if a == .cursor, obj["version"] == nil { obj["version"] = 1 }
        try write(obj, to: file, backup: existing)
        return .changed
    }

    /// Take out only our entries; empty event lists go too.
    public static func remove(_ a: AgentGuard.Agent, home: URL) throws -> Change {
        let (_, file) = location(a, home: home)
        guard let existing = try? Data(contentsOf: file) else { return .unchanged }
        guard var obj = (try? JSONSerialization.jsonObject(with: existing)) as? [String: Any] else { return .byHand(snippet(a)) }
        guard var hooks = obj["hooks"] as? [String: Any] else { return .unchanged }
        var changed = false
        for (k, v) in hooks {
            guard let list = v as? [Any], list.contains(where: isOurs) else { continue }
            let kept = list.filter { !isOurs($0) }
            hooks[k] = kept.isEmpty ? nil : kept
            changed = true
        }
        guard changed else { return .unchanged }
        obj["hooks"] = hooks.isEmpty ? nil : hooks
        // A file Hushporter made (no backup of an earlier one) that holds nothing else now goes.
        let bak = file.appendingPathExtension("hushporter-backup")
        if obj.keys.allSatisfy({ $0 == "version" }), !FileManager.default.fileExists(atPath: bak.path) {
            try FileManager.default.removeItem(at: file)
            return .changed
        }
        try write(obj, to: file, backup: existing)
        return .changed
    }

    public static func snippet(_ a: AgentGuard.Agent) -> String {
        var hooks: [String: Any] = [:]
        for ev in events(a) { hooks[ev.name] = [entry(a, ev)] }
        var obj: [String: Any] = ["hooks": hooks]
        if a == .cursor { obj["version"] = 1 }
        let d = (try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])) ?? Data()
        return String(decoding: d, as: UTF8.self)
    }

    static func write(_ obj: [String: Any], to file: URL, backup: Data?) throws {
        let fm = FileManager.default
        let bak = file.appendingPathExtension("hushporter-backup")
        if let backup, !fm.fileExists(atPath: bak.path) { try backup.write(to: bak, options: .atomic) }
        let d = try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        try d.write(to: file, options: .atomic)
    }
}
