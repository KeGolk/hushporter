import Foundation

/// Built-in and user-extensible open-source ecosystem integrations: secret managers, env tools, API clients, 2FA, and AI agents.
public enum EcosystemIntegrations {
    public struct Connector: Codable, Equatable, Sendable {
        public var id: String
        public var name: String
        public var category: String
        public var license: String
        public var upstream: String
        public var summary: String
        public var supportsMCP: Bool
        public var importable: Bool
        public var wireable: Bool
        public var pluginPath: String?

        enum CodingKeys: String, CodingKey {
            case id, name, category, license, upstream, summary
            case supportsMCP = "supports_mcp"
            case importable, wireable
            case pluginPath = "plugin_path"
        }

        public init(
            id: String, name: String, category: String, license: String, upstream: String,
            summary: String, supportsMCP: Bool = false, importable: Bool = false, wireable: Bool = false, pluginPath: String? = nil
        ) {
            self.id = id; self.name = name; self.category = category; self.license = license; self.upstream = upstream
            self.summary = summary; self.supportsMCP = supportsMCP; self.importable = importable; self.wireable = wireable; self.pluginPath = pluginPath
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id)
            name = try c.decode(String.self, forKey: .name)
            category = (try? c.decodeIfPresent(String.self, forKey: .category)) ?? "agent-host"
            license = (try? c.decodeIfPresent(String.self, forKey: .license)) ?? "MIT"
            upstream = (try? c.decodeIfPresent(String.self, forKey: .upstream)) ?? ""
            summary = (try? c.decodeIfPresent(String.self, forKey: .summary)) ?? ""
            supportsMCP = (try? c.decodeIfPresent(Bool.self, forKey: .supportsMCP)) ?? false
            importable = (try? c.decodeIfPresent(Bool.self, forKey: .importable)) ?? false
            wireable = (try? c.decodeIfPresent(Bool.self, forKey: .wireable)) ?? false
            pluginPath = try? c.decodeIfPresent(String.self, forKey: .pluginPath)
        }
    }

    public struct ImportedRecord: Codable, Equatable, Sendable {
        public var name: String
        public var kind: String
        public var hostHint: String?
        public var value: Data
        public init(name: String, kind: String, hostHint: String? = nil, value: Data) {
            self.name = name; self.kind = kind; self.hostHint = hostHint; self.value = value
        }
    }

    public static let builtin: [Connector] = [
        Connector(id: "sops", name: "Mozilla SOPS", category: "secret-manager", license: "MPL-2.0", upstream: "https://github.com/getsops/sops", summary: "Import SOPS JSON/dotenv secrets and replace keys with Stand-in refs.", importable: true),
        Connector(id: "age", name: "age encryption", category: "secret-manager", license: "BSD-3-Clause", upstream: "https://github.com/FiloSottile/age", summary: "Encrypt and unwrap local secret backups with age-style armored recipients.", importable: true),
        Connector(id: "pass", name: "pass (password-store)", category: "secret-manager", license: "GPL-2.0", upstream: "https://www.passwordstore.org", summary: "Import POSIX pass entries and bind per-host Stand-in rules.", importable: true),
        Connector(id: "gopass", name: "gopass", category: "secret-manager", license: "MIT", upstream: "https://github.com/gopasspw/gopass", summary: "Import gopass secret trees and map API tokens to host policies.", importable: true),
        Connector(id: "dotenvx", name: "dotenvx", category: "secret-manager", license: "BSD-3-Clause", upstream: "https://github.com/dotenvx/dotenvx", summary: "Convert .env files to zero-secret .env.standin templates and import values.", importable: true, wireable: true),
        Connector(id: "direnv", name: "direnv", category: "secret-manager", license: "MIT", upstream: "https://github.com/direnv/direnv", summary: "Generate .envrc exporting HUSHPORTER_GATE and [secret NAME] placeholders.", wireable: true),
        Connector(id: "openbao", name: "OpenBao / Vault KV", category: "secret-manager", license: "MPL-2.0", upstream: "https://github.com/openbao/openbao", summary: "Import OpenBao / HashiCorp Vault kv-get JSON exports directly into Hushporter.", importable: true),
        Connector(id: "infisical", name: "Infisical CLI", category: "secret-manager", license: "MIT-Expat", upstream: "https://github.com/Infisical/infisical", summary: "Import Infisical JSON secret exports with zero disk secret residue.", importable: true),
        Connector(id: "keepassxc", name: "KeePassXC", category: "secret-manager", license: "GPL-2.0/3.0", upstream: "https://github.com/keepassxreboot/keepassxc", summary: "Import KeePassXC XML/CSV exports with full folder metadata.", importable: true),
        Connector(id: "vaultwarden", name: "Bitwarden / Vaultwarden", category: "secret-manager", license: "AGPL-3.0 / GPL-3.0", upstream: "https://github.com/dani-garcia/vaultwarden", summary: "Import bws / Bitwarden / Vaultwarden JSON and CSV vaults.", importable: true),
        Connector(id: "k8s-secret", name: "Kubernetes Secret", category: "secret-manager", license: "Apache-2.0", upstream: "https://kubernetes.io", summary: "Import Kubernetes Secret JSON manifests (base64 data fields decoded into vault).", importable: true),
        Connector(id: "aegis", name: "Aegis Authenticator", category: "authenticator", license: "GPL-3.0", upstream: "https://github.com/beemdevelopment/Aegis", summary: "Import TOTP seeds from Aegis JSON vault exports.", importable: true),
        Connector(id: "twofas", name: "2FAS", category: "authenticator", license: "GPL-3.0", upstream: "https://github.com/twofas", summary: "Import TOTP tokens from 2FAS JSON export bundles.", importable: true),
        Connector(id: "bruno", name: "Bruno API Client", category: "api-tool", license: "MIT", upstream: "https://github.com/usebruno/bruno", summary: "Import Bruno JSON environments and wire Stand-in base URLs.", importable: true, wireable: true),
        Connector(id: "insomnia", name: "Insomnia", category: "api-tool", license: "Apache-2.0", upstream: "https://github.com/Kong/insomnia", summary: "Import Insomnia v4 environment exports into bounded host keys.", importable: true),
        Connector(id: "hoppscotch", name: "Hoppscotch", category: "api-tool", license: "MIT", upstream: "https://github.com/hoppscotch/hoppscotch", summary: "Generate zero-secret Hoppscotch environment JSON using [secret NAME] tokens.", wireable: true),
        Connector(id: "hurl", name: "Hurl", category: "api-tool", license: "Apache-2.0", upstream: "https://github.com/Orange-OpenSource/hurl", summary: "Wire Hurl variable files pointing HTTP runs through Hushporter gate.", wireable: true),
        Connector(id: "opencode", name: "OpenCode", category: "agent-host", license: "MIT", upstream: "https://github.com/sst/opencode", summary: "Generate opencode.json MCP + Stand-in provider routing with zero plaintext keys.", supportsMCP: true, wireable: true),
        Connector(id: "goose", name: "Block Goose", category: "agent-host", license: "Apache-2.0", upstream: "https://github.com/block/goose", summary: "Generate Goose MCP extension entry using hushporter mcp stdio bridge.", supportsMCP: true, wireable: true),
        Connector(id: "cline", name: "Cline / Roo Code", category: "agent-host", license: "Apache-2.0", upstream: "https://github.com/cline/cline", summary: "Generate cline_mcp_settings.json entry wired to Hushporter MCP.", supportsMCP: true, wireable: true),
        Connector(id: "litellm", name: "LiteLLM Proxy", category: "agent-host", license: "MIT", upstream: "https://github.com/BerriAI/litellm", summary: "Generate litellm_config.yaml routing api_base through Hushporter Swap Point.", wireable: true),
        Connector(id: "executor", name: "Executor (@executor-js)", category: "agent-host", license: "MIT", upstream: "https://github.com/RhysSullivan/executor", summary: "Wire @hushporter/executor-plugin with zero-secret gateBase URLs.", supportsMCP: true, wireable: true),
    ]

    public static func defaultPluginDirectory() -> URL {
        let base = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".config/hushporter/plugins")
        return base
    }

    public static func discoverPlugins(in dir: URL = defaultPluginDirectory()) -> [Connector] {
        var out = builtin
        guard let entries = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else {
            return out.sorted { $0.id < $1.id }
        }
        let dec = JSONDecoder()
        for url in entries where url.pathExtension == "json" {
            guard let data = try? Data(contentsOf: url),
                  var c = try? dec.decode(Connector.self, from: data),
                  !c.id.isEmpty, !c.name.isEmpty else { continue }
            c.pluginPath = url.path
            out.append(c)
        }
        return out.sorted { $0.id < $1.id }
    }

    public static func sanitizeKeyName(_ raw: String) -> String {
        var s = ""
        for ch in raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() {
            if (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9") || ch == "_" {
                s.append(ch)
            } else if ch == "-" || ch == "." || ch == " " || ch == "/" {
                s.append("_")
            }
        }
        s = s.trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        guard !s.isEmpty else { return "" }
        if let first = s.first, first >= "0", first <= "9" { s = "KEY_" + s }
        return String(s.prefix(64))
    }

    public static func envStandinTemplate(_ raw: Data) -> String {
        let text = String(decoding: raw, as: UTF8.self).replacingOccurrences(of: "\r\n", with: "\n")
        var out: [String] = []
        for ln in text.components(separatedBy: "\n") {
            var trim = ln.trimmingCharacters(in: .whitespaces)
            if trim.isEmpty || trim.hasPrefix("#") {
                out.append(ln)
                continue
            }
            if trim.hasPrefix("export ") { trim = String(trim.dropFirst(7)) }
            guard let eq = trim.firstIndex(of: "=") else { continue }
            let name = sanitizeKeyName(String(trim[..<eq]))
            if !name.isEmpty { out.append("\(name)=[secret \(name)]") }
        }
        return out.joined(separator: "\n") + "\n"
    }

    public static func wireConfig(toolID: String, port: Int = 8899, keys: [String] = ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GITHUB_TOKEN"], handles: [String: String] = [:]) -> (filename: String, content: String)? {
        let p = port > 0 ? port : 8899
        let gateURL = "http://127.0.0.1:\(p)"
        let cleanKeys = keys.map(sanitizeKeyName).filter { !$0.isEmpty }
        let handleFor = { (k: String) -> String in
            handles[k] ?? "<STI_HANDLE_\(k)_FROM_\(gateURL)/.well-known/stand-in>"
        }
        switch toolID.lowercased() {
        case "direnv":
            let lines = [
                "# Fetch live sti1_ handles from \(gateURL)/.well-known/stand-in (or run `hushporter env`)",
                "export HUSHPORTER_GATE=\"\(gateURL)\""
            ] + cleanKeys.map { "export \($0)=\"\(handleFor($0))\"" }
            return (".envrc", lines.joined(separator: "\n") + "\n")
        case "opencode", "cline", "goose", "executor":
            let obj: [String: Any] = [
                "mcpServers": [
                    "hushporter": [
                        "command": "hushporter",
                        "args": ["mcp", "--gate", gateURL],
                        "env": [String: String]()
                    ]
                ]
            ]
            guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) else { return nil }
            let name = toolID == "opencode" ? "opencode.json" : toolID == "cline" ? "cline_mcp_settings.json" : "mcp-hushporter.json"
            return (name, String(decoding: data, as: UTF8.self) + "\n")
        case "litellm":
            let yaml = """
            # Fetch live sti1_ handles from \(gateURL)/.well-known/stand-in
            model_list:
              - model_name: openai-gpt
                litellm_params:
                  model: openai/gpt-4o
                  api_base: \(gateURL)/api.openai.com/v1
                  api_key: "\(handleFor("OPENAI_API_KEY"))"
              - model_name: anthropic-claude
                litellm_params:
                  model: anthropic/claude-sonnet
                  api_base: \(gateURL)/api.anthropic.com
                  api_key: "\(handleFor("ANTHROPIC_API_KEY"))"
            """
            return ("litellm_config.yaml", yaml + "\n")
        case "hoppscotch":
            let vals = [["key": "HUSHPORTER_GATE", "value": gateURL]] + cleanKeys.map { ["key": $0, "value": handleFor($0)] }
            let obj: [String: Any] = ["name": "Hushporter Stand-in", "values": vals]
            guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) else { return nil }
            return ("hoppscotch-env.json", String(decoding: data, as: UTF8.self) + "\n")
        case "hurl":
            let lines = ["# Fetch live sti1_ handles from \(gateURL)/.well-known/stand-in", "HUSHPORTER_GATE=\(gateURL)"] + cleanKeys.map { "\($0)=\(handleFor($0))" }
            return ("hushporter.vars", lines.joined(separator: "\n") + "\n")
        case "dotenvx":
            let lines = ["# Fetch live sti1_ handles from \(gateURL)/.well-known/stand-in", "HUSHPORTER_GATE=\(gateURL)"] + cleanKeys.map { "\($0)=\(handleFor($0))" }
            return (".env.standin", lines.joined(separator: "\n") + "\n")
        default:
            return nil
        }
    }

    /// RT-07: the formats `integrations import` reads. Anything else is refused before a helper starts.
    public static let importFormats: Set<String> = ["dotenv", "openbao-kv", "vault-kv-json", "sops-json", "infisical-json", "bws-json",
                                                    "bruno-env", "insomnia-v4", "k8s-secret", "aegis-json", "twofas-json"]
    /// RT-07 test seam: how many times `parseImport` ran on the calling thread. The vault process must keep it at 0:
    /// untrusted files are parsed only inside the sandboxed `hushporter-import-helper`. Per thread, so tests that call
    /// `parseImport` directly on other threads do not disturb the count.
    public static var inProcessParses: Int { (Thread.current.threadDictionary[parseKey] as? Int) ?? 0 }
    private static let parseKey = "hushporter.integrations.inProcessParses"
    private static func bumpParses() { Thread.current.threadDictionary[parseKey] = inProcessParses + 1 }
    public static let maxImportBytes = 16 * 1024 * 1024

    /// The reply of the helper's `--integrations FORMAT` mode, framed like the import helper's (4-byte length, binary plist).
    public enum HelperReply: Codable, Sendable {
        case records([ImportedRecord])
        case failure(String)
    }

    /// RT-07: parse an `integrations import` file in the sandboxed helper. The vault process opens the file and hands the
    /// open descriptor over as the helper's stdin, so it never reads the untrusted bytes itself; the helper (no files,
    /// no network, CPU limit) parses and returns only the record list. A crash, a limit or a refusal imports nothing.
    public static func parseImportSandboxed(format: String, file: String, helper: URL, timeout: TimeInterval = 120) throws -> [ImportedRecord] {
        let fmt = format.lowercased()
        guard importFormats.contains(fmt) else { throw CocoaError(.featureUnsupported) }
        let fd = open(file, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { throw CocoaError(.fileReadNoSuchFile) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { throw CocoaError(.fileReadUnknown) }
        guard st.st_size <= off_t(maxImportBytes) else { throw CocoaError(.fileReadTooLarge) }
        let p = Process()
        p.executableURL = helper
        p.arguments = ["--integrations", fmt]
        p.environment = [:]
        let stdout = Pipe()
        p.standardInput = handle; p.standardOutput = stdout; p.standardError = FileHandle.nullDevice
        try p.run()
        try? handle.close()
        let timer = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
        defer { timer.cancel() }
        let out = stdout.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0, out.count >= 4 else { throw CocoaError(.fileReadCorruptFile) }
        let n = Int(out.prefix(4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.bigEndian)
        guard out.count == 4 + n, let reply = try? PropertyListDecoder().decode(HelperReply.self, from: out.dropFirst(4)) else {
            throw CocoaError(.fileReadCorruptFile)
        }
        switch reply {
        case .records(let r): return r
        case .failure: throw CocoaError(.fileReadCorruptFile)
        }
    }

    public static func parseImport(format: String, data: Data) throws -> [ImportedRecord] {
        bumpParses()
        switch format.lowercased() {
        case "dotenv":
            return parseDotEnv(data)
        case "openbao-kv", "vault-kv-json", "sops-json":
            guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw CocoaError(.fileReadCorruptFile)
            }
            var src = root
            if let d = root["data"] as? [String: Any] {
                src = (d["data"] as? [String: Any]) ?? d
            }
            return src.compactMap { k, v -> ImportedRecord? in
                guard k != "sops", let s = v as? String, !s.isEmpty else { return nil }
                let name = sanitizeKeyName(k)
                return name.isEmpty ? nil : ImportedRecord(name: name, kind: "api_key", value: Data(s.utf8))
            }.sorted { $0.name < $1.name }
        case "infisical-json":
            guard let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { throw CocoaError(.fileReadCorruptFile) }
            return arr.compactMap {
                guard let k = $0["secretKey"] as? String, let v = $0["secretValue"] as? String, !v.isEmpty else { return nil }
                let n = sanitizeKeyName(k)
                return n.isEmpty ? nil : ImportedRecord(name: n, kind: "api_key", value: Data(v.utf8))
            }
        case "bws-json":
            guard let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { throw CocoaError(.fileReadCorruptFile) }
            return arr.compactMap {
                guard let k = $0["key"] as? String, let v = $0["value"] as? String, !v.isEmpty else { return nil }
                let n = sanitizeKeyName(k)
                return n.isEmpty ? nil : ImportedRecord(name: n, kind: "api_key", value: Data(v.utf8))
            }
        case "bruno-env":
            guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let vars = root["variables"] as? [[String: Any]] else { throw CocoaError(.fileReadCorruptFile) }
            return vars.compactMap {
                guard let k = $0["name"] as? String, let v = $0["value"] as? String, !v.isEmpty else { return nil }
                let n = sanitizeKeyName(k)
                return n.isEmpty ? nil : ImportedRecord(name: n, kind: "api_key", value: Data(v.utf8))
            }
        case "insomnia-v4":
            guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let resources = root["resources"] as? [[String: Any]] else { throw CocoaError(.fileReadCorruptFile) }
            var out: [ImportedRecord] = []
            for res in resources where (res["_type"] as? String) == "environment" {
                if let m = res["data"] as? [String: Any] {
                    for (k, v) in m {
                        if let s = v as? String, !s.isEmpty {
                            let n = sanitizeKeyName(k)
                            if !n.isEmpty { out.append(ImportedRecord(name: n, kind: "api_key", value: Data(s.utf8))) }
                        }
                    }
                }
            }
            return out.sorted { $0.name < $1.name }
        case "k8s-secret":
            guard let doc = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw CocoaError(.fileReadCorruptFile) }
            var out: [ImportedRecord] = []
            if let m = doc["data"] as? [String: String] {
                for (k, b64) in m {
                    if let dec = Data(base64Encoded: b64), !dec.isEmpty {
                        let n = sanitizeKeyName(k)
                        if !n.isEmpty { out.append(ImportedRecord(name: n, kind: "api_key", value: dec)) }
                    }
                }
            }
            if let sm = doc["stringData"] as? [String: String] {
                for (k, v) in sm where !v.isEmpty {
                    let n = sanitizeKeyName(k)
                    if !n.isEmpty { out.append(ImportedRecord(name: n, kind: "api_key", value: Data(v.utf8))) }
                }
            }
            return out.sorted { $0.name < $1.name }
        case "aegis-json":
            guard let doc = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let db = doc["db"] as? [String: Any],
                  let entries = db["entries"] as? [[String: Any]] else { throw CocoaError(.fileReadCorruptFile) }
            return entries.compactMap { e -> ImportedRecord? in
                guard let info = e["info"] as? [String: Any], let sec = info["secret"] as? String, !sec.isEmpty else { return nil }
                let iss = (e["issuer"] as? String) ?? ""
                let nm = (e["name"] as? String) ?? "TOTP"
                let key = sanitizeKeyName("\(iss)_\(nm)_TOTP")
                return key.isEmpty ? nil : ImportedRecord(name: key, kind: "totp", value: Data(sec.utf8))
            }
        case "twofas-json":
            guard let doc = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let services = doc["services"] as? [[String: Any]] else { throw CocoaError(.fileReadCorruptFile) }
            return services.compactMap { s -> ImportedRecord? in
                guard let sec = s["secret"] as? String, !sec.isEmpty else { return nil }
                let nm = (s["name"] as? String) ?? "SERVICE"
                let key = sanitizeKeyName("\(nm)_TOTP")
                return key.isEmpty ? nil : ImportedRecord(name: key, kind: "totp", value: Data(sec.utf8))
            }
        default:
            throw CocoaError(.featureUnsupported)
        }
    }

    private static func parseDotEnv(_ data: Data) -> [ImportedRecord] {
        let text = String(decoding: data, as: UTF8.self).replacingOccurrences(of: "\r\n", with: "\n")
        var out: [ImportedRecord] = []
        for ln in text.components(separatedBy: "\n") {
            var trim = ln.trimmingCharacters(in: .whitespaces)
            if trim.isEmpty || trim.hasPrefix("#") { continue }
            if trim.hasPrefix("export ") { trim = String(trim.dropFirst(7)) }
            guard let eq = trim.firstIndex(of: "=") else { continue }
            let k = sanitizeKeyName(String(trim[..<eq]))
            var v = String(trim[trim.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            if (v.hasPrefix("\"") && v.hasSuffix("\"")) || (v.hasPrefix("'") && v.hasSuffix("'")), v.count >= 2 {
                v = String(v.dropFirst().dropLast())
            }
            if !k.isEmpty && !v.isEmpty {
                out.append(ImportedRecord(name: k, kind: "api_key", value: Data(v.utf8)))
            }
        }
        return out
    }
}
