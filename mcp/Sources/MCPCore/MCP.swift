import CryptoKit
import Foundation

/// MCP server whose tools USE keys and never return them. This process never holds a value at all: HTTP goes
/// through hushporter-gate with a placeholder, programs go through `hushporter run`, and both scrub output.
/// Immutable after init (every stored property is a let), so requests can be handled concurrently (P5).
public final class MCPServer: @unchecked Sendable {
    public struct HTTPResult {
        public var status: Int; public var headers: [String: String]; public var body: Data
        public init(status: Int, headers: [String: String], body: Data) { self.status = status; self.headers = headers; self.body = body }
    }
    public typealias Fetch = (URLRequest) async throws -> HTTPResult
    public typealias Run = ([String]) async throws -> (Int32, String)

    let manifestURL: URL
    let fetch: Fetch
    let run: Run
    let apisDir: URL?
    /// RT-12 (3): whether the manifest's port is served by Hushporter's installed gate (the real check by default).
    let trustPort: @Sendable (Int) -> Bool
    static let maxBody = 100_000

    public init(manifestURL: URL, apisDir: URL? = nil, trustPort: @escaping @Sendable (Int) -> Bool = { GateListener.isInstalledGate(port: $0) },
                fetch: @escaping Fetch, run: @escaping Run) {
        self.manifestURL = manifestURL; self.apisDir = apisDir; self.trustPort = trustPort; self.fetch = fetch; self.run = run
    }

    static func sha256Hex(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

    /// S12: tools imported with `hushporter api import`. Offering one is not permission: the gate holds each
    /// operation's allow, ask or block rule, and the call goes through http_request like any other.
    struct ApiTool { var name, method, path, description, key, base: String; var params: [(name: String, location: String, required: Bool)]; var body: Bool }

    /// RT-12 (3): the apis folder is agent-writable, so a file is used only when the broker (root-owned, keychain
    /// access) vouches for its SHA-256: `hushporter api verify NAME=HEX...` prints the names whose hash matches the
    /// keychain HMAC record `api import` wrote. The bytes hashed are the bytes parsed, so a swap after the check is
    /// not read. A broker that cannot vouch (older, failing) means no api tools. Symlinks and non-files are skipped.
    func apiTools() async -> [ApiTool] {
        guard let dir = apisDir, let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return [] }
        var files: [(String, Data)] = []
        for n in names.filter({ $0.hasSuffix(".json") && $0.range(of: "^[A-Za-z0-9._-]{1,128}$", options: .regularExpression) != nil }).sorted() {
            let path = dir.appendingPathComponent(n).path
            var st = stat()
            guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= 4 << 20,
                  let d = FileManager.default.contents(atPath: path) else { continue }
            files.append((n, d))
        }
        guard !files.isEmpty, let (code, out) = try? await run(["api", "verify"] + files.map { "\($0.0)=\(MCPServer.sha256Hex($0.1))" }), code == 0 else { return [] }
        let vouched = Set(out.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) })
        return files.filter { vouched.contains($0.0) }.flatMap { (_, d) -> [ApiTool] in
            guard let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
                  let key = j["key"] as? String, let base = j["base"] as? String, let tools = j["tools"] as? [[String: Any]] else { return [] }
            return tools.compactMap { t in
                guard let name = t["name"] as? String, let m = t["method"] as? String, let p = t["path"] as? String,
                      !MCPServer.tools.contains(where: { $0["name"] as? String == name }) else { return nil }
                let params = (t["params"] as? [[String: Any]] ?? []).compactMap { q -> (String, String, Bool)? in
                    guard let n = q["name"] as? String, let l = q["location"] as? String else { return nil }
                    return (n, l, q["required"] as? Bool ?? false)
                }
                return ApiTool(name: name, method: m, path: p, description: t["description"] as? String ?? "", key: key, base: base,
                               params: params.map { (name: $0.0, location: $0.1, required: $0.2) }, body: t["body"] as? Bool ?? false)
            }
        }
    }

    func listed() async -> [[String: Any]] {
        MCPServer.tools + (await apiTools()).map { t in
            var props: [String: Any] = [:]
            for p in t.params { props[p.name] = ["type": "string", "description": "\(p.location) parameter"] }
            if t.body { props["body"] = ["type": "string", "description": "request body (JSON text)"] }
            props["reason"] = ["type": "string", "description": "Why you are calling this; shown to the user if it needs approval"]
            return ["name": t.name,
                    "description": "\(t.method) \(t.path) with \(t.key) through Hushporter (the user's rule may ask or block). \(t.description)",
                    "inputSchema": ["type": "object", "required": t.params.filter(\.required).map(\.name), "properties": props] as [String: Any]]
        }
    }

    /// Fills the path template and query from the arguments and sends it as an http_request.
    func callApi(_ t: ApiTool, _ a: [String: Any]) async throws -> String {
        func val(_ n: String) -> String? { (a[n] as? String) ?? (a[n] as? NSNumber).map { "\($0)" } }
        var path = t.path, query: [URLQueryItem] = [], headers: [String: String] = [:]
        for p in t.params {
            guard let v = val(p.name) else { if p.required { throw ToolError("\(p.name) is required") }; continue }
            switch p.location {
            case "path":
                // One segment only: an encoded value cannot step into another path.
                guard !v.isEmpty, let e = v.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._~"))),
                      v != ".", v != ".." else { throw ToolError("bad \(p.name)") }
                path = path.replacingOccurrences(of: "{\(p.name)}", with: e)
            case "query": query.append(URLQueryItem(name: p.name, value: v))
            default: headers[p.name] = v
            }
        }
        guard !path.contains("{") else { throw ToolError("missing a path parameter") }
        var u = URLComponents(string: t.base + path)
        if !query.isEmpty { u?.queryItems = query }
        guard let url = u?.string else { throw ToolError("bad url") }
        var args: [String: Any] = ["key": t.key, "url": url, "method": t.method, "headers": headers]
        if let b = a["body"] as? String { args["body"] = b }
        if let r = a["reason"] as? String { args["reason"] = r }
        return try await call("http_request", args)
    }

    public static let tools: [[String: Any]] = [
        ["name": "list_keys",
         "description": "List the keys you can use (names, allowed hosts, header). Values are never available to you.",
         "inputSchema": ["type": "object", "properties": [:] as [String: Any]]],
        ["name": "http_request",
         "description": "Call an HTTPS API with a stored key attached by Hushporter. Only hosts bound to the key work. The response is scrubbed of the key.",
         "inputSchema": ["type": "object", "required": ["key", "url"], "properties": [
            "key": ["type": "string", "description": "Key name from list_keys"],
            "url": ["type": "string", "description": "Full https URL on a host bound to the key"],
            "method": ["type": "string", "default": "GET"],
            "headers": ["type": "object", "additionalProperties": ["type": "string"]],
            "body": ["type": "string"],
            "reason": ["type": "string", "description": "Why you are making this call; shown to the user if the key needs approval"]] as [String: Any]]],
        ["name": "request_key",
         "description": "Ask the user for a key you need. Hushporter opens its own panel where the user pastes it; the value goes to the vault and never to you. Never ask the user to paste a key into the chat.",
         "inputSchema": ["type": "object", "required": ["name"], "properties": [
            "name": ["type": "string", "description": "Key name in capitals, like OPENAI_API_KEY"],
            "host": ["type": "string", "description": "The API host the key is for, like api.openai.com"],
            "reason": ["type": "string", "description": "Why you need it; shown in the panel"]] as [String: Any]]],
        ["name": "run_with_keys",
         "description": "Run one program with stored keys in its environment, via the Hushporter broker (Touch ID and policy apply; shells and interpreters are refused). Output is scrubbed.",
         "inputSchema": ["type": "object", "required": ["keys", "program"], "properties": [
            "keys": ["type": "array", "items": ["type": "string"]],
            "program": ["type": "string"],
            "args": ["type": "array", "items": ["type": "string"]],
            "reason": ["type": "string", "description": "Why you are running this; shown to the user on the approval card"]] as [String: Any]]],
    ]

    private struct UnknownTool: Error {}

    private static let legacyProtocol = "2025-06-18"
    private static let modernProtocol = "2026-07-28"
    private static let serverInfo = ["name": "hushporter", "version": "1.0.3"]
    private static let instructions = "Use list_keys, then http_request or run_with_keys. You never see key values; do not ask the user to paste one."

    /// Version and capabilities belong to this request. Legacy tool calls arrive without them.
    public func handle(_ msg: [String: Any]) async -> [String: Any]? {
        guard let id = msg["id"] else { return nil }
        let method = msg["method"] as? String ?? ""
        let params = msg["params"] as? [String: Any] ?? [:]
        let meta = params["_meta"] as? [String: Any] ?? [:]
        let version = meta["io.modelcontextprotocol/protocolVersion"]
        let capabilities = meta["io.modelcontextprotocol/clientCapabilities"]
        let hasProtocolMetadata = version != nil || capabilities != nil || meta["io.modelcontextprotocol/clientInfo"] != nil
        let supported = [Self.modernProtocol, Self.legacyProtocol]

        func error(_ code: Int, _ message: String, data: [String: Any]? = nil) -> [String: Any] {
            var detail: [String: Any] = ["code": code, "message": message]
            if let data { detail["data"] = data }
            return ["jsonrpc": "2.0", "id": id, "error": detail]
        }

        if hasProtocolMetadata || method == "server/discover" {
            guard msg["jsonrpc"] as? String == "2.0", RequestID(id) != nil else {
                return ["jsonrpc": "2.0", "id": NSNull(), "error": ["code": -32600, "message": "Invalid Request"]]
            }
            guard let requested = version as? String, requested.utf8.count == 10,
                  requested.range(of: "^[0-9]{4}-[0-9]{2}-[0-9]{2}$", options: .regularExpression) != nil else {
                return error(-32602, "Invalid protocol version metadata")
            }
            guard supported.contains(requested) else {
                return error(-32022, "Unsupported protocol version", data: ["supported": supported, "requested": requested])
            }
            if requested == Self.modernProtocol && !(capabilities is [String: Any]) {
                return error(-32602, "Missing or invalid client capabilities")
            }
        }
        let modern = version as? String == Self.modernProtocol
        func ok(_ payload: [String: Any]) -> [String: Any] {
            var result = payload
            if modern {
                result["resultType"] = "complete"
                result["_meta"] = ["io.modelcontextprotocol/serverInfo": Self.serverInfo]
            }
            return ["jsonrpc": "2.0", "id": id, "result": result]
        }
        let toolsCapability = ["tools": [:] as [String: Any]]
        switch method {
        case "server/discover" where modern:
            return ok(["supportedVersions": supported, "capabilities": toolsCapability, "instructions": Self.instructions])
        case "initialize" where !modern:
            return ok(["protocolVersion": Self.legacyProtocol, "capabilities": toolsCapability,
                       "serverInfo": Self.serverInfo, "instructions": Self.instructions])
        case "ping" where !modern: return ok([:])
        case "tools/list": return ok(["tools": await listed()])
        case "tools/call":
            // Stand-in 7.3: the text a client shows (unchanged), and structuredContent for one that reads it. A refusal
            // is isError with the section 7.6 problem object.
            if modern && (!(params["name"] is String) || (params["arguments"] != nil && !(params["arguments"] is [String: Any]))) {
                return error(-32602, "Invalid tool call parameters")
            }
            let out: Out
            do { out = try await result(params["name"] as? String ?? "", params["arguments"] as? [String: Any] ?? [:]) }
            catch is UnknownTool {
                if modern { return error(-32602, "Unknown tool") }
                out = Out(text: "unknown tool", structured: nil, isError: true)
            }
            catch let e as ToolError { out = Out(text: e.description, structured: e.problem, isError: true) }
            catch { out = Out(text: "\(error)", structured: nil, isError: true) }
            var r: [String: Any] = ["content": [["type": "text", "text": out.text]], "isError": out.isError]
            if let s = out.structured { r["structuredContent"] = s }
            return ok(r)
        default:
            return error(-32601, "method not found")
        }
    }

    struct Key {
        var name, placeholder, header, format: String; var hosts: [String]; var notes: [String] = []; var query: String? = nil
        /// Stand-in 5.2: a SigV4 site's region and service; the request is signed with the handle.
        var sigv4: (region: String, service: String)? = nil
        /// Whether a request with it can open an approval card. A gate that does not say (1.0.2 and older) may.
        var asks = true
    }

    func manifest() throws -> (port: Int, keys: [Key]) {
        guard let d = try? Data(contentsOf: manifestURL),
              let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let port = j["port"] as? Int else {
            throw ToolError("hushporter-gate is not running. Ask the user to start it: hushporter gate KEY...")
        }
        // RT-12 (3): the manifest is agent-writable; its port must be served by the installed, root-owned gate.
        guard trustPort(port) else {
            throw ToolError("the gate manifest names port \(port), which is not served by Hushporter's installed gate; refused. Ask the user to restart it: hushporter gate KEY...", code: "gate-untrusted")
        }
        let keys = (j["keys"] as? [[String: Any]] ?? []).compactMap { k -> Key? in
            guard let n = k["name"] as? String, let ph = k["placeholder"] as? String else { return nil }
            // N11: what an agent should know before using the key: the user's note and the limits it will meet.
            var notes: [String] = []
            if let s = k["note"] as? String { notes.append("note: \(s)") }
            if let m = k["methods"] as? [String], !m.isEmpty { notes.append("methods \(m.joined(separator: ","))") }
            if let p = k["pathPrefixes"] as? [String], !p.isEmpty { notes.append("paths \(p.joined(separator: ","))") }
            if let r = k["perMinute"] as? Int { notes.append("\(r) a minute") }
            if let q = k["quota"] as? Int { notes.append("\(q) per gate run") }
            if let h = k["hours"] as? String { notes.append("hours \(h) local") }
            if let e = k["expiresAt"] as? String { notes.append("expires \(e)") }
            return Key(name: n, placeholder: ph, header: k["header"] as? String ?? "Authorization",
                       format: k["format"] as? String ?? "Bearer {value}", hosts: k["hosts"] as? [String] ?? [], notes: notes, query: k["query"] as? String,
                       sigv4: (k["sigv4"] as? [String: Any]).flatMap { s in (s["region"] as? String).flatMap { r in (s["service"] as? String).map { (r, $0) } } },
                       asks: k["asks"] as? Bool ?? true)
        }
        return (port, keys)
    }

    /// A tool's answer: the text every client gets, and Stand-in 7.3's structuredContent where there is one.
    struct Out { var text: String; var structured: [String: Any]?; var isError = false }

    static let refusalPrefix = "tag:ivanm.dev,2026-03:stand-in:refusal:"

    func result(_ name: String, _ a: [String: Any]) async throws -> Out {
        switch name {
        case "list_keys":
            let text = try await call(name, a)
            return Out(text: text, structured: ["keys": try await keyObjects()])
        case "http_request":
            let res = try await httpRequest(a)
            let body = MCPServer.hidePlaceholders(String(decoding: res.body.prefix(MCPServer.maxBody), as: UTF8.self))
            // The gate's refusal (STI-Refusal and its problem body) is the tool's refusal.
            if res.headers.contains(where: { $0.key.lowercased() == "sti-refusal" }),
               let problem = try? JSONSerialization.jsonObject(with: res.body) as? [String: Any], problem["type"] is String {
                return Out(text: MCPServer.httpText(res), structured: problem, isError: true)
            }
            var headers: [String: String] = [:]
            for (k, v) in res.headers { headers[k.lowercased()] = MCPServer.hidePlaceholders(v) }
            return Out(text: MCPServer.httpText(res), structured: ["status": res.status, "headers": headers, "body": body])
        default:
            return Out(text: try await call(name, a), structured: nil)
        }
    }

    /// Section 6 key objects: the gate's own, from its /.well-known/stand-in; built from the manifest if it has none.
    func keyObjects() async throws -> [[String: Any]] {
        let m = try manifest()
        if let u = URL(string: "http://127.0.0.1:\(m.port)/.well-known/stand-in"), let res = try? await fetch(URLRequest(url: u)), res.status == 200,
           let j = try? JSONSerialization.jsonObject(with: res.body) as? [String: Any], let keys = j["keys"] as? [[String: Any]] {
            return keys
        }
        return m.keys.map { k in
            ["name": k.name, "handle": k.placeholder, "locations": k.hosts.map { "https://\($0)" },
             "site": ["header": k.header, "template": k.format.replacingOccurrences(of: "{value}", with: "{secret}")] as [String: Any]]
        }
    }

    /// The text http_request has always returned.
    static func httpText(_ res: HTTPResult) -> String {
        let body = String(decoding: res.body.prefix(MCPServer.maxBody), as: UTF8.self)
        let ct = res.headers.first { $0.key.lowercased() == "content-type" }?.value ?? "?"
        let cut = res.body.count > MCPServer.maxBody ? "\n[truncated at \(MCPServer.maxBody) bytes]" : ""
        // S9: the gate names the key a host turned away, so the agent can say which one may be expired.
        let notice = res.headers.first { $0.key.lowercased() == "x-hushporter-notice" }.map { "hushporter: \($0.value)\n" } ?? ""
        return "\(notice)HTTP \(res.status) (\(ct))\n\(MCPServer.hidePlaceholders(body))\(cut)"
    }

    /// Stand-in 7.3: the arguments the schema names, in the types it names. Anything else is refused, not left out: a
    /// body of another type would otherwise go out as a request the agent did not mean. A null is a member left out.
    static func strictArguments(_ raw: [String: Any]) throws -> [String: Any] {
        let a = raw.filter { !($0.value is NSNull) }
        for (n, v) in a {
            guard ["key", "url", "method", "headers", "body", "reason"].contains(n) else {
                throw ToolError("http_request takes key, url, method, headers, body and reason", code: "bad-request")
            }
            guard n == "headers" else {
                guard v is String else { throw ToolError("\(n) must be a string", code: "bad-request") }
                continue
            }
            guard let h = v as? [String: String], h.allSatisfy({ k, x in
                k.range(of: "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$", options: .regularExpression) != nil && !k.hasSuffix("\n")
                    && !x.unicodeScalars.contains { ["\r", "\n", "\0"].contains($0) }
            }) else { throw ToolError("headers must be an object of strings", code: "bad-request") }
        }
        return a
    }

    /// The host and the target as the agent wrote them, not as a URL parser would tidy them: the gate decides on what is
    /// written. A character a URL may not hold (`|`, `[`) is encoded; what is encoded already stays as it is.
    static func written(_ url: String) throws -> (host: String, target: String) {
        let bad = ToolError("url must be a full https URL without user info or a fragment", code: "bad-host")
        guard url.lowercased().hasPrefix("https://") else { throw bad }
        let rest = url.unicodeScalars.dropFirst("https://".count)
        let end = rest.firstIndex { $0 == "/" || $0 == "?" || $0 == "#" } ?? rest.endIndex
        let host = String(rest[..<end]), tail = rest[end...]
        guard !host.isEmpty, !tail.contains("#") else { throw bad }
        // L3: the gate sends to the bound host on 443 only, and a port written out is another origin, 443 too (7.4).
        if host.contains(":"), !host.contains("@"), !host.hasPrefix("[") {
            throw ToolError("the gate reaches the bound host on port 443 only; leave the port out of the url", code: "host-not-bound")
        }
        guard host.unicodeScalars.allSatisfy({ $0.isASCII && ($0.properties.isAlphabetic || ("0"..."9").contains($0) || $0 == "." || $0 == "-") }) else { throw bad }
        var target = tail.first == "/" ? "" : "/"
        for c in tail {
            guard c.value > 0x20, c.value < 0x7f else { throw ToolError("the url holds a space, a control character or one outside ASCII; percent-encode it", code: "path-not-plain") }
            target += "\"<>\\^`{|}[]".unicodeScalars.contains(c) ? String(format: "%%%02X", c.value) : String(c)
        }
        let path = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)[0]
        guard !path.split(separator: "/", omittingEmptySubsequences: false).contains(where: {
            [".", ".."].contains($0.lowercased().replacingOccurrences(of: "%2e", with: "."))
        }) else { throw ToolError("the url has a dot segment", code: "path-not-plain") }
        return (host, target)
    }

    /// Whether a query names this parameter, as a form reads it: `+` is a space and an encoded name is the same name.
    static func query(_ q: Substring, has name: String) -> Bool {
        q.split(separator: "&").contains {
            let n = $0.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)[0].replacingOccurrences(of: "+", with: " ")
            return (n.removingPercentEncoding ?? n) == name
        }
    }

    /// Sends an http_request through the gate with the key's placeholder in its site.
    func httpRequest(_ raw: [String: Any]) async throws -> HTTPResult {
        let a = try MCPServer.strictArguments(raw)
        let m = try manifest()
        guard let keyName = a["key"] as? String, let k = m.keys.first(where: { $0.name == keyName }) else { throw ToolError("unknown key; call list_keys", code: "unknown-key") }
        let typed = a["method"] as? String ?? "", method = typed.isEmpty ? "GET" : typed.uppercased()
        guard method.unicodeScalars.allSatisfy({ ("A"..."Z").contains($0) }) else { throw ToolError("not an HTTP method", code: "bad-request") }
        let (host, target) = try MCPServer.written(a["url"] as? String ?? "")
        var path = target
        let headers = a["headers"] as? [String: String] ?? [:]
        guard !headers.keys.contains(where: { $0.lowercased().hasPrefix("sti-") }) else {
            throw ToolError("STI-* headers are set by Hushporter, not the tool", code: "site-shape")
        }
        // Stand-in 7.3: for a query site the server puts the handle in the key's parameter itself; a URL that already
        // holds that parameter is refused.
        if let q = k.query {
            let query = path.firstIndex(of: "?").map { path[path.index(after: $0)...] }
            if let query, MCPServer.query(query, has: q) { throw ToolError("leave out \(q)=; Hushporter adds it", code: "site-shape") }
            path += (query == nil ? "?" : query == "" ? "" : "&") + "\(q)=\(k.placeholder)"
        }
        // Not Foundation's own encoding: with one stray character it encodes every % again.
        guard let gateURL = URL(string: "http://127.0.0.1:\(m.port)/\(host)\(path)", encodingInvalidCharacters: false) else {
            throw ToolError("the url holds a % that encodes nothing; write it as %25", code: "path-not-plain")
        }
        var r = URLRequest(url: gateURL)
        r.httpMethod = method
        let signed: Set<String> = ["authorization", "x-amz-date", "x-amz-content-sha256"]
        for (hk, hv) in headers where hk.caseInsensitiveCompare(k.header) != .orderedSame
            && !(k.sigv4 != nil && signed.contains(hk.lowercased())) {
            r.setValue(hv, forHTTPHeaderField: hk)
        }
        if let b = a["body"] as? String { r.httpBody = Data(b.utf8) }
        if let s = k.sigv4 {
            // Stand-in 5.2: the agent's side of a SigV4 site signs with the handle as its access key id and "stand-in"
            // as its secret; the gate drops that signature and signs again with the real key.
            SigV4Handle.sign(&r, host: host, path: path, accessKeyId: k.placeholder, region: s.region, service: s.service)
        } else if k.query == nil {
            r.setValue(k.format.replacingOccurrences(of: "{value}", with: k.placeholder), forHTTPHeaderField: k.header)
        }
        if let why = a["reason"] as? String { r.setValue(MCPServer.reason(why), forHTTPHeaderField: "X-Hushporter-Reason") }
        try await StdioRequests.aboutToSend(asks: k.asks)
        return try await fetch(r)
    }

    func call(_ name: String, _ a: [String: Any]) async throws -> String {
        switch name {
        case "list_keys":
            let m = try manifest()
            return m.keys.map { "\($0.name): hosts \($0.hosts.joined(separator: ", ")); header \($0.header)" + ($0.notes.isEmpty ? "" : "; " + $0.notes.joined(separator: "; ")) }.joined(separator: "\n")
        case "http_request":
            return MCPServer.httpText(try await httpRequest(a))
        case "run_with_keys":
            guard let keys = a["keys"] as? [String], !keys.isEmpty, let program = a["program"] as? String else { throw ToolError("keys and program are required") }
            guard keys.allSatisfy({ $0.range(of: "^[A-Za-z0-9_]+$", options: .regularExpression) != nil }) else { throw ToolError("bad key name") }
            let why = (a["reason"] as? String).map { ["--reason", MCPServer.reason($0)] } ?? []
            let (code, out) = try await run(["run"] + why + keys + ["--", program] + (a["args"] as? [String] ?? []))
            return "exit \(code)\n\(String(out.prefix(MCPServer.maxBody)))"
        case "request_key":
            // S17: the user pastes the value into Hushporter's own panel; the agent only learns whether it was stored.
            guard let name = a["name"] as? String, name.range(of: "^[A-Z][A-Z0-9_]{1,63}$", options: .regularExpression) != nil else { throw ToolError("name must be like OPENAI_API_KEY") }
            var args = ["add", name]
            if let h = a["host"] as? String, h.range(of: "^[A-Za-z0-9.-]{1,253}$", options: .regularExpression) != nil { args += ["--host", h.lowercased()] }
            if let why = a["reason"] as? String { args += ["--reason", MCPServer.reason(why)] }
            let (code, _) = try await run(args)
            return code == 0 ? "stored \(name). It is usable once the user starts the gate with it (hushporter gate \(name)); call list_keys then."
                             : "not stored (the user cancelled or the panel failed, exit \(code))"
        default:
            guard let t = await apiTools().first(where: { $0.name == name }) else { throw UnknownTool() }
            return try await callApi(t, a)
        }
    }

    /// The agent's reason as it is handed on. The gate and `hushporter` mask what looks like a value and then cut to 200
    /// characters; this server knows neither values nor shapes, so its own bound is far behind theirs and ends at a space.
    static func reason(_ s: String) -> String {
        guard s.count > 2000 else { return s }
        let cut = s.prefix(2000)
        return String(cut.lastIndex(where: \.isWhitespace).map { cut[..<$0] } ?? cut.prefix(0))
    }

    /// Placeholders are not secrets, but there is no reason to echo them back into the model either.
    static func hidePlaceholders(_ s: String) -> String {
        s.replacingOccurrences(of: "(?<![A-Za-z0-9])sti1_[A-Z][A-Z0-9_]{0,63}_[A-Za-z0-9]{30}(?![A-Za-z0-9])", with: "sti1_…", options: .regularExpression)
            .replacingOccurrences(of: "hp_[A-Za-z0-9_]+?_[A-Za-z0-9]{24}", with: "hp_…", options: .regularExpression)
    }
}

public struct ToolError: Error, CustomStringConvertible {
    public let description: String
    /// A Stand-in refusal code (section 7.6, or one of this server's own with the same prefix), for structuredContent.
    public let code: String?
    public init(_ d: String, code: String? = nil) { description = d; self.code = code }
    var problem: [String: Any]? {
        code.map { ["type": MCPServer.refusalPrefix + $0, "title": $0.replacingOccurrences(of: "-", with: " "), "status": 400, "detail": description] }
    }
}
