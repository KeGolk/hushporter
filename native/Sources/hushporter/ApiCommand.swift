import CryptoKit
import Foundation
import VaultCore

/// `api import NAME KEY SPEC.json [--base URL]`, `api policy NAME TOOL allow|ask|block`, `api list`, `api remove NAME` (S12).
/// Each operation of an OpenAPI description becomes an MCP tool; its rule lives in the key's gate rule, so the gate
/// holds or refuses the request however the agent sends it. Reads are allowed and everything else asks by default.
@MainActor
enum ApiCommand {
    static let usage = "usage: hushporter api import NAME KEY SPEC.json [--base https://HOST/PATH] | policy NAME TOOL allow|ask|block | list | remove NAME | verify FILE=SHA256..."
    /// RT-12 (3): the SHA-256 of each tools file this command wrote, in the keychain, where an agent cannot write. The
    /// apis folder is the agent's to edit, so hushporter-mcp offers only the files `api verify` vouches for.
    static let vouchAccount = "_api_files"
    static func vouched() -> [String: String] {
        Keychain.read(vouchAccount).flatMap { try? JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
    }
    static func vouch(_ fileName: String, _ bytes: Data?) throws {
        var v = vouched()
        v[fileName] = bytes.map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
        let enc = JSONEncoder(); enc.outputFormatting = .sortedKeys
        try Keychain.write(vouchAccount, enc.encode(v), label: "hushporter: api tool files")
    }
    static var dir: URL { Audit.dir.appendingPathComponent("apis", isDirectory: true) }
    static func file(_ api: String) -> URL { dir.appendingPathComponent("\(api).json") }

    static func run(_ a: [String]) -> Never {
        switch a.first {
        case "import" where [4, 6].contains(a.count) && valid(a[1]) && KeyName.isValid(a[2]):
            let base = a.count == 6 && a[4] == "--base" ? a[5] : nil
            guard a.count == 4 || base != nil else { fail(usage, code: 64) }
            guard let spec = FileManager.default.contents(atPath: (a[3] as NSString).expandingTildeInPath) else { fail("cannot read \(a[3])") }
            let t: ApiTools
            do { t = try ApiTools.parse(spec, api: a[1], key: a[2], base: base) } catch { fail("\(error)", code: 65) }
            var p = Store.policy()
            guard let hosts = p.keys[a[2]]?.hosts, hosts.contains(t.host) else { fail("\(ApiTools.Failure.hostNotBound(a[2], t.host))", code: 65) }
            var r = p.keys[a[2]]!
            r.gate = r.gate ?? GateRule()
            let existingOps = r.gate!.operations ?? []
            let nextOps = t.operations(keeping: existingOps)
            // HIGH-12: if an imported allow/ask rule could shadow or overlap an existing block/ask rule for the same
            // method (e.g., adding a concrete path alongside a blocked template), require explicit Touch ID confirmation.
            let rank = ["block": 0, "ask": 1, "allow": 2]
            let existingRestricted = existingOps.filter { (rank[$0.policy] ?? 2) < 2 }
            let added = nextOps.dropFirst(existingOps.count)
            let weakens = added.contains { op in
                let newRank = rank[op.policy] ?? 2
                return existingRestricted.contains { ex in
                    ex.method.uppercased() == op.method.uppercased() && newRank > (rank[ex.policy] ?? 0) && pathsOverlap(ex.path, op.path)
                }
            }
            if weakens {
                guard ConfirmFlow.present(symbol: "checklist", title: "Import \(a[1]) operations alongside stricter rules?",
                                          subtitle: "\(a[2]) already has ask/block operation rules that overlap imported paths.",
                                          rows: [("Key", a[2]), ("API", a[1]), ("Operations", "\(t.tools.count)")],
                                          action: "Confirm with Touch ID", reason: "import overlapping API operations for \(a[2])") else { fail("cancelled", code: 77) }
            }
            r.gate!.operations = nextOps
            p.keys[a[2]] = r
            save(p, t, "import \(a[1]) \(a[2]) \(t.tools.count) operations")
            let asks = t.tools.filter { !ApiTools.reads.contains($0.method) }.count
            print("imported \(t.tools.count) operations of \(a[1]) for \(a[2]): \(t.tools.count - asks) reads allowed, \(asks) writes ask first")
            print("the gate enforces these whenever \(a[2]) is used; restart it (hushporter gate \(a[2])) and the MCP server shows them as tools")
            exit(0)
        case "policy" where a.count == 4 && ["allow", "ask", "block"].contains(a[3]):
            let t = load(a[1])
            guard let tool = t.tools.first(where: { $0.name == a[2] }) else { fail("\(a[1]) has no tool \(a[2]); see: hushporter api list", code: 65) }
            var p = Store.policy()
            guard var r = p.keys[t.key], var ops = r.gate?.operations else { fail("\(t.key) has no imported operations; import \(a[1]) again", code: 65) }
            let path = t.basePath + tool.path
            let old = ops.first { $0.method == tool.method && $0.path == path }?.policy ?? ApiTools.defaultPolicy(tool.method)
            let rank = ["block": 0, "ask": 1, "allow": 2]
            // Loosening a rule is a widening, so it takes Touch ID, like every other widening rule.
            if rank[a[3]]! > rank[old]! {
                guard ConfirmFlow.present(symbol: "checklist", title: "Let \(tool.name) run without asking?", subtitle: "\(tool.method) \(t.host)\(path)",
                                          rows: [("Key", t.key), ("Tool", tool.name), ("Now", old), ("New", a[3])],
                                          action: "Confirm with Touch ID", reason: "loosen the rule for \(tool.name)") else { fail("cancelled", code: 77) }
            }
            ops.removeAll { $0.method == tool.method && $0.path == path }
            ops.append(ApiOp(method: tool.method, path: path, policy: a[3]))
            r.gate!.operations = ops
            p.keys[t.key] = r
            save(p, nil, "policy \(tool.name) \(a[3])")
            print("\(tool.name) (\(tool.method) \(path)): \(a[3]); restart the gate to apply it")
            exit(0)
        case "list" where a.count == 1:
            let names = ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).filter { $0.hasSuffix(".json") }.sorted()
            if names.isEmpty { print("no APIs imported") }
            let p = Store.policy()
            for n in names {
                let t = load(String(n.dropLast(5)))
                let ops = p.keys[t.key]?.gate?.operations ?? []
                print("\(t.api)  key \(t.key)  \(t.base)")
                for tool in t.tools {
                    let rule = ops.first { $0.method == tool.method && $0.path == t.basePath + tool.path }?.policy ?? "not enforced (import again)"
                    print("  \(tool.name)  \(tool.method) \(tool.path)  \(rule)")
                }
            }
            exit(0)
        case "remove" where a.count == 2:
            let t = load(a[1])
            var p = Store.policy()
            // Removing the rules drops any ask and block they hold: a widening.
            guard ConfirmFlow.present(symbol: "trash", title: "Remove the \(a[1]) tools?", subtitle: "Their allow, ask and block rules for \(t.key) go too.",
                                      rows: [("Key", t.key), ("Operations", "\(t.tools.count)")],
                                      action: "Confirm with Touch ID", reason: "remove the \(a[1]) API rules") else { fail("cancelled", code: 77) }
            if var r = p.keys[t.key], let ops = r.gate?.operations { r.gate!.operations = t.without(ops); p.keys[t.key] = r }
            do { try Store.save(p); try FileManager.default.removeItem(at: file(a[1])); try vouch(file(a[1]).lastPathComponent, nil) } catch { fail("\(error)") }
            Audit.log(.init(kind: "rule", key: t.key, outcome: "allowed", reason: "api remove \(a[1])"))
            print("removed \(a[1])")
            exit(0)
        case "verify" where a.count >= 2:
            // Prints the file names whose SHA-256 is the one `api import` or `api policy` wrote; nothing else. No panel:
            // it reveals no value, and MCP calls it whenever it lists its tools.
            let v = vouched()
            for arg in a.dropFirst() {
                guard let eq = arg.firstIndex(of: "=") else { continue }
                let name = String(arg[..<eq]), hex = arg[arg.index(after: eq)...].lowercased()
                if let want = v[name], want.count == 64, want == hex { print(name) }
            }
            exit(0)
        default: fail(usage, code: 64)
        }
    }

    static func valid(_ api: String) -> Bool { api.range(of: "^[a-z][a-z0-9-]{0,31}$", options: .regularExpression) != nil }

    /// Conservative segment-wise overlap check between two OpenAPI path templates (a `{param}` matches any segment).
    /// Segments are percent-decoded before comparing so `/users/%6de` cannot evade an overlap check against `/users/me`.
    static func pathsOverlap(_ a: String, _ b: String) -> Bool {
        let norm = { (p: String) -> [String] in
            p.split(separator: "/").map { seg in
                let raw = String(seg)
                return (raw.removingPercentEncoding ?? raw).lowercased()
            }
        }
        let sa = norm(a), sb = norm(b)
        guard sa.count == sb.count else { return false }
        for (x, y) in zip(sa, sb) {
            let xVar = x.hasPrefix("{") && x.hasSuffix("}")
            let yVar = y.hasPrefix("{") && y.hasSuffix("}")
            if !xVar && !yVar && x != y { return false }
        }
        return true
    }

    static func load(_ api: String) -> ApiTools {
        guard valid(api), let d = FileManager.default.contents(atPath: file(api).path),
              let t = try? JSONDecoder().decode(ApiTools.self, from: d) else { fail("no API named \(api); see: hushporter api list", code: 65) }
        return t
    }

    static func save(_ p: Policy, _ t: ApiTools?, _ what: String) {
        do {
            try Store.save(p)
            if let t {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
                let bytes = try enc.encode(t)
                try bytes.write(to: file(t.api), options: .atomic)
                try vouch(file(t.api).lastPathComponent, bytes)
            }
        } catch { fail("\(error)") }
        Audit.log(.init(kind: "rule", key: t?.key ?? "api", outcome: "allowed", reason: "api " + what))
    }
}
