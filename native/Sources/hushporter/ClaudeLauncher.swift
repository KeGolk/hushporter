import Darwin
import Foundation
import VaultCore

/// `hushporter claude [ARGS...]`: Claude Code with its Anthropic key behind the gate (Ivan's choice, 2026-10-29: "move
/// it to the gate"). Claude Code runs any command it is given, so it must never hold the key: it gets the gate's
/// placeholder in ANTHROPIC_API_KEY and ANTHROPIC_BASE_URL at the gate, and the gate puts the value in x-api-key on the
/// way to api.anthropic.com. The `claude` found on PATH runs only if it is Claude Code as Anthropic signed it, and it
/// replaces this process, so the gate's peer check sees Claude Code itself (peer `signed:Q6L2SF6YDW:com.anthropic.claude-code`).
enum ClaudeLauncher {
    /// Whether a Stand-in gate answers on 127.0.0.1:port within 3 s: its manifest, or a refusal it signs with STI-Refusal
    /// (its peer check may refuse this process; an answer is all that is asked).
    static func gateAnswers(_ port: Int) -> Bool {
        guard let u = URL(string: "http://127.0.0.1:\(port)/.well-known/stand-in") else { return false }
        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var ok = false
        var r = URLRequest(url: u, timeoutInterval: 3)
        r.httpMethod = "GET"
        URLSession(configuration: .ephemeral).dataTask(with: r) { d, resp, _ in
            let h = resp as? HTTPURLResponse
            ok = h?.value(forHTTPHeaderField: "STI-Refusal") != nil || (d.map { String(decoding: $0, as: UTF8.self).contains("\"stand_in\"") } ?? false)
            done.signal()
        }.resume()
        _ = done.wait(timeout: .now() + 4)
        return ok
    }

    static let host = "api.anthropic.com"
    // body-handles pass: Claude Code's request body is its transcript, which quotes the placeholder whenever a tool
    // printed it (env); a refused body ended the session (C41, found by scripts/claude-routecheck).
    static let setup = "hushporter rule ANTHROPIC_API_KEY hosts api.anthropic.com; hushporter rule ANTHROPIC_API_KEY header x-api-key; hushporter rule ANTHROPIC_API_KEY format '{value}'; hushporter rule ANTHROPIC_API_KEY body-handles pass; then: hushporter gate ANTHROPIC_API_KEY"

    static func run(_ raw: [String]) -> Never {
        let args = raw.first == "--" ? Array(raw.dropFirst()) : raw
        let manifest = Audit.dir.appendingPathComponent("gate/manifest.json")
        guard let d = try? Data(contentsOf: manifest), let m = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any],
              let port = m["port"] as? Int, let keys = m["keys"] as? [[String: Any]],
              let k = keys.first(where: { ($0["hosts"] as? [String] ?? []).contains(host) }), let ph = k["placeholder"] as? String else {
            fail("no gate is serving a key for \(host). Set it up once: \(setup)", code: 65)
        }
        // Claude Code sends ANTHROPIC_API_KEY as it is in x-api-key: the gate must expect exactly that.
        guard (k["header"] as? String)?.lowercased() == "x-api-key", (k["format"] as? String) == "{value}", (k["bodyHandles"] as? String) == "pass" else {
            fail("the gate's \(k["name"] as? String ?? "key") for \(host) is not set up for Claude Code (header x-api-key, format {value}, body-handles pass). Set it up: \(setup)", code: 65)
        }
        // The manifest outlives its gate: a Claude Code pointed at a dead port retries for minutes. Ask the gate first.
        guard gateAnswers(port) else {
            fail("the gate is not running (its manifest is from an earlier start). Start it, once per login: hushporter gate ANTHROPIC_API_KEY", code: 69)
        }
        let env = ProcessInfo.processInfo.environment
        guard let found = Program.resolve("claude", path: env["PATH"] ?? "/usr/bin:/bin"), let real = realpath(found, nil).map({ p -> String in defer { free(p) }; return String(cString: p) }) else {
            fail("claude is not on PATH", code: 65)
        }
        guard SignedID.file(real, SignedID.claudeCode) else {
            fail("refused: \(real) is not Claude Code as Anthropic signed it (team Q6L2SF6YDW, com.anthropic.claude-code)", code: 77)
        }
        var out = env
        // No other way to the API or to another key: Bedrock, Vertex, another base URL, an OAuth token.
        for v in ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
                  "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_OAUTH_TOKEN"] { out[v] = nil }
        out["ANTHROPIC_BASE_URL"] = "http://127.0.0.1:\(port)/\(host)"
        out["ANTHROPIC_API_KEY"] = ph
        let argv = ["claude"] + args
        let cargs = argv.map { strdup($0) } + [nil]
        let cenv = out.map { strdup("\($0.key)=\($0.value)") } + [nil]
        execve(real, cargs, cenv)
        fail("could not start \(real): \(String(cString: strerror(errno)))")
    }
}
