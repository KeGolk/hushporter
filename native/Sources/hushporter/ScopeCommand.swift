import Foundation
import VaultCore

/// `scope suggest NAME` (S31): read-only. What the gate saw this key do, and the `rule NAME scope` that allows exactly
/// that. Nothing changes until the user runs the printed rule (which asks for Touch ID).
enum ScopeCommand {
    static func suggest(_ name: String) -> Never {
        let log = (try? String(contentsOf: Audit.dir.appendingPathComponent("gate/audit.log"), encoding: .utf8)) ?? ""
        let s = ScopeSuggest.from(gateLog: log, key: name)
        guard s.requests > 0 else {
            print("\(name) has no answered requests in the gate log yet. Use it through `hushporter gate \(name)` for a while, then ask again.")
            exit(1)
        }
        if s.hidden > 0 {
            print("left out: \(s.hidden == 1 ? "1 request" : "\(s.hidden) requests") whose address held a key's value or a credential")
            guard !s.paths.isEmpty else { print("nothing else to suggest a scope from"); exit(1) }
        }
        print("\(name): \(s.requests) answered requests to \(s.hosts.joined(separator: ", ")); methods \(s.methods.joined(separator: ", ")); paths \(s.paths.joined(separator: ", "))")
        let current = Store.policy().keys[name]?.gate
        if let c = current, !(c.methods ?? []).isEmpty || !(c.pathPrefixes ?? []).isEmpty || c.perMinute != nil {
            print("it already has a scope; the rule below replaces it")
        }
        print("to allow only this, run:")
        print("  hushporter rule \(name) scope methods \(ScopeSuggest.shellWord(s.methods.joined(separator: ","))) paths \(ScopeSuggest.shellWord(s.paths.joined(separator: ","))) rate \(s.perMinute)")
        exit(0)
    }
}
