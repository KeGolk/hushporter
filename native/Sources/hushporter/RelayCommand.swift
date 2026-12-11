import Foundation
import Security
import VaultCore

/// `relay add NAME [only K,K] [except K,K] [hosts H,H] | remove NAME | list` (S15). Each consumer gets its own token,
/// made here and kept in the vault; the user copies it from the window (Show or Copy, Touch ID). Nothing prints it.
@MainActor
enum RelayCommand {
    static func run(_ args: [String]) -> Never {
        var p = Store.policy()
        switch args.first {
        case "list":
            let all = p.settings.relayConsumers ?? [:]
            if all.isEmpty { print("no relay consumers; one shared token is used (HUSHPORTER_RELAY_TOKEN)") }
            for (n, r) in all.sorted(by: { $0.key < $1.key }) { print("\(n): " + describe(r) + (Keychain.read(RelayRule.tokenKey(n)) == nil ? "  (token missing)" : "")) }
            exit(0)
        case "add" where args.count >= 2 && args.count % 2 == 0 && KeyName.isValid(args[1].uppercased()):
            let name = args[1].lowercased()
            var r = RelayRule()
            for j in stride(from: 2, to: args.count, by: 2) {
                let list = args[j + 1].split(separator: ",").map(String.init)
                switch args[j] {
                case "only": r.only = list
                case "except": r.except = list
                case "hosts": r.hosts = list.map { $0.lowercased() }
                case "dpop":
                    guard args[j + 1].range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil else { fail("dpop takes the key's RFC 7638 thumbprint (43 characters)", code: 64) }
                    r.dpop = args[j + 1]
                default: fail("relay add takes only, except, hosts and dpop", code: 64)
                }
            }
            let key = RelayRule.tokenKey(name)
            guard ConfirmFlow.present(symbol: "antenna.radiowaves.left.and.right", title: "Add relay \(name)?",
                                      subtitle: "A new token for one consumer. It is kept in your vault; copy it from the Hushporter window into that consumer.",
                                      rows: [("Relay", name), ("Limits", describe(r)), ("Token", key)],
                                      action: "Add with Touch ID", reason: "add relay \(name)") else { fail("cancelled", code: 77) }
            var bytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { fail("no randomness") }
            do { try Store.put(key, bytes.map { String(format: "%02x", $0) }.joined()) } catch { fail("\(error)") }
            p.keys[key] = KeyRule(mode: .ask, note: "relay token for consumer \(name)") // loc: data (stored in the rules)
            p.settings.relayConsumers = (p.settings.relayConsumers ?? [:]).merging([name: r]) { $1 }
            do { try Store.save(p) } catch { fail("\(error)") }
            Audit.log(.init(kind: "rule", key: key, outcome: "allowed", reason: "relay \(name) added: " + describe(r)))
            print("added relay \(name) (\(describe(r))). Its token is \(key) in the window: Show or Copy it into that consumer. Restart `hushporter gate --relay` to use it.")
            exit(0)
        case "remove" where args.count == 2:
            let name = args[1].lowercased(), key = RelayRule.tokenKey(name)
            guard p.settings.relayConsumers?[name] != nil else { fail("no relay named \(name)", code: 65) }
            guard ConfirmFlow.present(symbol: "antenna.radiowaves.left.and.right", title: "Remove relay \(name)?",
                                      subtitle: "Its token stops working the next time the gate starts.",
                                      rows: [("Relay", name)], action: "Remove with Touch ID", reason: "remove relay \(name)") else { fail("cancelled", code: 77) }
            p.settings.relayConsumers?[name] = nil
            if p.settings.relayConsumers?.isEmpty == true { p.settings.relayConsumers = nil }
            p.keys[key] = nil
            Keychain.delete(key)
            do { try Store.save(p) } catch { fail("\(error)") }
            Audit.log(.init(kind: "forget", key: key, outcome: "allowed", reason: "relay \(name) removed"))
            print("removed relay \(name)")
            exit(0)
        default:
            fail("usage: hushporter relay add NAME [only KEY,KEY] [except KEY,KEY] [hosts HOST,HOST] [dpop THUMBPRINT] | remove NAME | list", code: 64)
        }
    }

    static func describe(_ r: RelayRule) -> String {
        // In steps: as one expression it took Swift 6.1 (GitHub's runner) past the type checker's time limit.
        var parts: [String] = []
        if let o = r.only { parts.append("only " + o.joined(separator: ",")) }
        if let x = r.except { parts.append("except " + x.joined(separator: ",")) }
        if let h = r.hosts { parts.append("hosts " + h.joined(separator: ",")) }
        if let d = r.dpop { parts.append("DPoP key \(d.prefix(8))...") }
        return parts.isEmpty ? "every key the gate holds" : parts.joined(separator: "; ")
    }
}

extension String { var nonEmpty: String? { isEmpty ? nil : self } }
