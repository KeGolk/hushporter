import Foundation
import VaultCore

/// M16: `hushporter update check | on | off`. Off by default; inert while the build has no feed key or address.
enum UpdateCommand {
    static var stateFile: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/Hushporter/update-state.json")
    }

    static func loadState() -> UpdateFeed.State? {
        guard let d = try? Data(contentsOf: stateFile) else { return nil }
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        return try? dec.decode(UpdateFeed.State.self, from: d)
    }

    static func saveState(_ s: UpdateFeed.State) {
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        guard let d = try? enc.encode(s) else { return }
        try? FileManager.default.createDirectory(at: stateFile.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? d.write(to: stateFile, options: .atomic)
    }

    @MainActor static func run(_ args: [String]) -> Never {
        switch args.first {
        case "check" where args.count == 1:
            let enabled = Store.policy().settings.updateCheck ?? false
            let (result, state) = UpdateFeed.check(installed: appVersion, enabled: enabled, last: loadState(), fetch: UpdateFeed.liveFetch)
            if let state { saveState(state) }
            print(UpdateFeed.words(result))
            switch result {
            case .belowMinimumSafe: exit(3)
            case .refused: exit(2)
            default: exit(0)
            }
        case "on", "off":
            let on = args[0] == "on"
            var p = Store.policy()
            let was = p.settings.updateCheck ?? false
            // Both directions ask: turning it off silences the minimum-safe (kill-switch) signal, so an agent must not do
            // that quietly any more than it may turn the request on.
            if on != was {
                let ok = on
                    ? ConfirmFlow.present(symbol: "arrow.down.circle", title: "Check for updates?",
                                          subtitle: "Hushporter will fetch one small signed file from its update address when you ask. It sends nothing but a plain request.",
                                          rows: [("Now", "off"), ("New", "on")], action: "Allow with Touch ID", reason: "turn on the update check")
                    : ConfirmFlow.present(symbol: "arrow.down.circle", title: "Stop checking for updates?",
                                          subtitle: "Hushporter will no longer tell you when this version is below the minimum safe one.",
                                          rows: [("Now", "on"), ("New", "off")], action: "Allow with Touch ID", reason: "turn off the update check")
                guard ok else { fail("cancelled; the update check stays \(was ? "on" : "off")", code: 77) }
            }
            p.settings.updateCheck = on
            do { try Store.save(p) } catch { fail("could not save the setting", code: 74) }
            print("update check \(on ? "on" : "off")"); exit(0)
        default:
            help("update", code: 64) // loc: data (a command word)
        }
    }
}
