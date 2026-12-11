import Foundation

/// M13: what `hushporter uninstall` removes, found on disk rather than assumed, so the panel lists only what is
/// there. Everything takes a home folder, so tests run against a temp HOME and never this Mac's.
public enum Uninstall {
    public enum Kind: String, Sendable { case loginItem, state, browserHost, honeytoken, mod, program, vault }

    public struct Item: Equatable, Sendable {
        public var kind: Kind
        public var path: String
        /// What the panel shows, as a short name and where it is: plain words, never a value.
        public var title: String
        public var detail: String
        public var label: String { "\(title): \(detail)" }
    }

    /// Where Chromium browsers read native messaging hosts, under ~/Library/Application Support.
    static let browsers: KeyValuePairs = ["Google/Chrome": "Google Chrome", "Google/Chrome Beta": "Chrome Beta", "Google/Chrome Canary": "Chrome Canary",
                                          "Chromium": "Chromium", "BraveSoftware/Brave-Browser": "Brave", "Microsoft Edge": "Microsoft Edge",
                                          "Vivaldi": "Vivaldi", "Arc/User Data": "Arc"]

    public static func plan(home: URL, dest: String, honey: [Honey.Entry], vaultCount: Int) -> [Item] {
        let fm = FileManager.default
        var out: [Item] = []
        // Login items whose program is ours (the menu bar app, and any a later version adds).
        let agents = home.appendingPathComponent("Library/LaunchAgents")
        for f in ((try? fm.contentsOfDirectory(atPath: agents.path)) ?? []).sorted() where f.hasSuffix(".plist") {
            let p = agents.appendingPathComponent(f)
            guard let d = fm.contents(atPath: p.path),
                  let pl = try? PropertyListSerialization.propertyList(from: d, format: nil) as? [String: Any],
                  let prog = (pl["ProgramArguments"] as? [String])?.first, prog.hasPrefix(dest + "/") else { continue }
            out.append(Item(kind: .loginItem, path: p.path, title: "Login item", detail: f))
        }
        let state = home.appendingPathComponent(".local/state/hushporter")
        if fm.fileExists(atPath: state.path) {
            out.append(Item(kind: .state, path: state.path, title: "Gate and audit state", detail: "~/.local/state/hushporter"))
        }
        // The fill extension's native host, only where its manifest points at our program.
        for (b, title) in browsers {
            let f = home.appendingPathComponent("Library/Application Support/\(b)/NativeMessagingHosts/com.hushporter.fill.json")
            guard let d = fm.contents(atPath: f.path),
                  let m = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
                  (m["path"] as? String)?.hasPrefix(dest + "/") == true else { continue }
            out.append(Item(kind: .browserHost, path: f.path, title: "Login fill", detail: title))
        }
        for e in honey {
            guard let text = try? String(contentsOfFile: e.file, encoding: .utf8), unplant(text, e) != nil else { continue }
            out.append(Item(kind: .honeytoken, path: e.file, title: "Decoy \(e.name)", detail: (e.file as NSString).abbreviatingWithTildeInPath))
        }
        if fm.fileExists(atPath: dest + "/mod") {
            out.append(Item(kind: .mod, path: dest + "/mod", title: "Claude Code mod", detail: "hushporter"))
        }
        if fm.fileExists(atPath: dest) {
            out.append(Item(kind: .program, path: dest, title: "Programs", detail: dest))
        }
        if vaultCount > 0 {
            out.append(Item(kind: .vault, path: "keychain", title: "Vault", detail: "\(vaultCount) items, deleted"))
        }
        return out
    }

    /// The text with the decoy `e` removed, or nil when it is not there as planted (edited, or already gone). Only
    /// lines whose values hash to the planted ones are touched; everything else stays byte for byte.
    public static func unplant(_ text: String, _ e: Honey.Entry) -> String? {
        var lines = text.components(separatedBy: "\n")
        let hashed = { (v: Substring) in e.hashes.contains(Honey.hash(v.trimmingCharacters(in: .whitespaces))) }
        if e.name.hasPrefix("env:") {
            let name = e.name.dropFirst(4) + "="
            let before = lines.count
            lines.removeAll { $0.hasPrefix(name) && hashed($0.dropFirst(name.count)) }
            return lines.count < before ? lines.joined(separator: "\n") : nil
        }
        if e.name.hasPrefix("aws:") {
            guard let start = lines.firstIndex(of: "[\(e.name.dropFirst(4))]") else { return nil }
            let end = lines[(start + 1)...].firstIndex { $0.hasPrefix("[") } ?? lines.count
            let block = lines[(start + 1)..<end].filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
            let values = block.compactMap { $0.split(separator: "=", maxSplits: 1).last }
            guard !values.isEmpty, values.allSatisfy(hashed) else { return nil }
            var from = start
            if from > 0, lines[from - 1].isEmpty { from -= 1 }   // the blank line plant put before the profile
            lines.removeSubrange(from..<end)
            return lines.joined(separator: "\n")
        }
        return nil
    }
}
