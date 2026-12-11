import Foundation
import Testing
@testable import VaultCore

/// Recovery spec section 1 and 6.1, "Coverage": the table of `_` accounts is checked against the sources.
struct VaultItemsTests {
    static var sourcesRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources")
    }

    /// Every `"_name"` string literal in the Swift sources, with the files that hold it. The table itself is left out,
    /// or it would vouch for itself.
    static func literals() -> [String: Set<String>] {
        let re = try! NSRegularExpression(pattern: #""(_[a-z][a-z0-9_.]*)""#)
        var found: [String: Set<String>] = [:]
        let files = FileManager.default.enumerator(at: sourcesRoot, includingPropertiesForKeys: nil)!.compactMap { $0 as? URL }
        for url in files where url.pathExtension == "swift" && url.lastPathComponent != "VaultItems.swift" {
            guard let text = try? String(contentsOf: url, encoding: .utf8) else { continue }
            for m in re.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
                found[String(text[Range(m.range(at: 1), in: text)!]), default: []].insert(url.lastPathComponent)
            }
        }
        return found
    }

    @Test func theScanFindsTheSourcesAtAll() {
        // Positive control: a scan that reads nothing would pass every other test here.
        let l = Self.literals()
        #expect(l["_policy"] != nil && l["_audit"] != nil && l["_receipts"] != nil)
        #expect(FileManager.default.fileExists(atPath: Self.sourcesRoot.appendingPathComponent("hushporter/Keychain.swift").path))
    }

    /// String literals that start with `_` but are not keychain accounts: Cloudflare Pages' `_headers` and `_redirects`
    /// files and its `_routes.json` and `_worker.js` (the preview site), npm's `_auth` field in the scanner catalog, and the import catalog's field names for Postman exports
    /// (`_postman_variable_scope`) and Insomnia exports (`_type`). Named here so any new one still fails the test.
    static let notAccounts: Set<String> = ["_headers", "_redirects", "_routes.json", "_worker.js", "_auth", "_postman_variable_scope", "_type"]

    @Test func everyAccountStringInTheSourcesIsClassified() {
        let known = Set(VaultItems.classified.map(\.name))
        for (name, files) in Self.literals() where !Self.notAccounts.contains(name) {
            #expect(known.contains(name), "\(name) (in \(files.sorted().joined(separator: ", "))) is missing from VaultItems.classified")
        }
    }

    @Test func noClassifiedAccountIsStale() {
        // The three accounts of the recovery feature are named by the table before any code writes them.
        let notYetWritten: Set<String> = ["_recovery", "_backup_state", "_incident"]
        let used = Set(Self.literals().keys)
        for a in VaultItems.classified where !notYetWritten.contains(a.name) {
            #expect(used.contains(a.name), "\(a.name) is in the table but no source uses it")
        }
    }

    @Test func theTableHasNoDuplicatesAndTheSpecRows() {
        let names = VaultItems.classified.map(\.name)
        #expect(Set(names).count == names.count)
        #expect(names.allSatisfy { $0.hasPrefix("_") })
        func backed(_ a: String) -> Bool? { VaultItems.isBackedUp(a) }
        for yes in ["_policy", "_honey", "_team", "_team_local", "_receipts", "_receipts_head", "_recovery"] { #expect(backed(yes) == true, "\(yes)") }
        for no in ["_session", "_audit", "_store_root", "_store_counter", "_backup_state", "_incident"] { #expect(backed(no) == false, "\(no)") }
        #expect(backed("GITHUB_TOKEN") == true && backed("HUSHPORTER_RELAY_CI") == true)
        #expect(backed("_nobody_knows_this") == nil)
    }

    @Test func theInstallCheckNamesUnknownAccounts() {
        #expect(VaultItems.unknown(in: ["A_KEY", "_policy", "_session", "_zz_new", "_aa_new"]) == ["_aa_new", "_zz_new"])
        #expect(VaultItems.unknown(in: ["A_KEY", "_policy"]).isEmpty)
        #expect(VaultItems.backedUpAccounts.contains("_recovery") && !VaultItems.backedUpAccounts.contains("_audit"))
    }
}
