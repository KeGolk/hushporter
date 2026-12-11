import Foundation
import VaultCore

/// `hushporter import --sources` (import spec section 9): one line per source this Mac has, with how it would be
/// read and, for browsers read directly, how many logins they hold. Counts and app names only, so an agent can tell
/// the user what is possible without touching a file.
enum ImportCommand {
    static var helper: URL? {
        let installed = URL(fileURLWithPath: SelfPath.installedFolder).appendingPathComponent("hushporter-import-helper")
        // Next to this build as the kernel sees it, never next to argv[0]. In release that is the installed folder or nothing.
        let sibling = SelfPath.folder?.appendingPathComponent("hushporter-import-helper")
        #if DEBUG
        // Checks (HUSHPORTER_TEST_STATE set) run the helper built next to this binary, so they test the readers in this
        // tree and not whichever helper is installed. Compiled out of release: an installed build must never let an
        // environment variable put a helper from any other folder ahead of its own.
        if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"] != nil {
            return [sibling, installed].compactMap { $0 }.first { FileManager.default.isExecutableFile(atPath: $0.path) }
        }
        #endif
        return [installed, sibling].compactMap { $0 }.first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    /// `import FILE...`: password exports open the import panels with those files; anything else is a .env file, as
    /// before. Each file is recognised by its content in the helper, never by its name.
    @MainActor
    static func files(_ paths: [String]) -> Never {
        let urls = paths.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) }
        let exports = urls.filter(isExport)
        if exports.isEmpty { importFiles(paths) }
        guard exports.count == urls.count else { fail("import password exports and .env files in separate commands", code: 64) }
        ImportFlow.run(files: exports)
    }

    static func isExport(_ u: URL) -> Bool {
        guard let helper, let bytes = FileManager.default.contents(atPath: u.path), !bytes.isEmpty else { return false }
        if BitwardenEncrypted.isPasswordProtected(bytes) { return true }
        guard case .format(let f)? = try? ImportHelper.run(.detect(head: ImportDetect.head(bytes)), helper: helper) else { return false }
        return f != nil
    }

    static func sources() -> Never {
        let support = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        let found = ImportSources.detect(support: support, bitwardenCLI: Bitwarden.bw != nil,
                                         bitwardenLinked: Keychain.read(Sources.bitwardenMaster) != nil,
                                         onePasswordCLI: Program.resolve("op", path: "/opt/homebrew/bin:/usr/local/bin:/usr/bin") != nil)
        for s in found {
            var line = "\(s.app): \(s.method.rawValue)"
            if s.method == .direct { line += ", " + count(s) }
            if let n = s.note { line += " (\(n))" }
            print(line)
        }
        exit(0)
    }

    /// Logins with a password across the source's files, through the sandboxed helper. Passwords stay encrypted.
    static func count(_ s: ImportSource) -> String {
        guard let helper else { return "count after install" }
        var n = 0
        for f in s.loginData {
            guard let db = FileManager.default.contents(atPath: f.path) else { return "unreadable" }
            let wal = ((try? FileManager.default.attributesOfItem(atPath: f.path + "-wal"))?[.size] as? Int) ?? 0
            guard case .chromiumRows(let rows)? = try? ImportHelper.run(.chromium(db: db, walBytes: wal), helper: helper) else {
                return wal > 0 ? "quit the browser to count" : "unreadable"
            }
            n += rows.filter { !$0.neverSave && !$0.password.isEmpty }.count
        }
        return "\(n) login\(n == 1 ? "" : "s")"
    }
}
