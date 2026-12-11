import Foundation
import Security
import VaultCore

/// `find [--quick | --folders PATH...] [--json]` (S72, spec section 7): keys and passwords sitting in plain files. One line
/// per finding (place, kind, suggested name, status, short fingerprint) and a summary; never a value. No flag means
/// everything: the known places, then the whole home folder. No Touch ID, since only names are shown. Every file is searched
/// inside the sandboxed helper; this process only walks and reads bytes. Exit 1 when anything new is found.
enum FindCommand {
    static let usage = "usage: hushporter find [--quick | --folders PATH...] [--json]"

    /// The sandboxed reader: the installed one, or the one next to this binary. A debug build prefers its sibling, since an
    /// installed helper from an older build does not know the `find` request.
    static var helper: URL? {
        let installed = URL(fileURLWithPath: SelfPath.installedFolder).appendingPathComponent("hushporter-import-helper")
        // Next to this build as the kernel sees it, never next to argv[0]. In release that is the installed folder or nothing.
        let sibling = SelfPath.folder?.appendingPathComponent("hushporter-import-helper")
        #if DEBUG
        return [sibling, installed].compactMap { $0 }.first { FileManager.default.isExecutableFile(atPath: $0.path) }
        #else
        return [installed, sibling].compactMap { $0 }.first { FileManager.default.isExecutableFile(atPath: $0.path) }
        #endif
    }

    static func run(_ args: [String]) -> Never {
        var scope = FindScope.everything
        var json = false
        var folders: [String] = []
        var quick = false, takingFolders = false
        for a in args {
            switch a {
            case "--quick": quick = true; takingFolders = false
            case "--json": json = true; takingFolders = false
            case "--folders": takingFolders = true
            default:
                guard takingFolders, !a.hasPrefix("--") else { fail(usage, code: 64) }
                folders.append(a)
            }
        }
        if takingFolders && folders.isEmpty { fail(usage, code: 64) }
        if quick && !folders.isEmpty { fail(usage, code: 64) }
        if quick { scope = .quick } else if !folders.isEmpty { scope = .folders(folders) }

        var home = FileManager.default.homeDirectoryForCurrentUser.path
        var decoys: [String] = []
        #if DEBUG
        // Tests: a made-up HOME, and decoys only from the test state folder, never from the keychain.
        if let h = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_HOME"] {
            home = h
            if ProcessInfo.processInfo.environment["HUSHPORTER_TEST_STATE"] != nil { decoys = HoneyCommand.load().flatMap(\.hashes) }
        } else { decoys = HoneyCommand.load().flatMap(\.hashes) }
        #else
        decoys = HoneyCommand.load().flatMap(\.hashes)
        #endif

        guard let helper else {
            fail("hushporter-import-helper is not next to hushporter or in /usr/local/libexec/hushporter. The scanner searches files only inside it. Run ./install.sh.", code: 69)
        }
        // A key for this run's fingerprints: rows that hold the same value share a fingerprint, and it means nothing on any
        // other Mac or in any other run. The stored scan key (spec section 5) comes with the Scanner's review.
        var key = Data(count: 32)
        let made = key.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard made == errSecSuccess else { fail("could not make a scan key", code: 70) }
        let scanKey = key

        let result: FindScan.Result
        do {
            result = try FindScan.run(home: home, scope: scope, key: scanKey) { files in
                guard case .found(let r) = try ImportHelper.run(.find(files: files, key: scanKey, decoys: decoys), helper: helper) else {
                    throw ImportError.reader("The reader gave an answer that is not a list of findings.")
                }
                return r
            }
        } catch {
            fail("find: \(error)", code: 70)
        }
        if json {
            do { FileHandle.standardOutput.write(try FindReport.json(result.findings, result.stats)) } catch { fail("find: could not write the result", code: 70) }
            print("")
        } else {
            for f in result.findings { print(FindReport.line(f)) }
            print(FindReport.summary(result.findings))
            print(FindReport.scanned(result.stats))
        }
        exit(FindReport.exitCode(result.findings))
    }
}
