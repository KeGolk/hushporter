import XCTest
@testable import VaultCore

/// Regressions the 1.0.1 hardening brought in, each pinned by a test that failed on the first 1.0.1 build.
final class ReleaseV101RegressionTests: XCTestCase {
    private func tempDir() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("hp-v101-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: d) }
        return d.resolvingSymlinksInPath()
    }

    private func write(_ url: URL, _ text: String, exec: Bool) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try text.write(to: url, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: exec ? 0o755 : 0o644], ofItemAtPath: url.path)
    }

    /// An npm-installed CLI: `PREFIX/bin/wrangler` links to `PREFIX/lib/node_modules/wrangler/bin/wrangler.js`, which
    /// starts with `#!/usr/bin/env node`; node is in `PREFIX/bin`, not beside the real file.
    func testNpmCliFindsItsInterpreterFromWhereItReallyIs() throws {
        let prefix = try tempDir()
        let script = prefix.appendingPathComponent("lib/node_modules/wrangler/bin/wrangler.js")
        try write(script, "#!/usr/bin/env node\nconsole.log(1)\n", exec: true)
        try write(prefix.appendingPathComponent("bin/node"), "#!/bin/sh\n", exec: true)
        let link = prefix.appendingPathComponent("bin/wrangler")
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: script.path)
        XCTAssertEqual(SafeEnv.interpreterDirs(program: script.path, homes: []), [prefix.appendingPathComponent("bin").path])
        XCTAssertEqual(SafeEnv.interpreterDirs(program: link.path, homes: []), [prefix.appendingPathComponent("bin").path])
    }

    /// Outside node_modules the interpreter comes only from the fixed homes, never from the caller's PATH.
    func testInterpreterComesFromFixedHomesOnly() throws {
        let d = try tempDir()
        let script = d.appendingPathComponent("tool/run.py")
        try write(script, "#!/usr/bin/env -S python3 -u\nprint(1)\n", exec: true)
        let home = d.appendingPathComponent("home")
        try write(home.appendingPathComponent("python3"), "#!/bin/sh\n", exec: true)
        let planted = d.appendingPathComponent("planted")
        try write(planted.appendingPathComponent("python3"), "#!/bin/sh\n", exec: true)
        XCTAssertEqual(SafeEnv.interpreterDirs(program: script.path, homes: [home.path]), [home.path])
        XCTAssertEqual(SafeEnv.interpreterDirs(program: script.path, homes: []), [])
        // An absolute interpreter and a non-script need nothing.
        let sh = d.appendingPathComponent("abs.sh")
        try write(sh, "#!/bin/sh\necho\n", exec: true)
        XCTAssertEqual(SafeEnv.interpreterDirs(program: sh.path, homes: [home.path]), [])
        XCTAssertEqual(SafeEnv.interpreterDirs(program: "/usr/bin/true", homes: [home.path]), [])
    }

    /// git's pinned CA file must be a real one: an empty http.sslCAInfo made every HTTPS fetch under `hushporter run`
    /// fail with "error setting certificate verify locations".
    func testGitCAFileIsTheSystemBundle() throws {
        let env = ListedProgram.env("git")
        let n = Int(env["GIT_CONFIG_COUNT"] ?? "0") ?? 0
        let ca = (0..<n).first { env["GIT_CONFIG_KEY_\($0)"]?.lowercased() == "http.sslcainfo" }.flatMap { env["GIT_CONFIG_VALUE_\($0)"] }
        XCTAssertEqual(ca, "/etc/ssl/cert.pem")
        XCTAssertTrue(FileManager.default.isReadableFile(atPath: "/etc/ssl/cert.pem"))
    }

    /// A keychain that refuses the store counter makes `counter()` return UInt64.max (fail closed). Opening the store
    /// must then report a problem, not trap on `expected + 1`.
    func testRefusedCounterReportsInsteadOfTrapping() throws {
        let dir = try tempDir().appendingPathComponent("store")
        let keys = MemoryKeySource()
        try ItemStore(dir: dir, keys: keys).commit(StoreChange(put: []))
        keys.count = UInt64.max
        let s = try ItemStore(dir: dir, keys: keys)
        XCTAssertFalse(s.problems.isEmpty)
    }
}
