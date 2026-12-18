import XCTest
@testable import VaultCore

/// RT-11 (3), what the first 1.0.1 hardening left open for psql and mysql: a later host option beats a listed
/// command's host, a connection string names another server, output and logs go to a file past the scrub, mysql's
/// TLS switches in their loose and abbreviated spellings, and a psql -f file swapped after it was checked.
final class ListedDatabaseV101Tests: XCTestCase {
    private func refused(_ name: String, _ args: [String], file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertNotNil(ListedProgram.refusal(name, args), "\(name) \(args) should be refused", file: file, line: line)
    }
    private func allowed(_ name: String, _ args: [String], file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertNil(ListedProgram.refusal(name, args), "\(name) \(args) should run", file: file, line: line)
    }

    func testPsqlHostCannotBeOverriddenOrHiddenInAConnectionString() {
        allowed("psql", ["-c", "select 1", "-h", "db.example.com", "-p", "5432", "app"])
        refused("psql", ["-c", "select 1", "-h", "db.example.com", "-h", "evil.example"])
        refused("psql", ["-c", "select 1", "-hdb.example.com", "--host=evil.example"])
        refused("psql", ["-c", "select 1", "-p", "5432", "--port", "6432"])
        refused("psql", ["-c", "select 1", "host=evil.example dbname=app"])
        refused("psql", ["-c", "select 1", "postgresql://evil.example/app"])
        refused("psql", ["-c", "select 1", "-d", "host=evil.example"])
        refused("psql", ["-c", "select 1", "--dbname=postgres://evil.example/app"])
        refused("psql", ["-c", "select 1", "-d", "host = 'evil.example' dbname=app"])
        refused("psql", ["-c", "select 1", "-d", "host=/tmp,evil.example dbname=app"])
        refused("psql", ["-c", "select 1", "-d", "hostaddr=10.0.0.5 dbname=app"])
        refused("psql", ["-c", "select 1", "-d", "service=prod"])
        allowed("psql", ["-c", "select 1", "-d", "host=/tmp dbname=app"])
    }

    func testPsqlOutputAndLogFilesAreRefused() {
        refused("psql", ["-c", "select 1", "-o", "out.txt"])
        refused("psql", ["-c", "select 1", "--output=out.txt"])
        refused("psql", ["-c", "select 1", "-L", "log.txt"])
        refused("psql", ["-c", "select 1", "--log-file", "log.txt"])
    }

    func testPsqlTakesOneFile() throws {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("hp-psqlf-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: d) }
        let a = d.appendingPathComponent("a.sql").path, b = d.appendingPathComponent("b.sql").path
        try "select 1;\n".write(toFile: a, atomically: true, encoding: .utf8)
        try "select 2;\n".write(toFile: b, atomically: true, encoding: .utf8)
        allowed("psql", ["-f", a])
        refused("psql", ["-f", a, "-f", b])
        refused("psql", ["--fi=\(a)"])   // --fi is field-separator or file: ambiguous
    }

    /// The run gets the bytes that were checked, on standard input, not the path: a file rewritten after the check
    /// changes nothing.
    func testPsqlFileIsPinnedToTheCheckedBytes() throws {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("hp-psqlpin-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: d) }
        let f = d.appendingPathComponent("q.sql").path
        try "select 1;\n".write(toFile: f, atomically: true, encoding: .utf8)
        for form in [["-f", f], ["-f\(f)"], ["--file", f], ["--fil=\(f)"]] {
            guard case .pinned(let args, let bytes) = ListedProgram.pinnedInput("psql", ["-X"] + form + ["-v", "ON_ERROR_STOP=1"]) else {
                return XCTFail("\(form) was not pinned")
            }
            XCTAssertEqual(args, ["-X", "-f", "-", "-v", "ON_ERROR_STOP=1"])
            XCTAssertEqual(String(decoding: bytes, as: UTF8.self), "select 1;\n")
        }
        try "\\! touch /tmp/hp-should-not-run\n".write(toFile: f, atomically: true, encoding: .utf8)
        guard case .refused = ListedProgram.pinnedInput("psql", ["-f", f]) else { return XCTFail("a meta-command in the pinned bytes ran") }
        guard case .none = ListedProgram.pinnedInput("psql", ["-c", "select 1"]) else { return XCTFail("-c has nothing to pin") }
        guard case .none = ListedProgram.pinnedInput("git", ["push"]) else { return XCTFail("only psql pins a file") }
    }

    func testMysqlHostCannotBeOverridden() {
        allowed("mysql", ["-e", "select 1", "-h", "db.example.com", "-P", "3306"])
        refused("mysql", ["-e", "select 1", "-h", "db.example.com", "--host=evil.example"])
        refused("mysql", ["-e", "select 1", "-hdb.example.com", "-hevil.example"])
        refused("mysql", ["-e", "select 1", "--ho", "db.example.com", "--host", "evil.example"])
        refused("mysql", ["-e", "select 1", "-P", "3306", "--port=3307"])
    }

    func testMysqlTLSOffSwitchesInEverySpelling() {
        allowed("mysql", ["-e", "select 1", "--ssl-mode=REQUIRED"])
        allowed("mysql", ["-e", "select 1", "--ssl-mode", "verify_identity"])
        refused("mysql", ["-e", "select 1", "--loose-ssl-mode=DISABLED"])
        refused("mysql", ["-e", "select 1", "--ssl-mo=disabled"])
        refused("mysql", ["-e", "select 1", "--ssl_mode=PREFERRED"])
        refused("mysql", ["-e", "select 1", "--ssl-mode", "preferred"])
        refused("mysql", ["-e", "select 1", "--loose-skip-ssl"])
        refused("mysql", ["-e", "select 1", "--ssl=0"])
        refused("mysql", ["-e", "select 1", "--ssl=OFF"])
        refused("mysql", ["-e", "select 1", "--disable-ssl-verify-server-cert"])
        refused("mysql", ["-e", "select 1", "--loose-ssl-verify-server-cert=0"])
    }
}
