import Foundation
import Testing
@testable import GateCore

/// H3: the approval link approves, and argv is readable by every process (`ps -axww`), so it goes on stdin only.
struct NotifyTests {
    @Test func linkOnStdinOnly() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-notify-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let script = dir.appendingPathComponent("notify.sh")
        try "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"\(dir.path)/argv\"\ncat > \"\(dir.path)/stdin\"\n".write(to: script, atomically: true, encoding: .utf8)
        chmod(script.path, 0o700)
        let link = "http://127.0.0.1:1/_hushporter/approve/\(UUID().uuidString)"
        Server.notify(script.path, summary: "GET api.example.test/v1 with KEY", link: link)
        for _ in 0..<50 where !FileManager.default.fileExists(atPath: dir.appendingPathComponent("stdin").path) { usleep(100_000) }
        usleep(100_000)
        let argv = try String(contentsOf: dir.appendingPathComponent("argv"), encoding: .utf8)
        let stdin = try String(contentsOf: dir.appendingPathComponent("stdin"), encoding: .utf8)
        #expect(argv == "GET api.example.test/v1 with KEY\n")
        #expect(!argv.contains("_hushporter/approve"))
        #expect(stdin == link + "\n")
    }

    /// A notify command that never reads its stdin must not take the gate down with SIGPIPE.
    @Test func scriptThatIgnoresStdin() {
        for _ in 0..<20 { Server.notify("/usr/bin/true", summary: "s", link: String(repeating: "x", count: 200)) }
        usleep(300_000)
        for _ in 0..<5 { Server.notify("/usr/bin/true", summary: "s", link: "y") }
        #expect(Bool(true))
    }
}
