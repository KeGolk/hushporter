import Foundation
import Testing
@testable import VaultCore

/// Item 2c: the menu reads the log's last lines from the end, whatever the file's size, and gets the same lines the
/// whole-file read gave.
struct AuditTailTests {
    @Test func theTailIsTheLastLinesInOrder() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-tail-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        for n in [0, 1, 39, 40, 41, 5000] {
            let f = dir.appendingPathComponent("a\(n).jsonl")
            let lines = (0..<n).map { #"{"n":\#($0),"pad":"\#(String(repeating: "x", count: $0 % 700))"}"# }
            try Data(lines.map { $0 + "\n" }.joined().utf8).write(to: f)
            let h = try FileHandle(forReadingFrom: f)
            let got = Audit.tailLines(h, count: 40).map { String(decoding: $0, as: UTF8.self) }
            try h.close()
            #expect(got == Array(lines.suffix(40)), "\(n) lines")
        }
    }
}
