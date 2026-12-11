import Foundation
import Testing
@testable import VaultCore

@Suite struct AuditLinkTests {
    let dir: URL
    init() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("audit-link-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }
    func target() throws -> URL {
        let t = dir.appendingPathComponent("ivans-file.txt"); try Data("untouched\n".utf8).write(to: t); return t
    }

    /// The broker's audit log (audit.jsonl) appends in place too.
    @Test func theAuditLogIsNeverWrittenThroughALink() throws {
        let t = try target(), file = dir.appendingPathComponent("audit.jsonl"), head = dir.appendingPathComponent("audit.head")
        // Control: a plain log takes the line.
        Audit.log(.init(kind: "run", key: "K", outcome: "allowed"), file: file, headFile: head)
        #expect(((try? String(contentsOf: file, encoding: .utf8)) ?? "").split(separator: "\n").count == 1)
        try FileManager.default.removeItem(at: file)
        #expect(link(t.path, file.path) == 0)
        Audit.log(.init(kind: "run", key: "K", outcome: "allowed"), file: file, headFile: head)
        try FileManager.default.removeItem(at: file)
        #expect(symlink(t.path, file.path) == 0)
        Audit.log(.init(kind: "run", key: "K", outcome: "allowed"), file: file, headFile: head)
        #expect(try String(contentsOf: t, encoding: .utf8) == "untouched\n")
    }
}
