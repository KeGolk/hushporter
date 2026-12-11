import Foundation
import Testing
@testable import VaultCore

/// Builds a log the way `Audit.log` does: each line carries the hash of the one before.
func chainedLog(_ n: Int, legacy: Int = 0) -> (Data, Audit.Head) {
    var out = Data()
    for i in 0..<legacy { out += Data("{\"kind\":\"old\(i)\",\"outcome\":\"allowed\",\"at\":\"2026-10-01T00:00:00Z\"}\n".utf8) }
    var last: Data? = out.isEmpty ? nil : Data(out.split(separator: 0x0A).last!) + [0x0A]
    for i in 0..<n {
        var e = Audit.Entry(kind: "run", key: "K\(i)", outcome: "allowed")
        e.prev = last.map(Audit.sha256) ?? "start"
        let line = (try! JSONEncoder().encode(e)) + [0x0A]
        out += line; last = line
    }
    return (out, Audit.Head(end: out.count, hash: Audit.sha256(last!), mac: "ok"))
}

func good(_ h: Audit.Head) -> Bool { h.mac == "ok" }

@Test func anIntactChainVerifies() {
    let (d, h) = chainedLog(5, legacy: 3)
    let v = Audit.verify(d, head: h, checkMac: good)
    #expect(v.ok && v.lines == 8 && v.legacy == 3 && v.signedThrough == 8)
}

@Test func editsRemovalsAndInsertionsBreakTheChain() {
    let (d, h) = chainedLog(5)
    var lines = d.split(separator: 0x0A).map { Data($0) }
    var edited = lines; edited[2] = Data(String(decoding: edited[2], as: UTF8.self).replacingOccurrences(of: "K2", with: "XX").utf8)
    #expect(Audit.verify(Data(edited.joined(separator: [0x0A])) + [0x0A], head: h, checkMac: good).brokenAt == 4)
    var removed = lines; removed.remove(at: 1)
    #expect(Audit.verify(Data(removed.joined(separator: [0x0A])) + [0x0A], head: h, checkMac: good).brokenAt == 2)
    lines.insert(Data(#"{"kind":"run","outcome":"allowed"}"#.utf8), at: 3)
    #expect(Audit.verify(Data(lines.joined(separator: [0x0A])) + [0x0A], head: h, checkMac: good).brokenAt == 4)
}

@Test func truncationAndAForgedHeadAreCaught() {
    let (d, h) = chainedLog(5)
    let cut = Data(d.split(separator: 0x0A).dropLast(2).joined(separator: [0x0A])) + [0x0A]
    #expect(Audit.verify(cut, head: h, checkMac: good).headProblem?.contains("lines were removed") == true)
    #expect(Audit.verify(d, head: h, checkMac: { _ in false }).headProblem == "the head's signature is not ours")
    #expect(Audit.verify(d, head: nil, checkMac: good).headProblem == "the signed head is missing")
}

@Test func linesAfterTheHeadAreChainedButUnsigned() {
    let (d, h) = chainedLog(3)
    var e = Audit.Entry(kind: "rejected", key: "K", outcome: "failed")
    e.prev = Audit.sha256(Data(d.split(separator: 0x0A).last!) + [0x0A])
    let more = d + (try! JSONEncoder().encode(e)) + [0x0A]
    let v = Audit.verify(more, head: h, checkMac: good)
    #expect(v.ok && v.lines == 4 && v.signedThrough == 3)
}

@Test func logWritesAChainThatVerifies() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-audit-\(UUID().uuidString)")
    setenv("HUSHPORTER_TEST_STATE", dir.path, 1)
    defer { unsetenv("HUSHPORTER_TEST_STATE"); try? FileManager.default.removeItem(at: dir) }
    Audit.headSigner = { _ in Data([1, 2, 3]) }
    defer { Audit.headSigner = nil }
    for i in 0..<4 { Audit.log(.init(kind: "run", key: "K\(i)", outcome: "allowed")) }
    let d = try Data(contentsOf: dir.appendingPathComponent("audit.jsonl"))
    let h = try JSONDecoder().decode(Audit.Head.self, from: Data(contentsOf: dir.appendingPathComponent("audit.head")))
    let v = Audit.verify(d, head: h) { $0.mac == "010203" }
    #expect(v.ok && v.lines == 4 && v.signedThrough == 4)
}
