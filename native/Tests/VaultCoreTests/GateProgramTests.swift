import Foundation
import Testing
@testable import VaultCore

/// A gate reads on stdin which key goes to which host, so `run` never starts one, under whatever name it stands.
@Suite struct GateProgramTests {
    @Test func aGateIsKnownByItsName() {
        #expect(Program.isGate("/usr/local/libexec/hushporter/hushporter-gate"))
        #expect(Program.isGate("/tmp/build/hushporter-gate2"))
        #expect(Program.isGate("/tmp/Hushporter-Gate"))
        for other in ["/usr/bin/true", "/usr/local/libexec/hushporter/hushporter", "/tmp/hushporter-gate-notes", "/nowhere/at/all"] {
            #expect(!Program.isGate(other), "\(other)")
        }
    }

    @Test(arguments: [("hushporter-gate", true), ("hushporter-gate2", true), ("hushporter-gate-55554944abcdef", true),
                      ("com.example.tool", false), ("hushporter-gateway", false)])
    func aCopyUnderAnotherNameIsKnownByItsSignature(id: String, gate: Bool) throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("gate-name-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let copy = dir.appendingPathComponent("innocent")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: copy)
        let sign = Process()
        sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        sign.arguments = ["--force", "--sign", "-", "--identifier", id, copy.path]
        sign.standardError = FileHandle.nullDevice
        try sign.run(); sign.waitUntilExit()
        try #require(sign.terminationStatus == 0)
        #expect(Program.isGate(copy.path) == gate)
    }

    /// `gate` itself asks the policy about the gate program, so the policy must not refuse it.
    @Test func thePolicyStillAnswersForTheGate() {
        #expect(Program.refusal("/usr/local/libexec/hushporter/hushporter-gate") == nil)
    }
}
