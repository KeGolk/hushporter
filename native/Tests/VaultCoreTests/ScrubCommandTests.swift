import Foundation
import Testing

/// M6, by execution: the debug build cannot read the installed build's unlock window, so to it the vault is locked.
/// A key-shaped token in a tool result must still come back as its shape mark, with exit 0.
struct ScrubCommandTests {
    static let bin = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent(".build/debug/hushporter").path

    @Test(.enabled(if: FileManager.default.isExecutableFile(atPath: bin)))
    func lockedVaultStillScrubsShapes() throws {
        let token = "ghp_" + String(repeating: "Zq7", count: 12)
        let state = FileManager.default.temporaryDirectory.appendingPathComponent("hp-scrub-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: state) }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: Self.bin)
        p.arguments = ["scrub", "--stdin", "--if-unlocked"]
        p.environment = ["HUSHPORTER_TEST_STATE": state.path, "HOME": NSHomeDirectory()]
        let inp = Pipe(), out = Pipe()
        p.standardInput = inp; p.standardOutput = out
        try p.run()
        inp.fileHandleForWriting.write(Data(#"{"stdout":"token=\#(token) done","stderr":""}"#.utf8))
        try inp.fileHandleForWriting.close()
        let got = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        #expect(p.terminationStatus == 0)
        #expect(got == #"{"stdout":"token=[secret shape: github token] done","stderr":""}"#)
    }
}

extension ScrubCommandTests {
    /// P2: `scrub --decoys` checks decoys in the same call: a planted decoy gives exit 1 and its name, nothing else.
    @Test(.enabled(if: FileManager.default.isExecutableFile(atPath: bin)))
    func decoyCheckInTheSameCall() throws {
        let state = FileManager.default.temporaryDirectory.appendingPathComponent("hp-p2-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: state) }
        let env = ["HUSHPORTER_TEST_STATE": state.path, "HOME": NSHomeDirectory()]
        func run(_ args: [String], _ input: String = "") throws -> (Int32, String) {
            let p = Process(); p.executableURL = URL(fileURLWithPath: Self.bin); p.arguments = args; p.environment = env
            let inp = Pipe(), out = Pipe(); p.standardInput = inp; p.standardOutput = out
            try p.run(); inp.fileHandleForWriting.write(Data(input.utf8)); try inp.fileHandleForWriting.close()
            let o = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self); p.waitUntilExit()
            return (p.terminationStatus, o)
        }
        let file = state.appendingPathComponent("app.env").path
        _ = try run(["honeytoken", "plant", "env", file, "--name", "DECOY_KEY"])
        let decoy = try String(contentsOfFile: file, encoding: .utf8).split(separator: "=")[1].trimmingCharacters(in: .whitespacesAndNewlines)
        let (rc, out) = try run(["scrub", "--stdin", "--if-unlocked", "--decoys", "--where", "test"], #"{"stdout":"x \#(decoy) y"}"#)
        #expect(rc == 1 && out == "env:DECOY_KEY\n")
        let (rc2, out2) = try run(["scrub", "--stdin", "--if-unlocked", "--decoys", "--where", "test"], #"{"stdout":"nothing here"}"#)
        #expect(rc2 == 0 && out2 == #"{"stdout":"nothing here"}"#)
    }
}
