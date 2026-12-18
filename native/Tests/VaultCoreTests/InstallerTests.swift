import Foundation
import Testing

/// RT-03 (installer): sudo's askpass is never a file a program running as the user could write, and the files root
/// installs are the files hashed right after signing, before any panel waited. These run install.sh's own functions
/// (between its `rt03 begin` and `rt03 end` markers) with sh, never install.sh itself.
@Suite struct InstallerTests {
    static let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    /// HUSHPORTER_TEST_INSTALL_SH points at another install.sh (the fail-first run against the 1.0.1 base).
    static var script: String {
        let p = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_INSTALL_SH"] ?? repo.appendingPathComponent("install.sh").path
        return (try? String(contentsOfFile: p, encoding: .utf8)) ?? ""
    }
    static var block: String {
        let s = script
        guard let a = s.range(of: "# --- rt03 begin"), let b = s.range(of: "# --- rt03 end") else { return "" }
        return String(s[a.lowerBound..<b.lowerBound])
    }

    static func sh(_ body: String) -> (status: Int32, out: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", body]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        try? p.run(); p.waitUntilExit()
        return (p.terminationStatus, String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
    }

    static func temp() -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("hp-installer-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    @Test func askpassIsNeverAStagedFile() {
        let lines = Self.script.split(separator: "\n").filter { $0.contains("SUDO_ASKPASS=") && !$0.trimmingCharacters(in: .whitespaces).hasPrefix("#") }
        #expect(!lines.isEmpty)
        for l in lines {
            #expect(l.contains(#"SUDO_ASKPASS="$a""#), "\(l)")
            #expect(!l.contains("stage") && !l.contains("bin_path"), "\(l)")
        }
        // The only candidates are the installed build and the 0.2 askpass, each checked first.
        #expect(Self.script.contains(#"for a in "$dest/hushporter" "$legacy"; do"#))
        #expect(Self.script.contains(#"if trusted_askpass "$a"; then"#))
    }

    @Test func onlyARootOwnedValidlySignedFileMayAnswerSudo() throws {
        let block = Self.block
        try #require(!block.isEmpty, "no rt03 block in install.sh")
        let d = Self.temp()
        defer { try? FileManager.default.removeItem(at: d) }
        let mine = d.appendingPathComponent("hushporter").path
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: mine)
        let link = d.appendingPathComponent("link").path
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/usr/bin/true")
        func trusted(_ f: String) -> Int32 { Self.sh(block + "\ntrusted_askpass '\(f)'").status }
        #expect(trusted("/usr/bin/true") == 0)    // positive control: root-owned folders, Apple's signature
        #expect(trusted(mine) != 0)               // a copy the user owns
        #expect(trusted(link) != 0)               // a link the user made
        #expect(trusted(d.appendingPathComponent("missing").path) != 0)
    }

    /// The swap the audit found: a file in $stage replaced while the sudo panel waits. `rsudo` here swaps the file and
    /// then runs the root shell as the user (chown a no-op); the copy must be refused. Control: no swap gets past the
    /// hash check and stops only at the root-ownership check a user cannot pass.
    @Test func aFileSwappedWhileTheSudoPanelWaitsAbortsTheInstall() throws {
        let block = Self.block
        try #require(!block.isEmpty, "no rt03 block in install.sh")
        func run(swap: Bool) throws -> (Int32, String) {
            let d = Self.temp()
            defer { try? FileManager.default.removeItem(at: d) }
            let stage = d.appendingPathComponent("stage"), shim = d.appendingPathComponent("shim")
            try FileManager.default.createDirectory(at: stage.appendingPathComponent("new"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: shim, withIntermediateDirectories: true)
            try Data("built".utf8).write(to: stage.appendingPathComponent("new/hushporter"))
            for f in ["zxcvbn.js", "zxcvbn-LICENSE.txt"] {
                try FileManager.default.copyItem(at: Self.repo.appendingPathComponent("native/Resources/\(f)"), to: stage.appendingPathComponent(f))
            }
            try Data("#!/bin/sh\nexit 0\n".utf8).write(to: shim.appendingPathComponent("chown"))
            chmod(shim.appendingPathComponent("chown").path, 0o755)
            let tamper = swap ? "echo swapped > \"$stage/new/hushporter\"; " : ""
            let r = Self.sh("""
                set -eu
                stage='\(stage.path)'; dest=/nonexistent; legacy=/nonexistent; mod=/nonexistent/mod
                \(block)
                rsudo() { \(tamper)PATH='\(shim.path)':"$PATH" "$@"; }
                trap 'case "${rdir:-}" in /private/var/tmp/hushporter-install.*) rm -rf "$rdir";; esac' EXIT
                record
                echo "recorded $rdir"
                """)
            // The control's copy is left by the stopped run: remove it (only ours, by its prefix and our ownership).
            for m in (try? FileManager.default.contentsOfDirectory(atPath: "/private/var/tmp")) ?? [] where m.hasPrefix("hushporter-install.") {
                let p = "/private/var/tmp/" + m
                if (try? FileManager.default.attributesOfItem(atPath: p)[.ownerAccountID] as? Int) == Int(getuid()) { try? FileManager.default.removeItem(atPath: p) }
            }
            return r
        }
        let swapped = try run(swap: true)
        #expect(swapped.0 != 0)
        #expect(swapped.1.contains("a staged file changed before sudo"), "\(swapped.1)")
        let control = try run(swap: false)
        #expect(control.0 != 0)   // stops at the root-ownership check, which a test cannot pass
        #expect(!control.1.contains("changed before sudo") && control.1.contains("not root-owned"), "\(control.1)")
    }

    @Test func theHandoverAndTheInstallUseOnlyTheRootCopy() {
        let s = Self.script
        #expect(s.contains(#"new="$rdir/new/hushporter""#))
        #expect(s.contains(#""$dest/hushporter" handover "$new""#))
        #expect(!s.contains(#"handover "$stage"#))
        // Inside put's root shell: the 0400 record is root's, and every file still matches it.
        #expect(s.contains("shasum -a 256 -c EXPECTED"))
        #expect(s.contains("'root 400'"))
        // The hashes are taken before the first sudo panel of the install.
        let hashed = s.range(of: "expected=$(cd \"$stage\"")?.lowerBound, asked = s.range(of: "| rsudo sh -c")?.lowerBound
        #expect(hashed != nil && asked != nil && hashed! < asked!)
    }
}
