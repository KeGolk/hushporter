import Darwin
import Foundation
import Testing
@testable import VaultCore

// hushporter must never start itself, its import helper or zxcvbn.js from a path built on argv[0]: whoever execs the binary
// chooses argv[0] (`exec -a /tmp/x/hushporter /usr/local/libexec/hushporter/hushporter ...`). SelfPath reads the kernel.

private final class SelfPathLocator {}

/// The debug `hushporter` next to the test bundle.
private var builtHushporter: URL? {
    let u = Bundle(for: SelfPathLocator.self).bundleURL.deletingLastPathComponent().appendingPathComponent("hushporter")
    return FileManager.default.isExecutableFile(atPath: u.path) ? u : nil
}

/// Starts `exe` with posix_spawn and an argv[0] of our choosing (Process cannot), waits, returns status and stdout.
private func spawnWithArgv0(_ exe: String, argv0: String, args: [String], env: [String: String]) throws -> (status: Int32, out: String) {
    var fds: [Int32] = [0, 0]
    guard pipe(&fds) == 0 else { throw POSIXError(.EIO) }
    var actions: posix_spawn_file_actions_t?
    posix_spawn_file_actions_init(&actions)
    defer { posix_spawn_file_actions_destroy(&actions) }
    posix_spawn_file_actions_adddup2(&actions, fds[1], 1)
    posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)
    posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
    posix_spawn_file_actions_addclose(&actions, fds[0])
    let argv: [UnsafeMutablePointer<CChar>?] = ([argv0] + args).map { strdup($0) } + [nil]
    let envp: [UnsafeMutablePointer<CChar>?] = env.map { strdup("\($0.key)=\($0.value)") } + [nil]
    defer { argv.forEach { free($0) }; envp.forEach { free($0) } }
    // Only the three descriptors above reach the child: without CLOEXEC_DEFAULT it would also hold every socket that
    // tests running alongside have open, and keep a listener they just closed answering.
    var attr: posix_spawnattr_t?
    posix_spawnattr_init(&attr)
    defer { posix_spawnattr_destroy(&attr) }
    posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
    var pid: pid_t = 0
    let rc = posix_spawn(&pid, exe, &actions, &attr, argv, envp)
    close(fds[1])
    guard rc == 0 else { close(fds[0]); throw POSIXError(POSIXErrorCode(rawValue: rc) ?? .EIO) }
    let out = FileHandle(fileDescriptor: fds[0], closeOnDealloc: true).readDataToEndOfFile()
    var status: Int32 = 0
    waitpid(pid, &status, 0)
    let code = (status & 0x7f) == 0 ? (status >> 8) & 0xff : 128 + (status & 0x7f)
    return (code, String(decoding: out, as: UTF8.self))
}

/// A temp folder holding a planted `hushporter` and `hushporter-import-helper` that only touch a marker file.
private struct Planted {
    let base: URL, spoofDir: URL, marker: URL, home: URL
    init() throws {
        base = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("hp-selfpath-\(UUID().uuidString)").resolvingSymlinksInPath()
        spoofDir = base.appendingPathComponent("spoof")
        home = base.appendingPathComponent("home")
        marker = base.appendingPathComponent("PLANTED-PROGRAM-RAN")
        let fm = FileManager.default
        try fm.createDirectory(at: spoofDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.createDirectory(at: home.appendingPathComponent("scan"), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        for name in ["hushporter", "hushporter-import-helper"] {
            let f = spoofDir.appendingPathComponent(name)
            try "#!/bin/sh\n/usr/bin/touch '\(marker.path)'\nexit 1\n".write(to: f, atomically: true, encoding: .utf8)
            chmod(f.path, 0o755)
        }
        // One ordinary file, so `find` has something to hand to a helper. Made-up, not a key shape.
        try "EXAMPLE_SETTING=hello\n".write(to: home.appendingPathComponent("scan/notes.txt"), atomically: true, encoding: .utf8)
    }
    var env: [String: String] { ["HUSHPORTER_TEST_HOME": home.path, "HOME": home.path, "PATH": "/usr/bin:/bin"] }
    func remove() { try? FileManager.default.removeItem(at: base) }
}

struct SelfPathTests {
    @Test func sudoGetsExactlyTheBareEnvironment() {
        let e = SudoEnv.askpass("/usr/local/libexec/hushporter/hushporter", home: "/Users/someone", user: "someone")
        #expect(e == ["PATH": "/usr/bin:/bin", "HOME": "/Users/someone", "USER": "someone",
                      "SUDO_ASKPASS": "/usr/local/libexec/hushporter/hushporter"])
        #expect(e["DISPLAY"] == nil && e["DYLD_INSERT_LIBRARIES"] == nil)
    }

    @Test func releaseAcceptsOnlyTheInstalledPath() {
        #expect(SelfPath.accept(running: SelfPath.installed, debug: false) == SelfPath.installed)
        #expect(SelfPath.accept(running: "/tmp/x/hushporter", debug: false) == nil)
        #expect(SelfPath.accept(running: "/Users/someone/hushporter/native/.build/release/hushporter", debug: false) == nil)
        #expect(SelfPath.accept(running: SelfPath.installed + "-other", debug: false) == nil)
        #expect(SelfPath.accept(running: nil, debug: false) == nil)
        #expect(SelfPath.accept(running: nil, debug: true) == nil)
        #expect(SelfPath.accept(running: "relative/hushporter", debug: true) == nil)
        #expect(SelfPath.accept(running: "/tmp/build/hushporter", debug: true) == "/tmp/build/hushporter")
        #expect(SelfPath.installedFolder == "/usr/local/libexec/hushporter")
    }

    @Test func debugBuildIsTheKernelsPathOfThisProcess() throws {
        let kernel = try #require(Proc.realPath(getpid()))
        #expect(SelfPath.running == URL(fileURLWithPath: kernel).resolvingSymlinksInPath().path)
        #expect(SelfPath.executable == SelfPath.running)
        #expect(SelfPath.folder?.path == URL(fileURLWithPath: try #require(SelfPath.running)).deletingLastPathComponent().path)
    }

    /// The built binary, started with argv[0] in a temp folder, still names its real build path.
    @Test func spoofedArgv0DoesNotMoveTheBinarysOwnPath() throws {
        guard let exe = builtHushporter else { Issue.record("build the products first: swift build"); return }
        let p = try Planted()
        defer { p.remove() }
        let spoof = p.spoofDir.appendingPathComponent("hushporter").path
        let r = try spawnWithArgv0(exe.path, argv0: spoof, args: ["self-path-selftest"], env: p.env)
        let lines = r.out.split(separator: "\n").map(String.init)
        let real = exe.resolvingSymlinksInPath().path
        #expect(r.status == 0 && lines.count == 2, "exit \(r.status): \(r.out)")
        #expect(lines.first == real, "\(lines)")
        #expect(lines.last == (real as NSString).deletingLastPathComponent)
        #expect(!r.out.contains(p.spoofDir.path))
    }

    /// `find` starts the import helper. With argv[0] pointing into a folder with a planted helper, the planted one must
    /// never run: the real sibling of the build does, and the scan completes.
    @Test func spoofedArgv0DoesNotStartAPlantedHelper() throws {
        guard let exe = builtHushporter else { Issue.record("build the products first: swift build"); return }
        let p = try Planted()
        defer { p.remove() }
        let spoof = p.spoofDir.appendingPathComponent("hushporter").path
        let r = try spawnWithArgv0(exe.path, argv0: spoof, args: ["find", "--folders", p.home.appendingPathComponent("scan").path, "--json"], env: p.env)
        #expect(!FileManager.default.fileExists(atPath: p.marker.path), "the planted program next to argv[0] ran")
        // The real helper answered: find exits 0 (nothing found) or 1 (found), never 70 (the reader stopped).
        #expect(r.status == 0 || r.status == 1, "exit \(r.status): \(r.out)")
        #expect(r.out.contains("\"scanned\""), "\(r.out)")
    }

    @Test func plantedProgramRunsWhenStartedDirectly() throws {
        // Positive control: the planted program does create the marker when something does start it.
        let p = try Planted()
        defer { p.remove() }
        let r = try spawnWithArgv0(p.spoofDir.appendingPathComponent("hushporter-import-helper").path, argv0: "x", args: [], env: [:])
        #expect(r.status == 1 && FileManager.default.fileExists(atPath: p.marker.path))
    }
}

/// Source rules (2026-12-08): no path from argv[0]; askpass, plist and agent-config paths only from SelfPath or the
/// installed constants; the Stand-in harness switch only in debug code.
struct SelfPathSourceTests {
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()

    struct Line { let file: String; let number: Int; let text: String; let inDebug: Bool }

    /// Every Swift line under the three source trees, comments dropped, with whether it sits inside `#if DEBUG`.
    static func lines() throws -> [Line] {
        var out: [Line] = []
        for tree in ["native/Sources", "egress/Sources", "mcp/Sources"] {
            let dir = root.appendingPathComponent(tree)
            guard let e = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil) else { continue }
            for case let u as URL in e where u.pathExtension == "swift" {
                out += scan(try String(contentsOf: u, encoding: .utf8), file: u.path.replacingOccurrences(of: root.path + "/", with: ""))
            }
        }
        return out
    }

    static func scan(_ source: String, file: String) -> [Line] {
        var out: [Line] = []
        var stack: [Bool] = []   // per #if: is it a DEBUG branch
        for (i, raw) in source.components(separatedBy: "\n").enumerated() {
            let t = raw.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("#if ") { stack.append(t == "#if DEBUG"); continue }
            if t.hasPrefix("#else") || t.hasPrefix("#elseif") { if !stack.isEmpty { stack[stack.count - 1] = false }; continue }
            if t.hasPrefix("#endif") { _ = stack.popLast(); continue }
            if t.hasPrefix("//") { continue }
            let code = t.range(of: " //").map { String(t[..<$0.lowerBound]) } ?? t
            out.append(Line(file: file, number: i + 1, text: code, inDebug: stack.contains(true)))
        }
        return out
    }

    static func argv0Uses(_ ls: [Line]) -> [String] {
        let re = try! NSRegularExpression(pattern: #"CommandLine\.arguments(\[0\]|\.first\b(?!Index))|ProcessInfo\.processInfo\.arguments(\[0\]|\.first\b(?!Index))|Bundle\.main\.executable"#)
        return ls.filter { re.firstMatch(in: $0.text, range: NSRange($0.text.startIndex..., in: $0.text)) != nil }.map { "\($0.file):\($0.number)" }
    }

    /// An askpass env var, a plist ProgramArguments, or an agent-config server path must be set from SelfPath, the
    /// installed constants, or a fixed /usr/local/libexec/hushporter path, on the same line.
    /// The sinks: an askpass env var; a plist ProgramArguments; the path of a sibling we install (hushporter-mcp written
    /// into agent configs, hushporter-gate, the import helper).
    static let sinkPattern = #"(SUDO|SSH|GIT)_ASKPASS"\]? *[:=]|"ProgramArguments" *:|/hushporter-(mcp|gate)\b|appendingPathComponent\("hushporter-(import-helper|mcp|gate)"\)"#
    static func pathWrites(_ ls: [Line]) -> [String] {
        let sink = try! NSRegularExpression(pattern: sinkPattern)
        let ok = ["SelfPath.", "Handover.installed", "\"/usr/local/libexec/hushporter/"]
        // Named allow-list: the sudo environment builder, whose callers pass SelfPath or Handover.installed (checked below).
        let allowed = ["native/Sources/VaultCore/SudoEnv.swift"]
        return ls.filter { l in
            sink.firstMatch(in: l.text, range: NSRange(l.text.startIndex..., in: l.text)) != nil && !ok.contains { l.text.contains($0) }
                && !allowed.contains(l.file)
        }.map { "\($0.file):\($0.number): \($0.text)" }
    }

    /// Every sudo we start gets its whole environment from SudoEnv.askpass, within a few lines of starting it.
    static func sudoWithoutBareEnv(_ ls: [Line]) -> [String] {
        let start = try! NSRegularExpression(pattern: #"(fileURLWithPath:|runQuiet\() *"/usr/bin/sudo""#)
        return ls.indices.filter { i in
            start.firstMatch(in: ls[i].text, range: NSRange(ls[i].text.startIndex..., in: ls[i].text)) != nil
                && !ls[i..<min(ls.count, i + 8)].contains { $0.file == ls[i].file && $0.text.contains("SudoEnv.askpass(") }
        }.map { "\(ls[$0].file):\(ls[$0].number)" }
    }

    static func harnessOutsideDebug(_ ls: [Line]) -> [String] {
        ls.filter { $0.text.contains("HUSHPORTER_STANDIN_HARNESS") && !$0.inDebug }.map { "\($0.file):\($0.number)" }
    }

    @Test func noPathIsBuiltFromArgv0() throws {
        let hits = Self.argv0Uses(try Self.lines())
        #expect(hits.isEmpty, "argv[0] used for a path: \(hits)")
    }

    @Test func pathsOtherProgramsRunComeFromSelfPathOrTheInstalledConstant() throws {
        let ls = try Self.lines()
        let hits = Self.pathWrites(ls)
        #expect(hits.isEmpty, "\(hits)")
        // The sinks are really there to check (a regex that matches nothing would pass silently).
        let sink = try NSRegularExpression(pattern: Self.sinkPattern)
        #expect(ls.filter { sink.firstMatch(in: $0.text, range: NSRange($0.text.startIndex..., in: $0.text)) != nil }.count >= 3)
    }

    @Test func everySudoWeStartGetsTheBareEnvironment() throws {
        let ls = try Self.lines()
        #expect(Self.sudoWithoutBareEnv(ls).isEmpty, "\(Self.sudoWithoutBareEnv(ls))")
        #expect(ls.filter { $0.text.contains("SudoEnv.askpass(") }.count >= 2, "the sudo sites moved; update this test")
        let planted = Self.scan("""
        p.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        p.environment = ProcessInfo.processInfo.environment
        """, file: "planted.swift")
        #expect(Self.sudoWithoutBareEnv(planted) == ["planted.swift:1"])
    }

    @Test func standinHarnessSwitchIsDebugOnly() throws {
        let ls = try Self.lines()
        #expect(Self.harnessOutsideDebug(ls).isEmpty, "\(Self.harnessOutsideDebug(ls))")
        #expect(ls.contains { $0.text.contains("HUSHPORTER_STANDIN_HARNESS") && $0.inDebug }, "the switch moved; update this test")
    }

    /// Positive controls: each rule fails on a planted line.
    @Test func theRulesCatchPlantedLines() {
        let bad = """
        let a = URL(fileURLWithPath: CommandLine.arguments[0])
        let b = CommandLine.arguments.first!
        env["SUDO_ASKPASS"] = URL(fileURLWithPath: someArg).path
        let server = home + "/bin/hushporter-mcp"
        let h = ProcessInfo.processInfo.environment["HUSHPORTER_STANDIN_HARNESS"]
        #if DEBUG
        let fine = ProcessInfo.processInfo.environment["HUSHPORTER_STANDIN_HARNESS"]
        #else
        let alsoBad = ProcessInfo.processInfo.environment["HUSHPORTER_STANDIN_HARNESS"]
        #endif
        // CommandLine.arguments[0] in a comment is fine
        let i = CommandLine.arguments.firstIndex(of: "--config")
        env["SUDO_ASKPASS"] = SelfPath.executable
        """
        let ls = Self.scan(bad, file: "planted.swift")
        #expect(Self.argv0Uses(ls) == ["planted.swift:1", "planted.swift:2"])
        #expect(Self.pathWrites(ls).map { $0.prefix(15) } == ["planted.swift:3", "planted.swift:4"])
        #expect(Self.harnessOutsideDebug(ls) == ["planted.swift:5", "planted.swift:9"])
    }
}
