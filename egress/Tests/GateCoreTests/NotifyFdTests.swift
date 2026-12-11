import Darwin
import Foundation
import Testing
@testable import GateCore

extension DescriptorTests {
    /// The notify child gets stdin, stdout and stderr only: never the gate's listening socket or an agent's connection.
    @Test func theNotifyChildInheritsNoGateDescriptor() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-notify-fd-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let out = dir.appendingPathComponent("fds"), script = dir.appendingPathComponent("notify")
        // Lists every internet socket the child holds, whatever its descriptor number (lsof on its own pid).
        try "#!/bin/sh\nread -r link\n/usr/sbin/lsof -a -p $$ -i -F n 2>/dev/null | /usr/bin/grep '^n' > '\(out.path).tmp'; /bin/mv '\(out.path).tmp' '\(out.path)'\n"
            .write(to: script, atomically: true, encoding: .utf8)
        chmod(script.path, 0o755)
        // A gate-like listening socket, open without close-on-exec, as Network's sockets are to Process.
        let s = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(s) }
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        #expect(listen(s, 4) == 0)
        func listed() async throws -> String {
            for _ in 0..<100 where !FileManager.default.fileExists(atPath: out.path) { try await Task.sleep(for: .milliseconds(50)) }
            defer { try? FileManager.default.removeItem(at: out) }
            return (try? String(contentsOf: out, encoding: .utf8)) ?? "missing"
        }
        // Positive control: a bare posix_spawn passes the socket on, and the script sees it.
        var pid: pid_t = 0
        let argv: [UnsafeMutablePointer<CChar>?] = [strdup(script.path), nil]
        defer { argv.forEach { free($0) } }
        #expect(posix_spawn(&pid, script.path, nil, nil, argv, environ) == 0)
        var st: Int32 = 0; waitpid(pid, &st, 0)
        #expect(try await listed().contains("n"), "the control did not see the inherited socket")
        // Foundation's Process (2026-10-29: it spawns with every other descriptor closed) gives the notify child none.
        Server.notify(script.path, summary: "test", link: "http://127.0.0.1/approve/x")
        let fds = try await listed()
        #expect(fds.isEmpty, "the notify child holds internet sockets: \(fds.split(separator: "\n").joined(separator: " "))")
    }
}
