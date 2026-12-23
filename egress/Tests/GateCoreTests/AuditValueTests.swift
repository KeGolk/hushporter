import Foundation
import Testing
@testable import GateCore

/// A caller that already holds a value can type it into the request's address. The gate's own log and the receipt log
/// must not keep it: a later agent, a backup or a pasted log would read it there. Every value here is random, and each
/// test first shows that the same search finds it when nothing takes it out.
@Suite(.serialized) struct AuditValueTests {
    /// Letters in both cases, so a host written in lower case is a different text; a `/` and a `?` as base64 and URLs have.
    let plain = "Zq" + (0..<30).map { _ in String("ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789".randomElement()!) }.joined()
    let key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })

    static func every(_ s: String, _ format: String = "%%%02X") -> String { s.utf8.map { String(format: format, $0) }.joined() }
    /// Every third character encoded, as no library writes it.
    static func some(_ s: String) -> String { s.utf8.enumerated().map { $0.offset % 3 == 0 ? String(format: "%%%02x", $0.element) : String(UnicodeScalar($0.element)) }.joined() }

    /// The text as anyone reading the log could turn it back: percent-decoded until nothing changes, in lower case.
    static func read(_ text: String) -> String {
        var t = text
        for _ in 0..<12 where t.contains("%") { t = t.split(separator: "\n").map { $0.split(separator: " ").map { String($0).removingPercentEncoding ?? String($0) }.joined(separator: " ") }.joined(separator: "\n") }
        return t.lowercased()
    }

    func ask(_ port: Int, _ target: String, _ auth: String = "") throws -> String {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var tv = timeval(tv_sec: 30, tv_usec: 0), one: Int32 = 1   // a busy Mac answers late; no test waits for this
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        let req = Data("GET \(target) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\(auth)\r\n".utf8)
        _ = req.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        var out = Data(), buf = [UInt8](repeating: 0, count: 65536)
        while true { let n = recv(fd, &buf, buf.count, 0); if n <= 0 { break }; out.append(contentsOf: buf[0..<n]) }
        return String(decoding: out, as: UTF8.self).components(separatedBy: "\r\n").first ?? ""
    }

    /// Sends one request whose target `typed` builds from the value, and gives the gate's log and the receipt log.
    func logs(value: String, clean: Bool, _ typed: (String) -> String) async throws -> (audit: String, receipts: String) {
        let up = try NoticeUpstream(), dir = try AuditFileTests.folder(), url = dir.appendingPathComponent("audit.log")
        let gate = try Gate(grants: [Grant(name: "GITHUB_TOKEN", value: value, hosts: ["api.example.test"])])
        let audit = Audit(url: url)
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: audit)
        if !clean { audit.clean = { $0 } }
        s.reportRejections = false
        s.testUpstream = "http://127.0.0.1:\(up.port)/{host}"
        let path = dir.appendingPathComponent("receipts.jsonl").path
        s.use(receipts: try Receipts(path: path, key: key, head: nil, sync: false))
        let port = try await s.start()
        defer { s.stop() }
        let auth = "Authorization: Bearer \(try #require(gate.placeholder(for: "GITHUB_TOKEN")))\r\n"
        #expect(try ask(port, typed(value), auth).hasPrefix("HTTP/1.1 "))
        let r = try String(contentsOfFile: path, encoding: .utf8).split(separator: "\n").compactMap {
            try JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any]
        }
        // Host and path side by side, as a reader would put them together.
        return (try String(contentsOf: url, encoding: .utf8), r.map { "\($0["host"] ?? "")\($0["path"] ?? "")" }.joined(separator: "\n"))
    }

    @Test(arguments: ["path", "query", "every", "twice", "four times", "some", "host", "host in lower case"])
    func noLogKeepsAValueTypedIntoTheAddress(_ how: String) async throws {
        let typed: (String) -> String = { v in
            switch how {
            case "path": "/api.example.test/repos/\(v)/x"
            case "query": "/api.example.test/repos?t=\(v)"
            case "every": "/api.example.test/repos/\(Self.every(v))"
            case "twice": "/api.example.test/repos/" + Self.every(v).replacingOccurrences(of: "%", with: "%25")
            case "four times": "/api.example.test/repos/" + Self.every(v).replacingOccurrences(of: "%", with: "%252525")
            case "some": "/api.example.test/repos/\(Self.some(v))"
            case "host": "/\(v).example.test/x"
            default: "/\(v.lowercased()).example.test/x"
            }
        }
        // Control: with nothing taken out, the same reading finds it (a query is cut from this log in any case).
        let raw = try await logs(value: plain, clean: false, typed)
        #expect(Self.read(raw.audit).contains(plain.lowercased()) == (how != "query"), "\(how)")
        let safe = try await logs(value: plain, clean: true, typed)
        #expect(!Self.read(safe.audit).contains(plain.lowercased()), "\(how)")
        #expect(!Self.read(safe.receipts).contains(plain.lowercased()), "\(how)")
        #expect(safe.audit.contains("[secret") == (how != "query") && safe.receipts.contains("[secret"), "\(how)")
    }

    /// `/ab/cd` with the value `ab/cd`: half of it is the host.
    @Test func aValueSplitBetweenHostAndPathIsTakenOutOfBoth() async throws {
        let v = plain.prefix(12).lowercased() + "/" + plain.suffix(18)
        #expect(try await logs(value: v, clean: false) { "/" + $0 }.audit.contains(v))
        let safe = try await logs(value: v, clean: true) { "/" + $0 }
        for text in [safe.audit, safe.receipts] { #expect(!text.contains(plain.suffix(18)) && !text.contains(v.prefix(12)) && text.contains("[secret")) }
    }

    /// The query is cut from the log, so a value holding a `?` would leave its first half.
    @Test func aValueWithAQuestionMarkLeavesNoHalf() async throws {
        let v = plain.prefix(14) + "?" + plain.suffix(12)
        #expect(try await logs(value: String(v), clean: false) { "/api.example.test/" + $0 }.audit.contains(plain.prefix(14)))
        #expect(!(try await logs(value: String(v), clean: true) { "/api.example.test/" + $0 }.audit.contains(plain.prefix(14))))
    }

    /// A masked field is still one field, so `scope suggest` and `check` read the line as before.
    @Test func aMaskedLineKeepsItsFields() async throws {
        let line = try #require(try await logs(value: plain, clean: true) { "/api.example.test/repos/\($0)/x" }.audit.split(separator: "\n").last)
        let f = line.split(separator: " ")
        #expect(f[1] == "GET" && f[2] == "api.example.test/repos/[secret:GITHUB_TOKEN]/x" && f[3] == "key=GITHUB_TOKEN" && f[4].hasPrefix("status="), "\(line)")
    }

    /// Another key's value, which this gate does not hold but which reads like a credential.
    @Test func aCredentialTheGateDoesNotHoldIsMasked() async throws {
        let other = "ghp_" + (0..<36).map { _ in String("ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789".randomElement()!) }.joined()
        #expect(try await logs(value: plain, clean: false) { _ in "/api.example.test/\(other)" }.audit.contains(other))
        let safe = try await logs(value: plain, clean: true) { _ in "/api.example.test/\(other)" }.audit
        #expect(!safe.contains(other) && safe.contains("api.example.test/[credential] key=GITHUB_TOKEN"))
    }

    /// The agent's reason is cut to 200 characters. A value or a token across the cut must not leave its start there, in
    /// the log or in what the notification command is told (that one can leave this Mac).
    @Test(arguments: ["X-Hushporter-Reason", "STI-Reason"]) func aReasonCutInAValueLeavesNoPart(_ header: String) async throws {
        let token = "gh" + "p_" + (0..<36).map { _ in String("ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789".randomElement()!) }.joined()
        for typed in [plain, token] {
            let dir = try AuditFileTests.folder(), url = dir.appendingPathComponent("audit.log"), told = dir.appendingPathComponent("told")
            let script = dir.appendingPathComponent("notify.sh")
            try "#!/bin/sh\nprintf '%s' \"$1\" > '\(told.path).part' && mv '\(told.path).part' '\(told.path)'\n".write(to: script, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)
            var g = Grant(name: "PAY_KEY", value: plain, hosts: ["pay.example.test"])
            g.approve = true
            let gate = try Gate(grants: [g])
            let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: url))
            s.reportRejections = false
            s.testUpstream = "http://127.0.0.1:9/{host}"
            s.notifyCommand = script.path
            let port = try await s.start()
            defer { s.stop() }
            let reason = String(repeating: "word ", count: 37) + typed + " and more"   // the value starts at character 185
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
            var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
            _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            let sent = header == "STI-Reason" ? reason.replacingOccurrences(of: " ", with: "%20") : reason
            let req = Data("GET /pay.example.test/v1 HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nAuthorization: Bearer \(gate.placeholder(for: "PAY_KEY")!)\r\n\(header): \(sent)\r\n\r\n".utf8)
            _ = req.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
            let until = Date() + 60
            while !FileManager.default.fileExists(atPath: told.path), Date() < until { try await Task.sleep(for: .milliseconds(20)) }
            close(fd)
            let log = try String(contentsOf: url, encoding: .utf8), said = try String(contentsOf: told, encoding: .utf8)
            for (what, text) in [("the log", log), ("the notification", said)] {
                #expect(text.contains("agent says: word word"), "\(what) has no reason")
                #expect(!text.contains(typed.prefix(8)), "\(what) holds the start of what was typed")
            }
        }
    }

    /// Lines an earlier version wrote are cleaned where they stand; every other byte stays, and so does a line that
    /// another gate appends.
    @Test func earlierLinesAreCleanedInPlace() async throws {
        let url = try AuditFileTests.folder().appendingPathComponent("audit.log")
        let old = Audit(url: url)
        for i in 0..<3000 { #expect(old.write("GET", "api.example.test", "/n/\(i)", "K", 200, "forwarded")) }
        #expect(old.write("GET", "api.example.test", "/x/\(plain)", "K", 200, "forwarded"))
        #expect(old.write("GET", "\(plain.lowercased()).example.test", "/", nil, 403, "agent says: \(Self.every(plain))"))
        #expect(old.write("GET", "api.example.test", "/last", "K", 200, "forwarded"))
        let before = try Data(contentsOf: url)
        #expect(Self.read(String(decoding: before, as: UTF8.self)).components(separatedBy: plain.lowercased()).count == 4)
        let inode = try FileManager.default.attributesOfItem(atPath: url.path)[.systemFileNumber] as? Int

        let gate = try Gate(grants: [Grant(name: "GITHUB_TOKEN", value: plain, hosts: ["api.example.test"])])
        let s = try Server(gate: gate, host: "127.0.0.1", port: 0, relay: nil, audit: Audit(url: url))
        _ = try await s.start()
        defer { s.stop() }
        var after = before
        // Three fields to clean, one after the other.
        let stars = { (d: Data) in String(decoding: d, as: UTF8.self).components(separatedBy: " ****").count - 1 }
        let until = Date() + 60   // it runs behind everything else on a busy Mac
        while stars(after) < 3, Date() < until { try await Task.sleep(for: .milliseconds(20)); after = try Data(contentsOf: url) }
        let text = String(decoding: after, as: UTF8.self)
        #expect(!Self.read(text).contains(plain.lowercased()))
        #expect(after.count == before.count)
        #expect(try FileManager.default.attributesOfItem(atPath: url.path)[.systemFileNumber] as? Int == inode)
        let was = AuditFileTests.linesOf(before), now = AuditFileTests.linesOf(after)
        #expect(zip(was, now).filter { $0 != $1 }.count == 2 && was.count == now.count)
        #expect(now[3000].contains(" key=K status=200 forwarded") && now[3001].contains(" key=- status=403 agent says: ***"))
    }

    /// A link at the path is not the gate's file: nothing in it is overwritten.
    @Test func earlierLinesBehindALinkAreLeftAlone() throws {
        let dir = try AuditFileTests.folder(), t = dir.appendingPathComponent("ivans-file.txt")
        for hard in [false, true] {
            try Data("2026-10-24T16:25:01Z GET x/\(plain) key=- status=200 x\n".utf8).write(to: t)
            let log = dir.appendingPathComponent("audit-\(hard).log")
            if hard { #expect(link(t.path, log.path) == 0) } else { try FileManager.default.createSymbolicLink(at: log, withDestinationURL: t) }
            let a = Audit(url: log); a.clean = { [plain] in $0.replacingOccurrences(of: plain, with: "[secret X]") }
            a.cleanEarlierLines()
            #expect(try String(contentsOf: t, encoding: .utf8).contains(plain))
        }
        // Control: the same text in the gate's own file is cleaned.
        let own = dir.appendingPathComponent("audit.log")
        try Data("2026-10-24T16:25:01Z GET x/\(plain) key=- status=200 x\n".utf8).write(to: own)
        let a = Audit(url: own); a.clean = { [plain] in $0.replacingOccurrences(of: plain, with: "[secret X]") }
        a.cleanEarlierLines()
        #expect(try String(contentsOf: own, encoding: .utf8) == "2026-10-24T16:25:01Z GET \(String(repeating: "*", count: plain.count + 2)) key=- status=200 x\n")
    }

    /// However the reads fall on the lines, and with a last line that is not finished yet.
    @Test func earlierLinesAreCleanedAcrossReads() throws {
        let dir = try AuditFileTests.folder()
        let text = (0..<40).map { "2026-10-24T16:25:01Z GET h/\(String(repeating: "a", count: $0 * 7 % 50))\($0 % 3 == 0 ? plain : "") key=- status=200 x" }.joined(separator: "\n")
        let want = text.split(separator: "\n").dropLast().map { $0.split(separator: " ").map { $0.contains(plain) ? String(repeating: "*", count: $0.count) : String($0) }.joined(separator: " ") }
        for size in [1, 16, 60, 128, 1000, 1 << 20] {
            let url = dir.appendingPathComponent("audit-\(size).log")
            try Data(text.utf8).write(to: url)
            let a = Audit(url: url); a.clean = { [plain] in $0.replacingOccurrences(of: plain, with: "[secret X]") }
            a.cleanEarlierLines(reading: size)
            let got = try String(contentsOf: url, encoding: .utf8)
            #expect(got.split(separator: "\n").dropLast().map(String.init) == want && got.utf8.count == text.utf8.count, "\(size)")
        }
    }
}
