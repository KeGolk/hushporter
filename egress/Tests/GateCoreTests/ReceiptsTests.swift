import CryptoKit
import Foundation
import Testing
@testable import GateCore

/// Stand-in 9 and 9.1. Every check of the chain recomputes the HMAC here, not with Receipts' own link, so a link that
/// stopped using the key would fail these tests (the unkeyed mutant below shows they can).
struct ReceiptsTests {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("receipts-\(UUID().uuidString)")
    let key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    var path: String { dir.appendingPathComponent("r.jsonl").path }

    init() throws { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true) }

    func hmac(_ s: String, _ k: Data) -> String {
        HMAC<SHA256>.authenticationCode(for: Data(s.utf8), using: SymmetricKey(data: k)).map { String(format: "%02x", $0) }.joined()
    }

    func lines() throws -> [String] { try String(contentsOfFile: path, encoding: .utf8).split(separator: "\n").map(String.init) }

    /// Three lines: a refusal, a forward, a forward for another key.
    func three() throws -> Receipts {
        let r = try Receipts(path: path, key: key, head: nil, sync: false)
        #expect(r.write(["method": "GET", "host": "api.example.com", "path": "/a?b=1", "decision": "refuse", "code": "out-of-scope"]) == 0)
        #expect(r.write(["method": "GET", "host": "api.example.com", "path": "/x", "name": "K1", "decision": "forward", "exposure": "E0"]) == 1)
        #expect(r.write(["method": "POST", "host": "api.example.com", "path": "/y", "name": "K2", "decision": "forward"]) == 2)
        return r
    }

    @Test func chainedUnderTheKeyNumberedAndVerifiedOnOpen() throws {
        let r = try three()
        let ls = try lines()
        #expect(ls.count == 3)
        var prev = "start"
        for (i, l) in ls.enumerated() {
            let e = try #require(try JSONSerialization.jsonObject(with: Data(l.utf8)) as? [String: Any])
            #expect(e["v"] as? String == "sti1" && e["n"] as? Int == i && e["prev"] as? String == prev)
            #expect((e["ts"] as? String)?.hasSuffix("Z") == true)
            prev = hmac(l, key)
        }
        #expect(r.head() == .init(count: 3, last: prev))
        // Field order as written: v, n, ts, the fields, prev.
        #expect(ls[0].hasPrefix(#"{"v":"sti1","n":0,"ts":"#) && ls[0].hasSuffix(#","prev":"start"}"#))
        // Reopened on its own head, it goes on from n 3 and counts each key's forwards.
        let again = try Receipts(path: path, key: key, head: r.head(), sync: false)
        #expect(again.forwards == ["K1": 1, "K2": 1])
        #expect(again.write(["decision": "forward", "name": "K1"]) == 3)
        let fourth = try #require(try JSONSerialization.jsonObject(with: Data(try lines()[3].utf8)) as? [String: Any])
        #expect(fourth["prev"] as? String == prev)
    }

    @Test func anEditedRemovedOrReorderedLineStopsTheOpen() throws {
        _ = try three()
        let ls = try lines()
        let cases: [(String, [String])] = [
            ("edited", [ls[0], ls[1].replacingOccurrences(of: "\"forward\"", with: "\"refuse\""), ls[2]]),
            ("removed", [ls[0], ls[2]]),
            ("reordered", [ls[1], ls[0], ls[2]]),
            ("first removed", [ls[1], ls[2]]),
        ]
        for (what, body) in cases {
            try (body.joined(separator: "\n") + "\n").write(toFile: path, atomically: false, encoding: .utf8)
            #expect(throws: Receipts.Broken.self, "\(what)") { try Receipts(path: path, key: key, head: nil, sync: false) }
        }
        // Positive control: the same file put back opens.
        try (ls.joined(separator: "\n") + "\n").write(toFile: path, atomically: false, encoding: .utf8)
        #expect(throws: Never.self) { try Receipts(path: path, key: key, head: nil, sync: false) }
    }

    @Test func aCutAtTheEndIsCaughtByTheHeadOnly() throws {
        let head = try three().head()
        let ls = try lines()
        try (ls.dropLast().joined(separator: "\n") + "\n").write(toFile: path, atomically: false, encoding: .utf8)
        // Without the head a cut chain still holds; with it, the open stops where they part.
        #expect(throws: Never.self) { try Receipts(path: path, key: key, head: nil, sync: false) }
        let e = #expect(throws: Receipts.Broken.self) { try Receipts(path: path, key: key, head: head, sync: false) }
        #expect(e?.line == 2)
        // A head with the right count but another last link fails too.
        try (ls.joined(separator: "\n") + "\n").write(toFile: path, atomically: false, encoding: .utf8)
        #expect(throws: Receipts.Broken.self) { try Receipts(path: path, key: key, head: .init(count: 3, last: String(repeating: "0", count: 64)), sync: false) }
    }

    @Test func anotherKeyOrAWrongNumberDoesNotVerify() throws {
        _ = try three()
        var other = key; other[0] ^= 1
        let e = #expect(throws: Receipts.Broken.self) { try Receipts(path: path, key: other, head: nil, sync: false) }
        #expect(e?.line == 1)
        // Mutant control: a chain made with plain SHA-256 (no key) is not accepted under the key.
        let ls = try lines()
        var prev = "start", forged: [String] = []
        for l in ls {
            var e = try #require(try JSONSerialization.jsonObject(with: Data(l.utf8)) as? [String: Any])
            e["prev"] = prev
            let d = try JSONSerialization.data(withJSONObject: e, options: [.sortedKeys])
            let s = String(decoding: d, as: UTF8.self)
            forged.append(s)
            prev = SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
        }
        try (forged.joined(separator: "\n") + "\n").write(toFile: path, atomically: false, encoding: .utf8)
        #expect(throws: Receipts.Broken.self) { try Receipts(path: path, key: key, head: nil, sync: false) }
        // A line whose prev holds but whose n is wrong.
        let r2 = dir.appendingPathComponent("n.jsonl").path
        try (#"{"v":"sti1","n":5,"ts":"x","decision":"refuse","prev":"start"}"# + "\n").write(toFile: r2, atomically: false, encoding: .utf8)
        #expect(throws: Receipts.Broken.self) { try Receipts(path: r2, key: key, head: nil, sync: false) }
    }

    @Test func stringsLoseCRAndLFAndGoThroughClean() throws {
        let r = try Receipts(path: path, key: key, head: nil, sync: false)
        r.clean = { $0.replacingOccurrences(of: "PLANTED-VALUE", with: "[secret K]") }
        r.write(["path": "/a\r\n{\"forged\":1}PLANTED-VALUE", "names": ["x\ny", "PLANTED-VALUE"], "name": NSNull()])
        let text = try String(contentsOfFile: path, encoding: .utf8)
        #expect(text.split(separator: "\n").count == 1 && !text.contains("\r") && !text.contains("PLANTED-VALUE"))
        #expect(text.contains(#""path":"/a{\"forged\":1}[secret K]""#) && text.contains(#""names":["xy","[secret K]"]"#) && text.contains(#""name":null"#))
    }

    @Test func aLogThatWasMovedOrReplacedTakesNoLine() throws {
        let r = try three()
        try FileManager.default.moveItem(atPath: path, toPath: path + ".moved")
        #expect(r.write(["decision": "forward"]) == nil)
        try "".write(toFile: path, atomically: false, encoding: .utf8)
        #expect(r.write(["decision": "forward"]) == nil)
        #expect(try String(contentsOfFile: path, encoding: .utf8).isEmpty)
        #expect(r.head().count == 3)
    }

    @Test func aFailedSyncWritesNothingAndKeepsTheChain() throws {
        let r = try Receipts(path: path, key: key, head: nil, sync: true)
        var calls = 0
        r.fullSync = { fd in calls += 1; return fcntl(fd, F_FULLFSYNC) }
        #expect(r.write(["decision": "forward"]) == 0 && calls == 1)
        r.fullSync = { _ in calls += 1; return -1 }
        #expect(r.write(["decision": "forward"]) == nil && calls == 2)
        #expect(try lines().count == 1)
        r.fullSync = { fcntl($0, F_FULLFSYNC) }
        #expect(r.write(["decision": "forward"]) == 1)
        #expect(throws: Never.self) { try Receipts(path: path, key: key, head: r.head(), sync: false) }
        // Without sync the call is not made.
        let local = try Receipts(path: dir.appendingPathComponent("l.jsonl").path, key: key, head: nil, sync: false)
        local.fullSync = { _ in calls += 1; return -1 }
        #expect(local.write(["decision": "forward"]) == 0 && calls == 2)
    }

    @Test func aShortKeyALinkOrAFolderIsRefused() throws {
        #expect(throws: Receipts.Unusable.self) { try Receipts(path: path, key: Data(count: 31), head: nil, sync: false) }
        #expect(throws: Receipts.Unusable.self) { try Receipts(path: dir.path, key: key, head: nil, sync: false) }
        let target = dir.appendingPathComponent("t").path
        try "".write(toFile: target, atomically: false, encoding: .utf8)
        try FileManager.default.createSymbolicLink(atPath: path, withDestinationPath: target)
        #expect(throws: Receipts.Unusable.self) { try Receipts(path: path, key: key, head: nil, sync: false) }
    }

    @Test func linesAndASignedExport() throws {
        let r = try three()
        let ls = try lines()
        #expect(r.lines(from: 1, to: 2) == Array(ls[1...2]))
        #expect(r.lines(from: 0, to: 3) == nil && r.lines(from: 2, to: 1) == nil && r.lines(from: -1, to: 0) == nil)
        let ex = try #require(r.export(from: 0, to: 2, issuer: "http://127.0.0.1:9"))
        #expect(ex.lines == ls)
        let jwk = r.publicJWK
        let parsed = try GrantJOSE.verify(ex.jws, key: (jwk["x"]!, jwk["y"]!))
        #expect(parsed.header["typ"] as? String == "sti-export+jwt")
        #expect(parsed.claims["iss"] as? String == "http://127.0.0.1:9" && parsed.claims["from"] as? Int == 0 && parsed.claims["to"] as? Int == 2 && parsed.claims["count"] as? Int == 3)
        let sha = Data(SHA256.hash(data: Data(ls.joined(separator: "\n").utf8)))
        #expect(parsed.claims["lines_sha256"] as? String == DPoP.enc(sha))
        // The same receipt key gives the same receipt_jwk after a restart; another key another one.
        #expect(try Receipts(path: path, key: key, head: nil, sync: false).publicJWK == jwk)
        var other = key; other[5] ^= 0x80
        #expect(try Receipts(path: dir.appendingPathComponent("o.jsonl").path, key: other, head: nil, sync: false).publicJWK != jwk)
    }

    /// The gate's head is stored after the line it covers: a log that runs past it opens in that mode, a torn last line
    /// past it is dropped, and a cut below it or an edit still stops the open. Strict mode (the harness) refuses each.
    @Test func aHeadThatLagsTheLog() throws {
        let r = try three()
        let ls = try lines()
        // The head as it was after two lines.
        let two = Receipts.Head(count: 2, last: hmac(ls[1], key))
        #expect(throws: Never.self) { try Receipts(path: path, key: key, head: two, sync: false, headMayLag: true) }
        #expect(throws: Receipts.Broken.self) { try Receipts(path: path, key: key, head: two, sync: false) }
        // A head of 0 lines lags any log; a wrong last link at its count does not hold.
        #expect(throws: Never.self) { try Receipts(path: path, key: key, head: .init(count: 0, last: "start"), sync: false, headMayLag: true) }
        #expect(throws: Receipts.Broken.self) { try Receipts(path: path, key: key, head: .init(count: 2, last: hmac(ls[0], key)), sync: false, headMayLag: true) }
        // A cut below the head stops it.
        try (ls.prefix(1).joined(separator: "\n") + "\n").write(toFile: path, atomically: false, encoding: .utf8)
        #expect(throws: Receipts.Broken.self) { try Receipts(path: path, key: key, head: two, sync: false, headMayLag: true) }
        // A torn last line past the head is dropped, and the next line chains on the one before it.
        try (ls.joined(separator: "\n") + "\n" + #"{"v":"sti1","n":3,"ts":"2026"#).write(toFile: path, atomically: false, encoding: .utf8)
        #expect(throws: Receipts.Broken.self) { try Receipts(path: path, key: key, head: nil, sync: false) }
        var heads: [Receipts.Head] = []
        let reopened = try Receipts(path: path, key: key, head: two, sync: false, headMayLag: true)
        reopened.onWrite = { heads.append($0) }
        #expect(reopened.write(["decision": "forward"]) == 3)
        let now = try lines()
        #expect(now.count == 4 && now[3].contains(#""prev":"\#(hmac(ls[2], key))""#))
        #expect(heads == [reopened.head()] && heads[0].count == 4)
        #expect(throws: Never.self) { try Receipts(path: path, key: key, head: reopened.head(), sync: false) }
    }
}

/// The receipt log appends in place, so a hard link at its path (another name for one of the user's files) must stop
/// the open, and a second name given to the open log must stop its lines.
extension ReceiptsTests {
    @Test func aHardLinkAtTheReceiptPathIsRefusedAndLeftAlone() throws {
        // An empty file is the hard case: it reads as an empty log, so only the link check stops the appends.
        let t = dir.appendingPathComponent("ivans-file.txt")
        try Data().write(to: t)
        #expect(link(t.path, path) == 0)
        #expect(throws: Receipts.Unusable.self) { try Receipts(path: path, key: key, head: nil, sync: false) }
        #expect(try Data(contentsOf: t).isEmpty)
    }

    @Test func aSecondNameGivenToTheOpenLogStopsItsLines() throws {
        let r = try Receipts(path: path, key: key, head: nil, sync: false)
        #expect(r.write(["method": "GET", "host": "h", "path": "/1", "decision": "refuse", "code": "x"]) == 0)
        #expect(link(path, dir.appendingPathComponent("other-name").path) == 0)
        #expect(r.write(["method": "GET", "host": "h", "path": "/2", "decision": "refuse", "code": "x"]) == nil)
        #expect(try lines().count == 1)
    }
}
