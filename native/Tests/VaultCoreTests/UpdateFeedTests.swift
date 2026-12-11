import CryptoKit
import Foundation
import Testing
@testable import VaultCore

/// M16: the signed update feed. Every key here is made inside the test; nothing touches the network or the keychain.
struct UpdateFeedTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let signer = Curve25519.Signing.PrivateKey()
    var keyB64: String { signer.publicKey.rawRepresentation.base64EncodedString() }
    let url = "https://updates.example.test/hushporter/feed.json"

    func payload(issued: Date? = nil, expires: Date? = nil, latest: String = "0.6.0", minimum: String = "0.4.52",
                 notes: String = "https://example.test/notes/0.6.0", format: Int = 1) -> UpdateFeed.Payload {
        UpdateFeed.Payload(format: format, issuedAt: issued ?? now.addingTimeInterval(-3600), expiresAt: expires ?? now.addingTimeInterval(86_400 * 30),
                           latest: latest, minimumSafe: minimum,
                           artifacts: [.init(name: "hushporter-\(latest).zip", sha256: String(repeating: "ab", count: 32))], notesURL: notes)
    }

    func feed(_ p: UpdateFeed.Payload, key: Curve25519.Signing.PrivateKey? = nil) throws -> Data {
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        return try envelope(try enc.encode(p), key: key)
    }

    func envelope(_ bytes: Data, key: Curve25519.Signing.PrivateKey? = nil) throws -> Data {
        let sig = try (key ?? signer).signature(for: Data(UpdateFeed.signingPrefix.utf8) + bytes)
        return try JSONSerialization.data(withJSONObject: ["payload": bytes.base64EncodedString(), "signature": sig.base64EncodedString()])
    }

    func run(_ body: Data, installed: String = "0.5.0-rc.2", last: UpdateFeed.State? = nil, enabled: Bool = true,
             key: String? = nil, feedURL: String? = nil, status: Int = 200) -> (UpdateFeed.Result, UpdateFeed.State?) {
        UpdateFeed.check(installed: installed, enabled: enabled, keys: [key ?? keyB64], feedURL: feedURL ?? url, last: last, now: now) { _ in .body(status: status, body) }
    }

    @Test func aValidFeedOffersTheNewerVersionAndRemembersIt() throws {
        let (r, s) = run(try feed(payload()))
        #expect(r == .updateAvailable(version: "0.6.0", notesURL: "https://example.test/notes/0.6.0"))
        #expect(s == .init(issuedAt: now.addingTimeInterval(-3600), latest: "0.6.0", minimumSafe: "0.4.52"))
    }

    @Test func installedAtLatestIsUpToDate() throws {
        #expect(run(try feed(payload(latest: "0.5.0", minimum: "0.4.52")), installed: "0.5.0").0 == .upToDate(installed: "0.5.0", latest: "0.5.0"))
    }

    @Test func belowTheMinimumSafeVersionIsTheKillSwitchSignal() throws {
        let (r, _) = run(try feed(payload(latest: "0.6.0", minimum: "0.5.1")), installed: "0.5.0")
        #expect(r == .belowMinimumSafe(installed: "0.5.0", minimum: "0.5.1", latest: "0.6.0", notesURL: "https://example.test/notes/0.6.0"))
    }

    @Test func aPreReleaseIsBelowItsRelease() throws {
        // 0.5.0-rc.2 < 0.5.0: a feed whose minimum safe is 0.5.0 flags the release candidate.
        #expect(run(try feed(payload(latest: "0.5.0", minimum: "0.5.0")), installed: "0.5.0-rc.2").0
            == .belowMinimumSafe(installed: "0.5.0-rc.2", minimum: "0.5.0", latest: "0.5.0", notesURL: "https://example.test/notes/0.6.0"))
        #expect(UpdateFeed.Version("0.5.0-rc.2")! < UpdateFeed.Version("0.5.0-rc.10")!)
        #expect(UpdateFeed.Version("0.5.0-rc.2")! < UpdateFeed.Version("0.5.0")!)
        #expect(UpdateFeed.Version("0.4.52")! < UpdateFeed.Version("0.5.0-rc.1")!)
        #expect(UpdateFeed.Version("0.5")! == UpdateFeed.Version("0.5.0")!)
        #expect(UpdateFeed.Version("0.5.x") == nil && UpdateFeed.Version("") == nil && UpdateFeed.Version("1.2.3.4.5") == nil)
    }

    @Test func aTamperedByteIsRefused() throws {
        var env = try JSONSerialization.jsonObject(with: try feed(payload())) as! [String: String]
        var bytes = Data(base64Encoded: env["payload"]!)!
        let i = bytes.firstIndex(of: UInt8(ascii: "6"))!   // the latest version, 0.6.0 -> 0.7.0
        bytes[i] = UInt8(ascii: "7")
        env["payload"] = bytes.base64EncodedString()
        let (r, s) = run(try JSONSerialization.data(withJSONObject: env))
        #expect(r == .refused(.badSignature) && s == nil)
    }

    @Test func aFeedSignedByAnotherKeyIsRefused() throws {
        let (r, s) = run(try feed(payload(), key: Curve25519.Signing.PrivateKey()))
        #expect(r == .refused(.badSignature) && s == nil)
    }

    @Test func aSignatureForAnotherPurposeIsRefused() throws {
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        let bytes = try enc.encode(payload())
        let sig = try signer.signature(for: bytes)   // no domain prefix
        let body = try JSONSerialization.data(withJSONObject: ["payload": bytes.base64EncodedString(), "signature": sig.base64EncodedString()])
        #expect(run(body).0 == .refused(.badSignature))
    }

    @Test func anExpiredFeedIsRefused() throws {
        let p = payload(issued: now.addingTimeInterval(-86_400 * 10), expires: now.addingTimeInterval(-1))
        #expect(run(try feed(p)).0 == .refused(.expired))
    }

    @Test func aStaleReplayOfAnOlderSignedFeedIsRefused() throws {
        let old = try feed(payload(issued: now.addingTimeInterval(-7200), latest: "0.5.5", minimum: "0.4.52"))
        let last = UpdateFeed.State(issuedAt: now.addingTimeInterval(-3600), latest: "0.6.0", minimumSafe: "0.4.52")
        let (r, s) = run(old, last: last)
        #expect(r == .refused(.stale) && s == nil)
        // The same feed again is not stale.
        #expect(run(try feed(payload()), last: last).0 == .updateAvailable(version: "0.6.0", notesURL: "https://example.test/notes/0.6.0"))
    }

    @Test func aPlantedFutureStateCannotMarkEveryFeedStale() throws {
        // A state file dated past the skew window was never written by an accepted feed; it must not silence the check.
        let planted = UpdateFeed.State(issuedAt: now.addingTimeInterval(86_400 * 365 * 50), latest: "0.6.0", minimumSafe: "0.4.52")
        let (r, s) = run(try feed(payload(minimum: "0.5.0")), last: planted)
        #expect(r == .belowMinimumSafe(installed: "0.5.0-rc.2", minimum: "0.5.0", latest: "0.6.0", notesURL: "https://example.test/notes/0.6.0"))
        #expect(s != nil)
        // Control: a state inside the window still refuses an older feed.
        let near = UpdateFeed.State(issuedAt: now.addingTimeInterval(3600), latest: "0.6.0", minimumSafe: "0.4.52")
        #expect(run(try feed(payload()), last: near).0 == .refused(.stale))
    }

    @Test func aStaleFeedStillCarriesTheKillSwitch() throws {
        // A planted state one day ahead (inside the skew window) makes this feed stale. Its minimum is still true.
        let planted = UpdateFeed.State(issuedAt: now.addingTimeInterval(86_000), latest: "0.6.0", minimumSafe: "0.4.52")
        let (r, s) = run(try feed(payload(minimum: "0.5.0")), last: planted)
        #expect(r == .belowMinimumSafe(installed: "0.5.0-rc.2", minimum: "0.5.0", latest: "0.6.0", notesURL: "https://example.test/notes/0.6.0"))
        #expect(s == nil, "a stale feed's state is never saved")
        // Control: the same stale feed with a minimum this build meets is still refused as stale.
        #expect(run(try feed(payload()), last: planted).0 == .refused(.stale))
    }

    @Test func anyPinnedKeyVerifiesAndAnUnusableListIsRefused() throws {
        let spare = Curve25519.Signing.PrivateKey()
        let spareB64 = spare.publicKey.rawRepresentation.base64EncodedString()
        let body = try feed(payload(), key: spare)
        let ok = UpdateFeed.check(installed: "0.5.0", enabled: true, keys: [keyB64, spareB64], feedURL: url, last: nil, now: now) { _ in .body(status: 200, body) }
        #expect(ok.0 == .updateAvailable(version: "0.6.0", notesURL: "https://example.test/notes/0.6.0"))
        let other = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString()
        let no = UpdateFeed.check(installed: "0.5.0", enabled: true, keys: [keyB64, other], feedURL: url, last: nil, now: now) { _ in .body(status: 200, body) }
        #expect(no.0 == .refused(.badSignature))
        for keys in [[keyB64, spareB64, other, other], [keyB64, "AAAA"]] {
            let r = UpdateFeed.check(installed: "0.5.0", enabled: true, keys: keys, feedURL: url, last: nil, now: now) { _ in .body(status: 200, body) }
            #expect(r.0 == .refused(.keyUnusable))
        }
    }

    @Test func aFeedThatLivesLongerThanNinetyDaysIsRefused() throws {
        let long = payload(issued: now.addingTimeInterval(-3600), expires: now.addingTimeInterval(86_400 * 90))
        #expect(run(try feed(long)).0 == .refused(.malformed("it lives longer than 90 days")))
        let edge = payload(issued: now.addingTimeInterval(-3600), expires: now.addingTimeInterval(86_400 * 90 - 3600))
        #expect(run(try feed(edge)).0 == .updateAvailable(version: "0.6.0", notesURL: "https://example.test/notes/0.6.0"))
    }

    @Test func versionPartsAreDigitsOnly() {
        for bad in ["+5.0", "1..2", "", " 1.0", "1.0.", "-1.0", "1.0 ", "0x1.0", "1.0-", "1.0-rc..1", "1234567890.0", "1.2.3.4.5"] {
            #expect(UpdateFeed.Version(bad) == nil, "\(bad)")
        }
        for good in ["0", "0.5.0", "0.5.0-rc.2", "1.2.3.4", "10.0.0-beta"] { #expect(UpdateFeed.Version(good) != nil, "\(good)") }
        #expect(UpdateFeed.Version("0.5.0-rc.2")! < UpdateFeed.Version("0.5.0-rc.10")!)
    }

    @Test func theRequestCarriesOnlyFixedHeaders() throws {
        let req = UpdateFeed.request(URL(string: url)!)
        #expect(req.allHTTPHeaderFields == UpdateFeed.requestHeaders)
        #expect(req.url?.query == nil && req.httpShouldHandleCookies == false)
        // What actually goes on the wire: a loopback listener records the request bytes.
        let (port, recorded) = try Self.recordOneRequest()
        let got = UpdateFeed.liveFetch(URL(string: "http://127.0.0.1:\(port)/feed.json")!)
        guard case .body(200, _) = got else { Issue.record("no answer from the loopback listener: \(got)"); return }
        let head = recorded().lowercased()
        #expect(head.contains("user-agent: hushporter-update-check\r\n"))
        #expect(head.contains("accept-language: en\r\n"))
        #expect(!head.contains("darwin") && !head.contains("cfnetwork") && !head.contains("cookie"))
    }

    @Test func aConnectionFailureIsAFixedPhrase() throws {
        // A port nobody listens on: bind one, read its number, close it.
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        let port = Int(UInt16(bigEndian: a.sin_port))
        close(fd)
        let got = UpdateFeed.liveFetch(URL(string: "http://127.0.0.1:\(port)/feed.json")!)
        guard case .failed(let why) = got else { Issue.record("not a failure: \(got)"); return }
        #expect(why == "the connection failed or timed out")
    }

    /// A one-shot HTTP listener on 127.0.0.1: records the request head, answers 200 with a two-byte body.
    static func recordOneRequest() throws -> (Int, () -> String) {
        let l = socket(AF_INET, SOCK_STREAM, 0)
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_addr.s_addr = inet_addr("127.0.0.1")
        guard withUnsafePointer(to: &a, { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(l, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }) == 0,
              listen(l, 1) == 0 else { throw CocoaError(.fileWriteUnknown) }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(l, $0, &len) } }
        let box = Box()
        Thread {
            defer { close(l) }
            let c = accept(l, nil, nil); guard c >= 0 else { return }
            defer { close(c) }
            var head = Data(), buf = [UInt8](repeating: 0, count: 4096)
            while !head.contains(Data("\r\n\r\n".utf8)) { let n = read(c, &buf, buf.count); if n <= 0 { break }; head.append(contentsOf: buf[0..<n]) }
            box.set(String(decoding: head, as: UTF8.self))
            let answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            _ = answer.withCString { write(c, $0, strlen($0)) }
        }.start()
        return (Int(UInt16(bigEndian: a.sin_port)), { box.get() })
    }

    @Test func aLowerLatestThanInstalledIsNeverOffered() throws {
        let (r, _) = run(try feed(payload(latest: "0.4.60", minimum: "0.4.52")), installed: "0.5.0")
        #expect(r == .upToDate(installed: "0.5.0", latest: "0.4.60"))
    }

    @Test func aFutureDatedFeedIsRefused() throws {
        #expect(run(try feed(payload(issued: now.addingTimeInterval(86_400 * 5)))).0 == .refused(.futureDated))
    }

    @Test func malformedInputIsRefusedWithoutACrash() throws {
        for body in [Data(), Data("not json".utf8), Data("{}".utf8), Data(#"{"payload":"!!","signature":"!!"}"#.utf8)] {
            guard case (.refused(.malformed), nil) = run(body) else { Issue.record("not refused as malformed: \(body)"); continue }
        }
        // Signed, but not a feed; wrong format number; bad fields.
        #expect(run(try envelope(Data("[1,2]".utf8))).0 == .refused(.malformed("the signed document is not a feed")))
        for p in [payload(format: 2), payload(latest: "banana"), payload(latest: "0.4.0", minimum: "0.5.0"), payload(notes: "http://example.test/n"),
                  payload(notes: "https://example.test/n?a=b"), payload(notes: "javascript:alert(1)")] {
            guard case (.refused(.malformed), nil) = run(try feed(p)) else { Issue.record("accepted \(p)"); continue }
        }
        var bad = payload(); bad.artifacts = [.init(name: "../evil", sha256: "00")]
        guard case .refused(.malformed) = run(try feed(bad)).0 else { Issue.record("bad artifact accepted"); return }
        #expect(UpdateFeed.words(.refused(.malformed("x"))).contains("malformed"))
    }

    @Test func anOversizedBodyIsRefused() throws {
        let big = Data(repeating: 0x20, count: UpdateFeed.maxBytes + 1) + (try feed(payload()))
        #expect(run(big).0 == .refused(.oversized))
        let r = UpdateFeed.check(installed: "0.5.0", enabled: true, keys: [keyB64], feedURL: url, last: nil, now: now) { _ in .tooLarge }
        #expect(r.0 == .refused(.oversized))
    }

    @Test func aFailedFetchIsRefusedAndKeepsTheState() throws {
        #expect(run(try feed(payload()), status: 404).0 == .refused(.fetchFailed("the server answered 404")))
        let r = UpdateFeed.check(installed: "0.5.0", enabled: true, keys: [keyB64], feedURL: url, last: nil, now: now) { _ in .failed("offline") }
        #expect(r.0 == .refused(.fetchFailed("offline")) && r.1 == nil)
    }

    @Test func withNoKeyNoAddressOrNoOptInNothingIsRequested() throws {
        nonisolated(unsafe) var requests = 0
        func go(enabled: Bool = true, key: String, feedURL: String) -> UpdateFeed.Result {
            UpdateFeed.check(installed: "0.5.0", enabled: enabled, keys: key.isEmpty ? [] : [key], feedURL: feedURL, last: nil, now: now) { _ in requests += 1; return .failed("x") }.0
        }
        #expect(go(key: "", feedURL: url) == .inactive(.noFeedKey))
        #expect(go(key: keyB64, feedURL: "") == .inactive(.noFeedURL))
        #expect(go(enabled: false, key: keyB64, feedURL: url) == .inactive(.optedOut))
        #expect(go(key: "AAAA", feedURL: url) == .refused(.keyUnusable))
        for bad in ["http://updates.example.test/f.json", "https://updates.example.test/f.json?v=1", "https://u:p@updates.example.test/f.json", "ftp://x/y", "https://x/y#z"] {
            #expect(go(key: keyB64, feedURL: bad) == .refused(.badFeedAddress), "\(bad)")
        }
        #expect(requests == 0)
        #expect(UpdateFeed.words(.inactive(.noFeedKey)).contains("No feed key set"))
    }

    @Test func theShippedPlaceholdersAreEmptyAndTheSettingIsOffByDefault() {
        // Ivan supplies both in the key ceremony; until then this build does nothing.
        #expect(UpdateFeed.pinnedFeedKeysBase64.isEmpty && UpdateFeed.feedURLString.isEmpty)
        #expect(Policy().settings.updateCheck == nil)
        #expect(Policy.Settings().updateCheck ?? false == false)
    }

    @Test func plainWordsNeverCarryKeyMaterialOrTheFeedBody() throws {
        let (r, _) = run(try feed(payload()))
        let text = UpdateFeed.words(r)
        #expect(!text.contains(keyB64) && !text.contains(String(repeating: "ab", count: 32)))
        #expect(text.contains("0.6.0"))
    }

    @Test func aPolicyWrittenBeforeTheSettingStillDecodes() throws {
        let old = Data(#"{"keys":{},"settings":{"unlockHours":8,"touchIDForSudo":true}}"#.utf8)
        let p = try JSONDecoder().decode(Policy.self, from: old)
        #expect(p.settings.updateCheck == nil)
    }
}

private final class Box: @unchecked Sendable {
    private let l = NSLock(); private var v = ""
    func set(_ s: String) { l.withLock { v = s } }
    func get() -> String { l.withLock { v } }
}
