import CryptoKit
import Foundation

/// M16: the opt-in update check. One signed document says the latest version, the minimum safe version and the SHA-256
/// of each release file. The check verifies it against a public key compiled into the binary and reports; it never
/// downloads or installs anything, and the only request it makes is one plain GET of the feed URL.
///
/// Format (docs/UPDATE-FEED.md): the feed file is a JSON envelope `{"payload": BASE64, "signature": BASE64}`. The
/// payload is the UTF-8 JSON of `Payload`; the signature is Ed25519 over `signingPrefix + payload bytes`. Signing the
/// exact bytes means nothing has to be canonicalised, and the prefix keeps a signature made for this feed from being
/// valid for anything else the same key might sign.
public enum UpdateFeed {
    /// The pinned Ed25519 public keys, each 32 raw bytes as base64; a feed is valid under any one of them, so a lost or
    /// leaked key can be retired without losing the kill switch. At most `maxKeys`. EMPTY ON PURPOSE: Ivan makes a
    /// current and a spare key in a key ceremony (docs/UPDATE-FEED.md) and puts both public halves here. While the list
    /// is empty the check says "no feed key set" and does nothing, not even a request.
    public static let pinnedFeedKeysBase64: [String] = []
    public static let maxKeys = 3
    /// The feed's address, https, no query. EMPTY ON PURPOSE: Ivan decides where the feed is hosted. While it is empty
    /// the check does nothing.
    public static let feedURLString = ""

    public static let signingPrefix = "hushporter-update-feed-v1\n"
    /// The largest body read, envelope included. A feed is a few hundred bytes.
    public static let maxBytes = 64 * 1024
    /// How far ahead of this machine's clock an issued-at may be (clock skew), so one wrong date cannot pin the state.
    public static let maxFutureSkew: TimeInterval = 86_400
    /// The longest a feed may live (expiresAt minus issuedAt). Expiry is the only defence against a frozen feed, so the
    /// verifier caps it rather than trusting the signer to pick a short one.
    public static let maxLifetime: TimeInterval = 90 * 86_400
    /// The fixed request headers: nothing that names this Mac, its system version, its language or the Hushporter version.
    public static let requestHeaders = ["User-Agent": "hushporter-update-check", "Accept": "application/json", "Accept-Language": "en"]

    // MARK: Format

    public struct Artifact: Codable, Equatable, Sendable {
        public var name: String
        public var sha256: String
    }

    public struct Payload: Codable, Equatable, Sendable {
        public var format: Int
        public var issuedAt: Date
        public var expiresAt: Date
        public var latest: String
        public var minimumSafe: String
        public var artifacts: [Artifact]
        public var notesURL: String
    }

    struct Envelope: Codable { var payload: String; var signature: String }

    /// What the check remembers between runs: value-free (dates and version numbers).
    public struct State: Codable, Equatable, Sendable {
        public var issuedAt: Date
        public var latest: String
        public var minimumSafe: String
        public init(issuedAt: Date, latest: String, minimumSafe: String) {
            self.issuedAt = issuedAt; self.latest = latest; self.minimumSafe = minimumSafe
        }
    }

    // MARK: Result

    public enum Inactive: Equatable, Sendable { case optedOut, noFeedKey, noFeedURL }

    public enum Refusal: Error, Equatable, Sendable {
        case badFeedAddress, keyUnusable, installedVersionUnreadable
        case fetchFailed(String), oversized, malformed(String)
        case badSignature, expired, futureDated, stale
    }

    public enum Result: Equatable, Sendable {
        case inactive(Inactive)
        case upToDate(installed: String, latest: String)
        case updateAvailable(version: String, notesURL: String)
        /// The kill-switch signal: the installed version is below the minimum the feed calls safe.
        case belowMinimumSafe(installed: String, minimum: String, latest: String, notesURL: String)
        case refused(Refusal)
    }

    public enum Fetched: Sendable { case body(status: Int, Data), failed(String), tooLarge }

    // MARK: Check

    /// Runs one check. `fetch` is the only thing that touches the network (injected so tests never do). Returns the
    /// result and, when a feed was accepted, the state to save: nil means leave the saved state alone.
    public static func check(installed: String, enabled: Bool, keys: [String] = pinnedFeedKeysBase64,
                             feedURL: String = feedURLString, last: State?, now: Date = Date(),
                             fetch: (URL) -> Fetched) -> (Result, State?) {
        guard enabled else { return (.inactive(.optedOut), nil) }
        guard !keys.isEmpty else { return (.inactive(.noFeedKey), nil) }
        guard !feedURL.isEmpty else { return (.inactive(.noFeedURL), nil) }
        let pubs = keys.compactMap { Data(base64Encoded: $0).flatMap { try? Curve25519.Signing.PublicKey(rawRepresentation: $0) } }
        guard keys.count <= maxKeys, pubs.count == keys.count else { return (.refused(.keyUnusable), nil) }
        guard let url = feedAddress(feedURL) else { return (.refused(.badFeedAddress), nil) }
        guard let have = Version(installed) else { return (.refused(.installedVersionUnreadable), nil) }

        let body: Data
        switch fetch(url) {
        case .failed(let why): return (.refused(.fetchFailed(why)), nil)
        case .tooLarge: return (.refused(.oversized), nil)
        case .body(let status, let d):
            guard status == 200 else { return (.refused(.fetchFailed("the server answered \(status)")), nil) }
            guard d.count <= maxBytes else { return (.refused(.oversized), nil) }
            body = d
        }

        let payload: Payload
        switch verify(body, keys: pubs) {
        case .failure(let r): return (.refused(r), nil)
        case .success(let p): payload = p
        }
        // The signature holds from here: what is left is whether this feed is current and sane.
        guard let latest = Version(payload.latest), let minimum = Version(payload.minimumSafe) else {
            return (.refused(.malformed("a version is unreadable")), nil)
        }
        guard minimum <= latest else { return (.refused(.malformed("minimum safe version is above the latest")), nil) }
        guard payload.expiresAt > now else { return (.refused(.expired), nil) }
        guard payload.issuedAt <= now.addingTimeInterval(maxFutureSkew) else { return (.refused(.futureDated), nil) }
        // A saved state dated past the skew window was not written by an accepted feed (the check refuses those), so it is
        // ignored rather than allowed to mark every real feed stale.
        // A saved state dated past the skew window was not written by an accepted feed (the check refuses those), so it is
        // ignored. The saved state is a file an agent can write, so it only ever decides staleness, never safety.
        let stale = last.map { $0.issuedAt <= now.addingTimeInterval(maxFutureSkew) && payload.issuedAt < $0.issuedAt } ?? false
        let state = State(issuedAt: payload.issuedAt, latest: payload.latest, minimumSafe: payload.minimumSafe)
        // The minimum safe version only goes up, so a signed, unexpired feed that puts this build below its minimum is true
        // however old it is: the kill-switch signal comes before the stale refusal. A stale feed's state is not saved.
        if have < minimum {
            return (.belowMinimumSafe(installed: installed, minimum: payload.minimumSafe, latest: payload.latest, notesURL: payload.notesURL), stale ? nil : state)
        }
        if stale { return (.refused(.stale), nil) }
        // A latest below the installed version is never offered: it reads as up to date.
        if have < latest { return (.updateAvailable(version: payload.latest, notesURL: payload.notesURL), state) }
        return (.upToDate(installed: installed, latest: payload.latest), state)
    }

    /// The envelope's signature checked first, then the payload decoded and its fields validated.
    static func verify(_ body: Data, keys: [Curve25519.Signing.PublicKey]) -> Swift.Result<Payload, Refusal> {
        guard let env = try? JSONDecoder().decode(Envelope.self, from: body),
              let payloadBytes = Data(base64Encoded: env.payload), let sig = Data(base64Encoded: env.signature) else {
            return .failure(.malformed("not a feed envelope"))
        }
        let signed = Data(signingPrefix.utf8) + payloadBytes
        guard keys.contains(where: { $0.isValidSignature(sig, for: signed) }) else { return .failure(.badSignature) }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        guard let p = try? dec.decode(Payload.self, from: payloadBytes) else { return .failure(.malformed("the signed document is not a feed")) }
        guard p.format == 1 else { return .failure(.malformed("feed format \(p.format) is not known")) }
        guard p.expiresAt > p.issuedAt else { return .failure(.malformed("expires before it was issued")) }
        guard p.expiresAt.timeIntervalSince(p.issuedAt) <= maxLifetime else { return .failure(.malformed("it lives longer than 90 days")) }
        guard p.artifacts.count <= 32, p.artifacts.allSatisfy({ Self.isName($0.name) && Self.isSHA256($0.sha256) }) else {
            return .failure(.malformed("an artifact entry is not a file name and a SHA-256"))
        }
        guard Self.isNotesURL(p.notesURL) else { return .failure(.malformed("the notes address is not a plain https address")) }
        return .success(p)
    }

    /// https, a host, no credentials, no query, no fragment.
    static func feedAddress(_ s: String) -> URL? {
        guard let c = URLComponents(string: s), c.scheme == "https", let h = c.host, !h.isEmpty,
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil else { return nil }
        return c.url
    }

    static func isNotesURL(_ s: String) -> Bool {
        s.utf8.count <= 300 && s.unicodeScalars.allSatisfy { $0.value > 32 && $0.value < 127 } && feedAddress(s) != nil
    }
    static func isName(_ s: String) -> Bool { s.range(of: "^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$", options: .regularExpression) != nil }
    static func isSHA256(_ s: String) -> Bool { s.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil }

    // MARK: Version

    /// `0.5.0`, `0.5.0-rc.2`: numeric parts, then an optional pre-release that sorts below the same release.
    public struct Version: Comparable, Sendable {
        let nums: [Int]
        let pre: [String]
        public init?(_ s: String) {
            guard s.utf8.count <= 40 else { return nil }
            let halves = s.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
            guard let core = halves.first else { return nil }
            // Each numeric part is 1 to 9 ASCII digits: no sign, no space, nothing Int() would quietly accept.
            let parts = core.split(separator: ".", omittingEmptySubsequences: false).map { p -> Int? in
                (1...9).contains(p.utf8.count) && p.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) ? Int(p) : nil
            }
            guard (1...4).contains(parts.count), parts.allSatisfy({ $0 != nil }) else { return nil }
            nums = parts.map { $0! }
            if halves.count == 2 {
                let ids = halves[1].split(separator: ".", omittingEmptySubsequences: false).map(String.init)
                guard !ids.isEmpty, ids.allSatisfy({ $0.range(of: "^[0-9A-Za-z]+$", options: .regularExpression) != nil }) else { return nil }
                pre = ids
            } else { pre = [] }
        }
        public static func < (a: Version, b: Version) -> Bool {
            for i in 0..<max(a.nums.count, b.nums.count) {
                let x = i < a.nums.count ? a.nums[i] : 0, y = i < b.nums.count ? b.nums[i] : 0
                if x != y { return x < y }
            }
            if a.pre.isEmpty != b.pre.isEmpty { return !a.pre.isEmpty }   // a release is above its pre-releases
            for i in 0..<min(a.pre.count, b.pre.count) where a.pre[i] != b.pre[i] {
                if let x = Int(a.pre[i]), let y = Int(b.pre[i]) { return x < y }
                if Int(a.pre[i]) != nil { return true }                    // numbers sort below words
                if Int(b.pre[i]) != nil { return false }
                return a.pre[i] < b.pre[i]
            }
            return a.pre.count < b.pre.count
        }
        public static func == (a: Version, b: Version) -> Bool { !(a < b) && !(b < a) }
    }

    // MARK: Words

    /// The result in plain words; never any key material, never the feed body.
    public static func words(_ r: Result) -> String {
        switch r {
        case .inactive(.optedOut): return "Update check is off. Turn it on with: hushporter update on"
        case .inactive(.noFeedKey): return "No feed key set: this build has no update feed key, so the update check does nothing."
        case .inactive(.noFeedURL): return "No feed address set: this build has no update feed address, so the update check does nothing."
        case .upToDate(let i, let l): return "Up to date: this is \(i); the latest release is \(l)."
        case .updateAvailable(let v, let n): return "Update available: \(v). Release notes: \(n)\nTo update, run ./install.sh from the Hushporter folder."
        case .belowMinimumSafe(let i, let m, let l, let n):
            return "Below the minimum safe version: this is \(i) and \(m) is the lowest that is safe. Update to \(l) now: run ./install.sh from the Hushporter folder. Release notes: \(n)"
        case .refused(let why): return "The update feed was refused: " + refusal(why)
        }
    }

    static func refusal(_ r: Refusal) -> String {
        switch r {
        case .badFeedAddress: return "its address is not a plain https address."
        case .keyUnusable: return "the key compiled into this build is not a usable public key."
        case .installedVersionUnreadable: return "this build's version number cannot be read."
        case .fetchFailed(let why): return "it could not be fetched (\(why))."
        case .oversized: return "it is larger than \(maxBytes / 1024) KB."
        case .malformed(let why): return "it is malformed (\(why))."
        case .badSignature: return "its signature does not match the key in this build."
        case .expired: return "it has expired."
        case .futureDated: return "it is dated in the future."
        case .stale: return "it is older than one already accepted (a replay of an old feed)."
        }
    }

    // MARK: Network

    /// One GET: ephemeral session, no cookies, no cache, no proxy, system anchors only, no redirects (a redirect is a
    /// failure), the body cut off past `maxBytes`, no query string, and only the fixed `requestHeaders` (URLSession still
    /// adds Accept-Encoding and Connection; docs/UPDATE-FEED.md lists the exact request).
    public static func request(_ url: URL) -> URLRequest {
        var req = URLRequest(url: url, timeoutInterval: 15)
        req.httpShouldHandleCookies = false
        for (k, v) in requestHeaders { req.setValue(v, forHTTPHeaderField: k) }
        return req
    }

    public static func liveFetch(_ url: URL) -> Fetched {
        let req = request(url)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.httpCookieAcceptPolicy = .never
        cfg.httpShouldSetCookies = false
        cfg.httpCookieStorage = nil
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.timeoutIntervalForResource = 30   // the whole fetch, so a slow drip cannot hold the check open
        let capped = CappedDelegate(cap: maxBytes)
        let session = URLSession(configuration: cfg, delegate: capped, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        session.dataTask(with: req).resume()
        capped.done.wait()
        return capped.outcome
    }

    final class CappedDelegate: SystemTrustDelegate, URLSessionDataDelegate, @unchecked Sendable {
        let cap: Int
        let done = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private var data = Data(), status = 0, over = false, broken = false
        init(cap: Int) { self.cap = cap; super.init() }

        var outcome: Fetched {
            lock.withLock {
                if over { return .tooLarge }
                // A fixed phrase: nothing from the server or from the error's localized text.
                if broken { return .failed("the connection failed or timed out") }
                return .body(status: status, data)
            }
        }
        func urlSession(_ s: URLSession, dataTask: URLSessionDataTask, didReceive r: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            let stop = lock.withLock { () -> Bool in
                status = (r as? HTTPURLResponse)?.statusCode ?? 0
                if r.expectedContentLength > Int64(cap) { over = true }
                return over
            }
            completionHandler(stop ? .cancel : .allow)
        }
        func urlSession(_ s: URLSession, dataTask: URLSessionDataTask, didReceive d: Data) {
            let stop = lock.withLock { () -> Bool in
                data.append(d)
                if data.count > cap { over = true }
                return over
            }
            if stop { dataTask.cancel() }
        }
        func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse,
                        newRequest: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
        func urlSession(_ s: URLSession, task: URLSessionTask, didCompleteWithError e: Error?) {
            lock.withLock { if e != nil && !over { broken = true } }
            done.signal()
        }
    }
}
