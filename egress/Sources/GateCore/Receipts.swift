import CryptoKit
import Darwin
import Foundation
import VaultCore

/// Stand-in 9: one value-free JSON line per decision, written before the request leaves. Each line carries `n` (its
/// number from 0) and `prev`, the HMAC-SHA-256 hex under the receipt key of the line before (`start` for the first),
/// so an edited, removed or reordered line breaks the chain. The head (`count` and `last`, the link over the last
/// line) is kept outside the log, and checked when the log opens, which catches a cut at the end. A log that does not
/// verify throws: the quotas rebuilt from it could otherwise be given back by deleting lines.
public final class Receipts: @unchecked Sendable {
    public struct Head: Equatable, Sendable {
        public let count: Int
        public let last: String
        public init(count: Int, last: String) { self.count = count; self.last = last }
    }

    public struct Broken: Error, CustomStringConvertible {
        public let line: Int
        public var description: String { "the receipt log does not verify at line \(line)" }
    }

    public struct Unusable: Error, CustomStringConvertible {
        public let description: String
    }

    /// SPEC 9: each key's quota counts the forwards its receipt log holds, so a quota lasts as long as the log, not one
    /// gate run. The one place this is chosen (a decision card for the maintainer, 2026-10-29): false keeps the old
    /// reading, a quota per run, and nothing is rebuilt.
    public static let quotasOutliveARun = true

    let path: String
    let key: SymmetricKey
    /// A relay MUST have each line on stable storage before the request leaves (F_FULLFSYNC on macOS).
    let sync: Bool
    let lock = NSLock()
    private let fd: Int32
    private let ident: (dev: dev_t, ino: ino_t)
    private var n: Int
    private var last: String
    /// Where each line starts, and where the log ends, for exports.
    private var offsets: [off_t]
    private var size: off_t
    /// How many `forward` lines named each key when the log opened: what each key's quota had spent.
    public let forwards: [String: Int]
    /// Applied to every string before it is written (after CR and LF are dropped): the server scrubs values out here,
    /// so a value an agent put in a target cannot reach the log.
    public var clean: (String) -> String = { $0 }
    /// The clock for `ts` (the harness's test clock).
    public var now: () -> Date = { Date() }
    /// Called with the new head after each line, under the log's lock (keep it short): the gate hands it to the broker.
    public var onWrite: ((Head) -> Void)?
    /// The sync call (F_FULLFSYNC); a test makes it fail.
    var fullSync: (Int32) -> Int32 = { fcntl($0, F_FULLFSYNC) }
    private let iso: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    /// Opens (or creates, 0600) the log at `path` and checks every line, and with `head`, that the log ends where the
    /// head says. `key` is at least 32 random bytes held where the values are.
    ///
    /// `headMayLag`: the head is stored after the line it covers (the gate's, in the keychain), so a crash can leave
    /// it behind the log. Then a log that runs past the head opens, as long as the head matches the line it names, and
    /// an unterminated last line beyond the head (a write the crash cut) is dropped. A cut back to the head is the
    /// loss a crash can cause anyway (SPEC 9); a cut below it, or any other change, still stops the open.
    public init(path: String, key: Data, head: Head?, sync: Bool, headMayLag: Bool = false) throws {
        guard key.count >= 32 else { throw Unusable(description: "a receipt key is at least 32 bytes") }
        self.path = path; self.key = SymmetricKey(data: key); self.sync = sync
        signingKey = Receipts.signingKey(from: self.key)
        // The log is the file at the path: never a symbolic or hard link to somewhere else, and this user's (OwnFile).
        let fd = OwnFile.open(path, read: true)
        guard fd >= 0 else {
            throw Unusable(description: errno == EPERM ? "the receipt log is not a plain file with one name owned by you"
                                                       : "cannot open the receipt log (\(String(cString: strerror(errno))))")
        }
        var st = stat()
        guard fstat(fd, &st) == 0 else { close(fd); throw Unusable(description: "cannot read the receipt log") }
        // Read through the descriptor, so the bytes checked are the file that is appended to.
        var data = Data(count: Int(st.st_size))
        let got = data.withUnsafeMutableBytes { pread(fd, $0.baseAddress, Int(st.st_size), 0) }
        guard got == Int(st.st_size) else { close(fd); throw Unusable(description: "cannot read the receipt log") }
        var prev = "start", count = 0, offsets: [off_t] = [], at = 0
        var atHead: String? = head?.count == 0 ? "start" : nil
        var forwards: [String: Int] = [:]
        let segments = data.split(separator: 0x0A, omittingEmptySubsequences: false)
        var size = st.st_size
        for (i, line) in segments.enumerated() {
            defer { at += line.count + 1 }
            if line.isEmpty { continue }
            if headMayLag, i == segments.count - 1, count >= (head?.count ?? 0) {
                // No newline after it: a write the crash cut short, past what the head covers.
                guard ftruncate(fd, off_t(at)) == 0 else { close(fd); throw Unusable(description: "cannot drop a cut last line") }
                size = off_t(at)
                break
            }
            guard let e = try? JSONSerialization.jsonObject(with: line) as? [String: Any], e["prev"] as? String == prev,
                  GrantJOSE.integer(e["n"]) == count else { close(fd); throw Broken(line: count) }
            if e["decision"] as? String == "forward", let name = e["name"] as? String { forwards[name, default: 0] += 1 }
            offsets.append(off_t(at))
            prev = Receipts.link(Data(line), self.key)
            count += 1
            if count == head?.count { atHead = prev }
        }
        if let head {
            let holds = headMayLag ? head.count <= count && atHead == head.last : head.count == count && head.last == prev
            if !holds { close(fd); throw Broken(line: min(head.count, count)) }
        }
        self.fd = fd; self.ident = (st.st_dev, st.st_ino)
        self.n = count; self.last = prev; self.offsets = offsets; self.size = size; self.forwards = forwards
    }

    deinit { close(fd) }

    static func link(_ line: Data, _ key: SymmetricKey) -> String {
        HMAC<SHA256>.authenticationCode(for: line, using: key).map { String(format: "%02x", $0) }.joined()
    }

    /// The head to keep outside the log.
    public func head() -> Head { lock.withLock { Head(count: n, last: last) } }

    /// Appends one line: `v`, `n` and `ts`, then `fields` in order, then `prev`. Values are a String, an Int, a
    /// [String] or NSNull. Returns the line's `n`, or nil when it could not be written (or synced): then the request
    /// must not go (`audit-failed`). A log that was moved, deleted or replaced takes no more lines.
    @discardableResult
    public func write(_ fields: KeyValuePairs<String, Any>) -> Int? { write(fields.map { ($0.key, $0.value) }) }

    @discardableResult
    public func write(_ fields: [(String, Any)]) -> Int? {
        lock.lock(); defer { lock.unlock() }
        var line = #"{"v":"sti1","n":\#(n),"ts":"\#(iso.string(from: now()))""#
        for (k, v) in fields {
            guard let j = json(v) else { return nil }
            line += ",\(Receipts.quote(k)):\(j)"
        }
        line += #","prev":"\#(last)"}"#
        var st = stat()
        guard stat(path, &st) == 0, st.st_dev == ident.dev, st.st_ino == ident.ino, OwnFile.isOwnPlain(fd) else { return nil }
        let bytes = Array((line + "\n").utf8)
        var done = 0
        while done < bytes.count {
            let w = bytes.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + done, bytes.count - done) }
            if w < 0, errno == EINTR { continue }
            guard w > 0 else { _ = ftruncate(fd, size); return nil }
            done += w
        }
        // Darwin's fsync can leave the line in the drive's cache; F_FULLFSYNC asks the drive to write it.
        if sync, fullSync(fd) != 0 { _ = ftruncate(fd, size); return nil }
        offsets.append(size)
        size += off_t(bytes.count)
        last = Receipts.link(Data(line.utf8), key)
        n += 1
        onWrite?(Head(count: n, last: last))
        return n - 1
    }

    /// The lines whose `n` runs from `from` to `to`, both included, each exactly as written; nil unless both name
    /// written lines.
    public func lines(from: Int, to: Int) -> [String]? {
        lock.lock(); defer { lock.unlock() }
        guard from >= 0, to >= from, to < n else { return nil }
        let start = offsets[from], end = to + 1 < offsets.count ? offsets[to + 1] : size
        var d = Data(count: Int(end - start))
        let got = d.withUnsafeMutableBytes { pread(fd, $0.baseAddress, Int(end - start), start) }
        guard got == Int(end - start) else { return nil }
        let out = d.split(separator: 0x0A).map { String(decoding: $0, as: UTF8.self) }
        return out.count == to - from + 1 ? out : nil
    }

    // MARK: Exports (Stand-in 9.1)

    /// The receipt signing key, derived from the receipt key, so the vault holds one secret and the key that checks
    /// exports (`receipt_jwk`) is the same across restarts.
    public let signingKey: P256.Signing.PrivateKey

    static func signingKey(from key: SymmetricKey) -> P256.Signing.PrivateKey {
        // A scalar of 0 or past the group order is refused by CryptoKit (about 1 in 2^32): the next counter is tried.
        for i in 0..<255 {
            let raw = HKDF<SHA256>.deriveKey(inputKeyMaterial: key, info: Data("stand-in receipt signing key".utf8) + [UInt8(i)], outputByteCount: 32)
            if let k = raw.withUnsafeBytes({ try? P256.Signing.PrivateKey(rawRepresentation: Data($0)) }) { return k }
        }
        preconditionFailure("no P-256 scalar from 255 derivations")
    }

    /// `receipt_jwk` for the manifest.
    public var publicJWK: [String: String] {
        let raw = signingKey.publicKey.x963Representation.dropFirst()
        return ["kty": "EC", "crv": "P-256", "x": DPoP.enc(Data(raw.prefix(32))), "y": DPoP.enc(Data(raw.suffix(32)))]
    }

    /// Lines `from` to `to` and their `sti-export+jwt`: `iss` the audience, `from`, `to`, `count`, `lines_sha256`
    /// (base64url SHA-256 of the lines joined by LF) and `iat`.
    public func export(from: Int, to: Int, issuer: String) -> (lines: [String], jws: String)? {
        guard let lines = lines(from: from, to: to) else { return nil }
        let claims = #"{"iss":\#(Receipts.quote(issuer)),"from":\#(from),"to":\#(to),"count":\#(lines.count),"lines_sha256":"\#(GrantJOSE.sha256u(lines.joined(separator: "\n")))","iat":\#(Int(now().timeIntervalSince1970))}"#
        let input = DPoP.enc(Data(#"{"typ":"sti-export+jwt","alg":"ES256"}"#.utf8)) + "." + DPoP.enc(Data(claims.utf8))
        guard let sig = try? signingKey.signature(for: Data(input.utf8)) else { return nil }
        return (lines, input + "." + DPoP.enc(sig.rawRepresentation))
    }

    // MARK: JSON

    private func json(_ v: Any) -> String? {
        switch v {
        case let s as String:
            return Receipts.quote(clean(s.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")))
        case let i as Int: return String(i)
        case let a as [String]: return "[" + a.compactMap { json($0) }.joined(separator: ",") + "]"
        case is NSNull: return "null"
        default: return nil
        }
    }

    /// Hex to bytes; nil for an odd length or a non-hex digit.
    public static func unhex(_ s: String) -> Data? {
        let b = Array(s.utf8)
        guard b.count % 2 == 0 else { return nil }
        var out = Data()
        for i in stride(from: 0, to: b.count, by: 2) {
            guard let v = UInt8(String(decoding: b[i..<(i + 2)], as: UTF8.self), radix: 16) else { return nil }
            out.append(v)
        }
        return out
    }

    static func quote(_ s: String) -> String {
        let d = (try? JSONSerialization.data(withJSONObject: s, options: [.fragmentsAllowed, .withoutEscapingSlashes])) ?? Data(#""""#.utf8)
        return String(decoding: d, as: UTF8.self)
    }
}
