import CryptoKit
import Foundation

/// One secret the scanner found (spec section 5). It names a place and a kind; it never holds the value. The value is
/// read again from the file at the moment of an add, by its byte range.
public struct SecretFinding: Codable, Equatable, Sendable {
    /// How sure the scanner is. `name` findings are not offered by default.
    public enum Confidence: String, Codable, Sendable { case structured, shape, name }

    /// `new` is offered; the others are listed but not offered. The vault-aware states (in the vault, leaked, ignored)
    /// come from the review step, which knows the vault.
    public enum Status: String, Codable, Sendable { case new, testKey, protected, shortLived }

    /// The file's path under the home folder, or absolute for a file outside it.
    public var path: String
    /// Byte range of the value in the file as it is on disk (a decoded value, such as a docker `auth`, has its encoded
    /// text as its range), and the 1-based line it starts on.
    public var start: Int, end: Int, line: Int
    /// A `Shapes.table` kind, or "password", "password in URL", "secret by name", "aws secret access key".
    public var kind: String
    /// The suggested vault name, if the scanner could make one.
    public var name: String?
    public var provider: String?
    public var confidence: Confidence
    public var status: Status
    /// HMAC-SHA256 of the value under the scan key, in hex. Nil without a key, and nil for a guessable value
    /// (rule 7: no equality oracle): such a finding is never grouped and never compared with the vault.
    public var fingerprint: String?
    /// Stable per scan key: a keyed hash of place, kind and fingerprint (or the range, when there is no fingerprint).
    public var id: String?

    public init(path: String, start: Int, end: Int, line: Int, kind: String, name: String?, provider: String?,
                confidence: Confidence, status: Status, fingerprint: String? = nil, id: String? = nil) {
        self.path = path; self.start = start; self.end = end; self.line = line; self.kind = kind; self.name = name
        self.provider = provider; self.confidence = confidence; self.status = status; self.fingerprint = fingerprint; self.id = id
    }

    /// The first 8 hex characters, for a line of output.
    public var shortFingerprint: String? { fingerprint.map { String($0.prefix(8)) } }

    /// Ticked by default in a review: a new secret the scanner is sure of.
    public var offered: Bool { status == .new && confidence != .name }

    /// The keyed fingerprint of a value, 32 hex characters.
    static func fingerprint(of value: Data, key: Data) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: value, using: SymmetricKey(data: key))
        return mac.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    static func id(path: String, kind: String, token: String, key: Data) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data("\(path)\u{0}\(kind)\u{0}\(token)".utf8), using: SymmetricKey(data: key))
        return mac.prefix(6).map { String(format: "%02x", $0) }.joined()
    }
}

/// Findings that are the same secret, listed as one row. A finding with no fingerprint (a guessable value, or no scan key)
/// is a group of its own: it is never grouped with another and never compared (spec rule 7, lesson L5).
public struct FindGroup: Equatable, Sendable {
    public var fingerprint: String?
    public var name: String?
    public var kind: String
    public var provider: String?
    public var confidence: SecretFinding.Confidence
    public var status: SecretFinding.Status
    public var findings: [SecretFinding]

    public var places: Int { findings.count }

    public static func group(_ findings: [SecretFinding]) -> [FindGroup] {
        var order: [String] = []
        var byKey: [String: [SecretFinding]] = [:]
        for (i, f) in findings.enumerated() {
            // The index makes a key that no other finding can share.
            let key = f.fingerprint ?? "alone-\(i)"
            if byKey[key] == nil { order.append(key) }
            byKey[key, default: []].append(f)
        }
        return order.map { key in
            let fs = byKey[key]!
            // The name most of the places agree on; a tie goes to the one seen first.
            var counts: [String: Int] = [:]
            for n in fs.compactMap(\.name) { counts[n, default: 0] += 1 }
            var common: String?
            for n in fs.compactMap(\.name) where common == nil || counts[n]! > counts[common!]! { common = n }
            let rank: [SecretFinding.Confidence: Int] = [.structured: 0, .shape: 1, .name: 2]
            let best = fs.min { rank[$0.confidence]! < rank[$1.confidence]! }!
            return FindGroup(fingerprint: fs[0].fingerprint, name: common, kind: best.kind, provider: fs.compactMap(\.provider).first,
                             confidence: best.confidence, status: fs[0].status, findings: fs)
        }
    }
}
