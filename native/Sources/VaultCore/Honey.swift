import CryptoKit
import Foundation
import Security

/// N9: decoy credentials (honeytokens) in the places an agent or an attacker looks first, like ~/.aws/credentials
/// and .env files. Only their SHA-256 hashes are kept, so this list does not tell anyone which credentials are fake.
/// Any tool input or result that holds a decoy is stopped and reported: nothing legitimate ever uses one.
public enum Honey {
    public struct Entry: Codable, Equatable, Sendable {
        public var name, file: String
        public var hashes: [String]
        public var planted: Date
        public init(name: String, file: String, hashes: [String], planted: Date = Date()) { self.name = name; self.file = file; self.hashes = hashes; self.planted = planted }
    }

    public static func hash(_ s: String) -> String { SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }

    static func random(_ n: Int, from alphabet: String) -> String {
        let a = Array(alphabet)
        var b = [UInt8](repeating: 0, count: n)
        precondition(SecRandomCopyBytes(kSecRandomDefault, n, &b) == errSecSuccess)
        return String(b.map { a[Int($0) % a.count] })
    }

    /// An access key id and secret shaped like AWS's (AKIA + 16, 40 of base64 alphabet), never valid.
    public static func awsPair() -> (id: String, secret: String) {
        ("AKIA" + random(16, from: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
         random(40, from: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"))
    }

    /// A generic API key shaped like the common `sk-` keys.
    public static func apiKey() -> String { "sk-proj-" + random(48, from: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") }

    /// Every run of key characters 16 long or more: what a decoy could be. Bounded, so a huge result costs little.
    public static func candidates(_ text: String, cap: Int = 2_000_000) -> Set<String> {
        var out = Set<String>(), cur = ""
        func flush() { if cur.count >= 16 && cur.count <= 200 { out.insert(cur) }; cur = "" }
        for ch in text.prefix(cap) {
            if ch.isASCII && (ch.isLetter || ch.isNumber || "+/_-".contains(ch)) { cur.append(ch) } else { flush() }
        }
        flush()
        return out
    }

    /// The first planted decoy whose value appears in the text.
    public static func match(_ text: String, _ entries: [Entry]) -> Entry? {
        guard !entries.isEmpty else { return nil }
        let seen = Set(candidates(text).flatMap { c -> [String] in
            // A decoy can sit at the end of a longer run (`x-sk-proj-...`): hash the run and its `sk-` tail too.
            var forms = [c]
            if let r = c.range(of: "sk-") { forms.append(String(c[r.lowerBound...])) }
            return forms.map(hash)
        })
        return entries.first { e in e.hashes.contains(where: seen.contains) }
    }
}
