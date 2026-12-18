import CryptoKit
import Foundation

/// N7: logging an agent's browser in without the agent seeing the password. A login names its site; the browser
/// extension fills only a page whose address is on that site, over HTTPS, after the user's Touch ID in our panel.
public struct LoginRule: Codable, Equatable, Sendable {
    /// https origin of the login page's site, like https://github.com.
    public var site: String
    public var username: String
    /// The vault key holding the TOTP secret (base32), when the site asks for a one-time code.
    public var totpKey: String?
    public init(site: String, username: String, totpKey: String? = nil) { self.site = site; self.username = username; self.totpKey = totpKey }
}

public enum LoginFill {
    /// The login's host, from an https URL; nil for anything else.
    public static func host(of site: String) -> String? {
        origin(of: site)?.host
    }

    /// Canonical HTTPS origin (lowercase host + effective port, default 443); nil for anything else.
    public static func origin(of site: String) -> (host: String, port: Int)? {
        guard let u = URLComponents(string: site),
              u.scheme?.lowercased() == "https",
              let h = u.host?.lowercased(), !h.isEmpty,
              u.user == nil, u.password == nil else { return nil }
        return (h, u.port ?? 443)
    }

    /// A page may be filled when it is HTTPS and matches the login's exact origin (scheme, host, and port).
    /// Subdomains are NOT matched by default (CRIT-07) to prevent credential theft via sibling subdomains;
    /// callers must opt in explicitly via `allowSubdomains: true`.
    public static func pageMatches(_ pageURL: String, site: String, allowSubdomains: Bool = false) -> Bool {
        guard let want = origin(of: site), let got = origin(of: pageURL), got.port == want.port else { return false }
        if got.host == want.host { return true }
        return allowSubdomains && got.host.hasSuffix("." + want.host)
    }

    /// RFC 4648 base32, as authenticator apps write TOTP secrets (spaces and padding ignored).
    public static func base32(_ s: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var bits = 0, value = 0, out = [UInt8]()
        for ch in s.uppercased() where ch != " " && ch != "=" {
            guard let i = alphabet.firstIndex(of: ch) else { return nil }
            value = (value << 5) | i; bits += 5
            if bits >= 8 { out.append(UInt8((value >> (bits - 8)) & 0xff)); bits -= 8 }
        }
        return out.isEmpty ? nil : Data(out)
    }

    /// RFC 6238 TOTP, SHA-1, 30 s, 6 digits: what nearly every site uses.
    public static func totp(secret: Data, at date: Date = Date(), digits: Int = 6, step: TimeInterval = 30) -> String {
        var counter = UInt64(date.timeIntervalSince1970 / step).bigEndian
        let msg = Data(bytes: &counter, count: 8)
        let mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: SymmetricKey(data: secret)))
        let o = Int(mac[19] & 0x0f)
        let n = (UInt32(mac[o] & 0x7f) << 24 | UInt32(mac[o + 1]) << 16 | UInt32(mac[o + 2]) << 8 | UInt32(mac[o + 3])) % UInt32(pow(10, Double(digits)))
        return String(format: "%0\(digits)d", n)
    }

    /// Chrome native messaging: a 32-bit length in native (little-endian) order, then UTF-8 JSON.
    public static func nativeFrame(_ obj: [String: Any]) -> Data? {
        guard let d = try? JSONSerialization.data(withJSONObject: obj) else { return nil }
        var n = UInt32(d.count).littleEndian
        return Data(bytes: &n, count: 4) + d
    }

    /// The extension's id from the public key in its manifest: SHA-256 of the DER key, first 16 bytes, hex as a to p.
    public static func extensionID(publicKeyBase64: String) -> String? {
        guard let der = Data(base64Encoded: publicKeyBase64) else { return nil }
        let h = Array(SHA256.hash(data: der)).prefix(16)
        let a = Array("abcdefghijklmnop")
        return String(h.flatMap { [a[Int($0 >> 4)], a[Int($0 & 0x0f)]] })
    }
}
