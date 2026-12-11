import CryptoKit
import Foundation

/// Stand-in 5.2, the consumer's side of a SigV4 site: an AWS Signature Version 4 over the request with the key's
/// handle as the access key id and "stand-in" as the secret. The gate checks only its shape (the handle in
/// Credential, the key's region and service) and signs again with the real key, so this signature never reaches AWS.
enum SigV4Handle {
    static func sign(_ r: inout URLRequest, host: String, path: String, accessKeyId: String, region: String, service: String, now: Date = Date()) {
        let body = r.httpBody ?? Data()
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
        let amzDate = f.string(from: now), day = String(amzDate.prefix(8))
        let bodyHash = hex(SHA256.hash(data: body))
        r.setValue(amzDate, forHTTPHeaderField: "X-Amz-Date")
        r.setValue(bodyHash, forHTTPHeaderField: "X-Amz-Content-SHA256")
        var headers: [(String, String)] = [("host", host), ("x-amz-content-sha256", bodyHash), ("x-amz-date", amzDate)]
        for (k, v) in r.allHTTPHeaderFields ?? [:] {
            let l = k.lowercased()
            if l == "content-type" || l == "content-md5" || (l.hasPrefix("x-amz-") && !["x-amz-date", "x-amz-content-sha256"].contains(l)) {
                headers.append((l, v.trimmingCharacters(in: .whitespaces)))
            }
        }
        headers.sort { $0.0 < $1.0 }
        let parts = path.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let query = parts.count > 1 ? parts[1].split(separator: "&").map { $0.contains("=") ? String($0) : "\($0)=" }.sorted().joined(separator: "&") : ""
        let signedNames = headers.map(\.0).joined(separator: ";")
        let canonical = [r.httpMethod ?? "GET", String(parts[0]), query, headers.map { "\($0.0):\($0.1)\n" }.joined(), signedNames, bodyHash].joined(separator: "\n")
        let scope = "\(day)/\(region)/\(service)/aws4_request"
        let toSign = "AWS4-HMAC-SHA256\n\(amzDate)\n\(scope)\n\(hex(SHA256.hash(data: Data(canonical.utf8))))"
        var k = SymmetricKey(data: Data("AWS4stand-in".utf8))
        for p in [day, region, service, "aws4_request"] { k = SymmetricKey(data: Data(HMAC<SHA256>.authenticationCode(for: Data(p.utf8), using: k))) }
        let sig = hex(HMAC<SHA256>.authenticationCode(for: Data(toSign.utf8), using: k))
        r.setValue("AWS4-HMAC-SHA256 Credential=\(accessKeyId)/\(scope), SignedHeaders=\(signedNames), Signature=\(sig)", forHTTPHeaderField: "Authorization")
    }

    static func hex<D: Sequence>(_ d: D) -> String where D.Element == UInt8 { d.map { String(format: "%02x", $0) }.joined() }
}
