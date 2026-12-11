import CommonCrypto
import CryptoKit
import Foundation

/// N12: the Postgres wire gate's protocol pieces. The agent connects to the gate with a placeholder as its password;
/// the gate checks it, logs in to the real server with the real password (SCRAM-SHA-256, or MD5, or cleartext over
/// TLS), then relays messages both ways. The password never reaches the agent: the server never sends it back.
public enum PG {
    public static let sslRequest: UInt32 = 80877103
    public static let gssRequest: UInt32 = 80877104
    public static let cancelRequest: UInt32 = 80877102
    public static let protocol3: UInt32 = 196608

    public static func u32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)] }
    public static func read32(_ b: [UInt8], _ i: Int) -> UInt32 {
        UInt32(b[i]) << 24 | UInt32(b[i + 1]) << 16 | UInt32(b[i + 2]) << 8 | UInt32(b[i + 3])
    }

    /// A typed message: type byte, length (counting itself), body.
    public static func message(_ type: Character, _ body: [UInt8]) -> Data {
        Data([type.asciiValue!] + u32(UInt32(body.count + 4)) + body)
    }

    /// The startup packet: length, protocol 3.0, then name/value pairs each ending in a zero, and a final zero.
    public static func startup(_ params: [(String, String)]) -> Data {
        var body = u32(protocol3)
        for (k, v) in params { body += Array(k.utf8) + [0] + Array(v.utf8) + [0] }
        body.append(0)
        return Data(u32(UInt32(body.count + 4)) + body)
    }

    public static func parseStartup(_ body: [UInt8]) -> [(String, String)]? {
        guard body.count >= 4, read32(body, 0) == protocol3 else { return nil }
        let parts = body[4...].split(separator: 0, omittingEmptySubsequences: false).map { String(decoding: $0, as: UTF8.self) }
        var out: [(String, String)] = [], i = 0
        while i + 1 < parts.count, !parts[i].isEmpty { out.append((parts[i], parts[i + 1])); i += 2 }
        return out
    }

    /// An ErrorResponse the client shows as `FATAL: <text>` with an SQLSTATE.
    public static func error(_ code: String, _ text: String) -> Data {
        message("E", Array("SFATAL".utf8) + [0] + Array("C\(code)".utf8) + [0] + Array("M\(text)".utf8) + [0, 0])
    }

    /// MD5 auth: "md5" + md5(md5(password + user) + salt), in hex.
    public static func md5Password(_ password: String, user: String, salt: [UInt8]) -> String {
        func hex(_ d: some Sequence<UInt8>) -> String { d.map { String(format: "%02x", $0) }.joined() }
        let inner = hex(Insecure.MD5.hash(data: Data((password + user).utf8)))
        return "md5" + hex(Insecure.MD5.hash(data: Data(inner.utf8) + Data(salt)))
    }

    /// SCRAM-SHA-256 (RFC 7677), as the client. One instance per login.
    public struct Scram {
        public let clientNonce: String
        var clientFirstBare = "", serverFirst = "", saltedPassword = [UInt8]()
        public init(nonce: String? = nil) {
            if let nonce { clientNonce = nonce; return }
            var b = [UInt8](repeating: 0, count: 18)
            _ = SecRandomCopyBytes(kSecRandomDefault, b.count, &b)
            clientNonce = Data(b).base64EncodedString()
        }

        /// The SASLInitialResponse body: mechanism, length, client-first-message (user is taken from the startup).
        /// Postgres ignores the SCRAM user name (it uses the startup's); the RFC test vector sets one.
        public mutating func first(user: String = "") -> [UInt8] {
            clientFirstBare = "n=\(user),r=\(clientNonce)"
            let msg = Array(("n,," + clientFirstBare).utf8)
            return Array("SCRAM-SHA-256".utf8) + [0] + u32(UInt32(msg.count)) + msg
        }

        /// The SASLResponse body for the server-first-message; nil when the server's message is not acceptable.
        public mutating func final(serverFirst sf: String, password: String) -> [UInt8]? {
            serverFirst = sf
            var f: [String: String] = [:]
            for part in sf.split(separator: ",") where part.count > 2 { f[String(part.prefix(1))] = String(part.dropFirst(2)) }
            guard let r = f["r"], r.hasPrefix(clientNonce), r.count > clientNonce.count,
                  let s = f["s"].flatMap({ Data(base64Encoded: $0) }), let i = f["i"].flatMap(Int.init), (1...10_000_000).contains(i) else { return nil }
            saltedPassword = Scram.pbkdf2(password, salt: [UInt8](s), rounds: i)
            let withoutProof = "c=biws,r=\(r)"
            let auth = Array("\(clientFirstBare),\(sf),\(withoutProof)".utf8)
            let clientKey = Scram.hmac(saltedPassword, Array("Client Key".utf8))
            let stored = Array(SHA256.hash(data: Data(clientKey)))
            let sig = Scram.hmac(stored, auth)
            let proof = zip(clientKey, sig).map { $0 ^ $1 }
            pendingAuth = auth
            return Array("\(withoutProof),p=\(Data(proof).base64EncodedString())".utf8)
        }
        var pendingAuth = [UInt8]()

        /// The server must prove it knows the password too, or a fake server could take the login.
        public func verify(serverFinal: String) -> Bool {
            guard serverFinal.hasPrefix("v="), let v = Data(base64Encoded: String(serverFinal.dropFirst(2).prefix { $0 != "," })) else { return false }
            let serverKey = Scram.hmac(saltedPassword, Array("Server Key".utf8))
            return Array(v) == Scram.hmac(serverKey, pendingAuth)
        }

        static func hmac(_ key: [UInt8], _ msg: [UInt8]) -> [UInt8] {
            Array(HMAC<SHA256>.authenticationCode(for: Data(msg), using: SymmetricKey(data: Data(key))))
        }

        static func pbkdf2(_ password: String, salt: [UInt8], rounds: Int) -> [UInt8] {
            var out = [UInt8](repeating: 0, count: 32)
            let pw = Array(password.utf8)
            _ = pw.withUnsafeBufferPointer { p in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), p.baseAddress.map { UnsafeRawPointer($0).assumingMemoryBound(to: Int8.self) }, pw.count,
                                     salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(rounds), &out, out.count)
            }
            return out
        }
    }
}
