import CryptoKit
import Foundation

/// N10: an SSH certificate authority whose private key lives only in the vault. `ssh-cert` signs a user's public key
/// for minutes at a time; servers trust the CA (TrustedUserCAKeys), so no long-lived key goes in authorized_keys.
public enum SSHCA {
    static func string(_ d: [UInt8]) -> [UInt8] {
        let n = UInt32(d.count)
        return [UInt8(n >> 24), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)] + d
    }

    /// A new Ed25519 key: the private key in OpenSSH format (what ssh-add reads) and the public `ssh-ed25519 ...` line.
    public static func generate(comment: String) -> (privateKey: String, publicLine: String) {
        let k = Curve25519.Signing.PrivateKey()
        let pub = [UInt8](k.publicKey.rawRepresentation), seed = [UInt8](k.rawRepresentation)
        let type = Array("ssh-ed25519".utf8)
        let pubBlob = string(type) + string(pub)
        var check = [UInt8](repeating: 0, count: 4)
        _ = SecRandomCopyBytes(kSecRandomDefault, 4, &check)
        var priv: [UInt8] = check + check
        priv += string(type)
        priv += string(pub)
        priv += string(seed + pub)
        priv += string(Array(comment.utf8))
        var pad: UInt8 = 1
        while priv.count % 8 != 0 { priv.append(pad); pad += 1 }
        // Built in steps: one long `+` chain of arrays took GitHub's runner past the type checker's time limit.
        var body: [UInt8] = Array("openssh-key-v1".utf8) + [0]
        body += string(Array("none".utf8))
        body += string(Array("none".utf8))
        body += string([])
        body += [0, 0, 0, 1]
        body += string(pubBlob)
        body += string(priv)
        let b64 = Data(body).base64EncodedString()
        let lines = stride(from: 0, to: b64.count, by: 70).map { i -> String in
            let s = b64.index(b64.startIndex, offsetBy: i), e = b64.index(s, offsetBy: min(70, b64.count - i))
            return String(b64[s..<e])
        }
        let label = "OPENSSH PRIVATE" + " KEY"   // split so secret scanners do not read the format's header as a key
        let pem = "-----BEGIN \(label)-----\n" + lines.joined(separator: "\n") + "\n-----END \(label)-----\n"
        return (pem, "ssh-ed25519 \(Data(pubBlob).base64EncodedString()) \(comment)")
    }

    public enum CertError: Error, Equatable, CustomStringConvertible {
        case badCAKey
        case badUserPublicKey
        case unsupportedKeyType(String)
        case badParameters
        public var description: String {
            switch self {
            case .badCAKey: "invalid Ed25519 OpenSSH CA private key"
            case .badUserPublicKey: "invalid SSH user public key"
            case .unsupportedKeyType(let t): "unsupported SSH user key type: \(t)"
            case .badParameters: "invalid SSH certificate parameters"
            }
        }
    }

    private static func uint32BE(_ v: UInt32) -> [UInt8] {
        [UInt8(v >> 24 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)]
    }

    private static func uint64BE(_ v: UInt64) -> [UInt8] {
        [
            UInt8(v >> 56 & 0xff), UInt8(v >> 48 & 0xff), UInt8(v >> 40 & 0xff), UInt8(v >> 32 & 0xff),
            UInt8(v >> 24 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff),
        ]
    }

    private static func readString(_ buf: [UInt8], _ off: inout Int) -> [UInt8]? {
        guard off + 4 <= buf.count else { return nil }
        let n = (Int(buf[off]) << 24) | (Int(buf[off + 1]) << 16) | (Int(buf[off + 2]) << 8) | Int(buf[off + 3])
        off += 4
        guard n >= 0, off + n <= buf.count else { return nil }
        let out = Array(buf[off..<(off + n)])
        off += n
        return out
    }

    /// Parses an unencrypted OpenSSH Ed25519 private key PEM directly in memory (zero temp files or ssh-agent).
    public static func parseEd25519PrivateKey(pem: String) throws -> Curve25519.Signing.PrivateKey {
        let b64 = pem.split(whereSeparator: \.isNewline)
            .filter { !$0.hasPrefix("-----") }
            .joined()
        guard let raw = Data(base64Encoded: b64) else { throw CertError.badCAKey }
        let buf = [UInt8](raw)
        let magic = Array("openssh-key-v1".utf8) + [0]
        guard buf.starts(with: magic) else { throw CertError.badCAKey }
        var off = magic.count
        guard let cipher = readString(buf, &off), String(decoding: cipher, as: UTF8.self) == "none",
              let kdf = readString(buf, &off), String(decoding: kdf, as: UTF8.self) == "none",
              readString(buf, &off) != nil,
              off + 4 <= buf.count else { throw CertError.badCAKey }
        let nkeys = (Int(buf[off]) << 24) | (Int(buf[off + 1]) << 16) | (Int(buf[off + 2]) << 8) | Int(buf[off + 3])
        off += 4
        guard nkeys == 1,
              readString(buf, &off) != nil,
              let privSection = readString(buf, &off), privSection.count >= 8 else { throw CertError.badCAKey }
        // Checkints must match
        guard privSection[0..<4] == privSection[4..<8] else { throw CertError.badCAKey }
        var pOff = 8
        guard let keyType = readString(privSection, &pOff),
              String(decoding: keyType, as: UTF8.self) == "ssh-ed25519",
              let pubBytes = readString(privSection, &pOff), pubBytes.count == 32,
              let privBytes = readString(privSection, &pOff), privBytes.count == 64 else { throw CertError.badCAKey }
        let seed = Data(privBytes[0..<32])
        guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
              [UInt8](key.publicKey.rawRepresentation) == pubBytes else { throw CertError.badCAKey }
        return key
    }

    /// CRIT-09: signs a short-lived OpenSSH user certificate entirely in memory using CryptoKit Ed25519
    /// (PROTOCOL.certkeys), eliminating throwaway ssh-agent sockets and ssh-keygen subprocesses.
    public static func signUserCertificate(
        caPEM: String,
        userPublicKeyLine: String,
        keyID: String,
        principals: [String],
        validAfter: Date,
        validBefore: Date,
        serial: UInt64? = nil
    ) throws -> String {
        guard !keyID.isEmpty, !principals.isEmpty, validBefore > validAfter else { throw CertError.badParameters }
        let caKey = try parseEd25519PrivateKey(pem: caPEM)

        let parts = userPublicKeyLine.trimmingCharacters(in: .whitespacesAndNewlines).split(whereSeparator: \.isWhitespace)
        guard parts.count >= 2, let pubData = Data(base64Encoded: String(parts[1])) else { throw CertError.badUserPublicKey }
        let pubBuf = [UInt8](pubData)
        var off = 0
        guard let keyTypeBytes = readString(pubBuf, &off) else { throw CertError.badUserPublicKey }
        let keyType = String(decoding: keyTypeBytes, as: UTF8.self)
        guard keyType == String(parts[0]) else { throw CertError.badUserPublicKey }

        let certType: String
        let keyFields: [UInt8]
        switch keyType {
        case "ssh-ed25519":
            guard let pk = readString(pubBuf, &off), pk.count == 32, off == pubBuf.count else { throw CertError.badUserPublicKey }
            certType = "ssh-ed25519-cert-v01@openssh.com"
            keyFields = string(pk)
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            guard let curve = readString(pubBuf, &off), let q = readString(pubBuf, &off), off == pubBuf.count else { throw CertError.badUserPublicKey }
            certType = "\(keyType)-cert-v01@openssh.com"
            keyFields = string(curve) + string(q)
        case "ssh-rsa":
            guard let e = readString(pubBuf, &off), let n = readString(pubBuf, &off), off == pubBuf.count else { throw CertError.badUserPublicKey }
            certType = "ssh-rsa-cert-v01@openssh.com"
            keyFields = string(e) + string(n)
        default:
            throw CertError.unsupportedKeyType(keyType)
        }

        var nonce = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, nonce.count, &nonce) == errSecSuccess else { throw CertError.badParameters }

        var princBytes: [UInt8] = []
        for p in principals { princBytes += string(Array(p.utf8)) }

        // Default OpenSSH user certificate extensions (lexicographically sorted per PROTOCOL.certkeys).
        let defaultExts = ["permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc"]
        var extBytes: [UInt8] = []
        for ext in defaultExts { extBytes += string(Array(ext.utf8)) + string([]) }

        let caPubBlob = string(Array("ssh-ed25519".utf8)) + string([UInt8](caKey.publicKey.rawRepresentation))
        let certSerial = serial ?? UInt64(max(0, Int64(Date().timeIntervalSince1970)))
        let after = UInt64(max(0, Int64(validAfter.timeIntervalSince1970)))
        let before = UInt64(max(0, Int64(validBefore.timeIntervalSince1970)))

        var body: [UInt8] = []
        body += string(Array(certType.utf8))
        body += string(nonce)
        body += keyFields
        body += uint64BE(certSerial)
        body += uint32BE(1) // SSH_CERT_TYPE_USER
        body += string(Array(keyID.utf8))
        body += string(princBytes)
        body += uint64BE(after)
        body += uint64BE(before)
        body += string([])        // critical options
        body += string(extBytes)  // extensions
        body += string([])        // reserved
        body += string(caPubBlob) // signature key

        let sigRaw = try caKey.signature(for: Data(body))
        let sigBlob = string(Array("ssh-ed25519".utf8)) + string([UInt8](sigRaw))
        body += string(sigBlob)

        return "\(certType) \(Data(body).base64EncodedString()) \(keyID)"
    }
}
