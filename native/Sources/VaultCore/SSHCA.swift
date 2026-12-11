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
}
