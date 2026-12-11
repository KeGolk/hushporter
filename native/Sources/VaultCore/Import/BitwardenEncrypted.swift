import CommonCrypto
import CryptoKit
import Foundation

/// Bitwarden's "Password protected" encrypted JSON export (import spec 2.3). The algorithm is Bitwarden's documented
/// one [verify against a test export on the owner's Mac before relying on it]: PBKDF2-SHA256 of the password with the
/// file's salt, stretched with HKDF-Expand into an encryption key ("enc") and a MAC key ("mac"); every value is a
/// type-2 EncString, `2.iv|ciphertext|mac`, AES-256-CBC with HMAC-SHA256 over iv and ciphertext. The password is
/// typed in our panel; the file itself is never decrypted to disk.
public enum BitwardenEncrypted {
    struct File: Decodable {
        var encrypted: Bool?; var passwordProtected: Bool?; var salt: String?; var kdfType: Int?; var kdfIterations: Int?
        var encKeyValidation_DO_NOT_EDIT: String?; var data: String?
    }

    public static func isPasswordProtected(_ data: Data) -> Bool {
        (try? JSONDecoder().decode(File.self, from: data)).map { $0.encrypted == true && $0.passwordProtected == true } ?? false
    }

    /// The plain export JSON, ready for `ImportParse.parse(_, as: .bitwardenJSON)`.
    public static func open(_ data: Data, password: Data) throws -> Data {
        guard let f = try? JSONDecoder().decode(File.self, from: data), f.encrypted == true else { throw ImportError.unreadable("not a Bitwarden encrypted export") }
        guard f.passwordProtected == true else {
            throw ImportError.unreadable("this export can only be opened by its Bitwarden account; export again with \"Password protected\"")
        }
        guard f.kdfType == 0 else {
            throw ImportError.unreadable("this export uses Argon2id, which Hushporter cannot open yet; import from Bitwarden directly instead")
        }
        guard let salt = f.salt, let rounds = f.kdfIterations, (5_000...10_000_000).contains(rounds),
              let check = f.encKeyValidation_DO_NOT_EDIT, let body = f.data else { throw ImportError.unreadable("incomplete Bitwarden export") }
        let (enc, mac) = keys(password: password, salt: Data(salt.utf8), rounds: rounds)
        guard (try? decrypt(check, enc: enc, mac: mac)) != nil else { throw ImportError.unreadable("wrong password") }
        return try decrypt(body, enc: enc, mac: mac)
    }

    static func keys(password: Data, salt: Data, rounds: Int) -> (SymmetricKey, SymmetricKey) {
        var master = [UInt8](repeating: 0, count: 32)
        password.withUnsafeBytes { pw in salt.withUnsafeBytes { s in
            _ = CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw.bindMemory(to: Int8.self).baseAddress, password.count,
                                     s.bindMemory(to: UInt8.self).baseAddress, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                                     UInt32(rounds), &master, 32)
        } }
        let prk = SymmetricKey(data: master)
        return (HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("enc".utf8), outputByteCount: 32),
                HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("mac".utf8), outputByteCount: 32))
    }

    static func decrypt(_ encString: String, enc: SymmetricKey, mac: SymmetricKey) throws -> Data {
        guard encString.hasPrefix("2.") else { throw ImportError.unreadable("unsupported Bitwarden encryption type") }
        let parts = encString.dropFirst(2).split(separator: "|").map { Data(base64Encoded: String($0)) }
        guard parts.count == 3, let iv = parts[0], let ct = parts[1], let tag = parts[2], iv.count == 16 else { throw ImportError.unreadable("broken Bitwarden value") }
        guard HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: iv + ct, using: mac) else { throw ImportError.unreadable("Bitwarden value fails its check") }
        var out = [UInt8](repeating: 0, count: ct.count + 16)
        var moved = 0
        let s = ct.withUnsafeBytes { c in iv.withUnsafeBytes { v in enc.withUnsafeBytes { k in
            CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), k.baseAddress, 32,
                    v.baseAddress, c.baseAddress, ct.count, &out, out.count, &moved)
        } } }
        guard s == kCCSuccess else { throw ImportError.unreadable("Bitwarden value does not decrypt") }
        return Data(out.prefix(moved))
    }
}
