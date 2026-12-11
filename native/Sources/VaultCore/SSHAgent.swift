import CryptoKit
import Foundation

/// N2: the ssh-agent guard's rules. An agent may list keys and ask for a signature, which needs the user's yes;
/// it may never add, remove, lock or unlock keys, or use protocol extensions. The private key never leaves the real
/// agent (the protocol has no way to export one), so what the guard protects is each use of it.
public enum SSHAgent {
    public enum Decision: Equatable { case pass, ask(key: String, comment: String?), refuse }

    static let requestIdentities: UInt8 = 11
    static let signRequest: UInt8 = 13
    public static let failure = frame([5])   // SSH_AGENT_FAILURE

    public static func frame(_ body: [UInt8]) -> Data {
        let n = UInt32(body.count)
        return Data([UInt8(n >> 24), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)] + body)
    }

    /// Splits whole messages off the front of a buffer; leaves a partial one in place.
    public static func messages(_ buf: inout Data, max: Int = 256 * 1024) -> [Data]? {
        var out: [Data] = []
        while buf.count >= 4 {
            let b = [UInt8](buf.prefix(4))
            let n = Int(b[0]) << 24 | Int(b[1]) << 16 | Int(b[2]) << 8 | Int(b[3])
            guard n > 0, n <= max else { return nil }   // nonsense length: drop the connection
            guard buf.count >= 4 + n else { break }
            out.append(Data(buf.prefix(4 + n).dropFirst(4)))
            buf = Data(buf.dropFirst(4 + n))
        }
        return out
    }

    /// What to do with one request body (type byte first). `comments` maps key fingerprints to the agent's comments.
    public static func decide(_ body: Data, comments: [String: String] = [:]) -> Decision {
        guard let t = body.first else { return .refuse }
        switch t {
        case requestIdentities: return .pass
        case signRequest:
            guard let blob = string(body, at: 1) else { return .refuse }
            let fp = fingerprint(blob)
            return .ask(key: fp, comment: comments[fp])
        default: return .refuse   // add (17, 25), remove (18, 19), lock (22), unlock (23), extension (27) and the rest
        }
    }

    /// An SSH string (uint32 length, bytes) at an offset.
    static func string(_ d: Data, at i: Int) -> Data? {
        let b = [UInt8](d)
        guard b.count >= i + 4 else { return nil }
        let n = Int(b[i]) << 24 | Int(b[i + 1]) << 16 | Int(b[i + 2]) << 8 | Int(b[i + 3])
        guard n >= 0, b.count >= i + 4 + n else { return nil }
        return Data(b[(i + 4)..<(i + 4 + n)])
    }

    /// `SHA256:...` as ssh-keygen -l prints it.
    public static func fingerprint(_ blob: Data) -> String {
        "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    /// Reads the identities answer (type 12): fingerprint to comment, so the approval card can name the key.
    public static func identities(_ body: Data) -> [String: String] {
        let b = [UInt8](body)
        guard b.first == 12, b.count >= 5 else { return [:] }
        var count = Int(b[1]) << 24 | Int(b[2]) << 16 | Int(b[3]) << 8 | Int(b[4])
        var i = 5, out: [String: String] = [:]
        while count > 0, let blob = string(body, at: i) {
            i += 4 + blob.count
            guard let c = string(body, at: i) else { break }
            i += 4 + c.count
            out[fingerprint(blob)] = String(decoding: c, as: UTF8.self)
            count -= 1
        }
        return out
    }
}
