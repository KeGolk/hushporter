import Foundation
import zlib

/// Stand-in 5.2 and 7.4 step 3: what the swap point reads inside a Basic login and a gzip body.
enum Encoded {
    /// A header value `Basic` (any case), spaces or tabs, and standard base64 with its padding that encodes back to the
    /// same token: what it decodes to, read byte for byte (as Latin-1, so every byte stays one character). nil otherwise.
    static func basic(_ v: String) -> String? {
        let b = Array(v.utf8)
        guard b.count > 6, String(decoding: b[0..<5], as: UTF8.self).lowercased() == "basic", b[5] == 0x20 || b[5] == 0x09 else { return nil }
        let token = String(decoding: b[5...].drop { $0 == 0x20 || $0 == 0x09 }, as: UTF8.self)
        guard !token.isEmpty, let d = Data(base64Encoded: token), d.base64EncodedString() == token else { return nil }
        return String(data: d, encoding: .isoLatin1)
    }

    /// The handles a header value holds, plainly or inside a Basic login.
    static func handles(_ v: String) -> [String] { Gate.found(in: v) + (basic(v).map(Gate.found) ?? []) }

    /// One gzip member (RFC 1952) with no optional header field (flags 0, as git and zlib write it), its CRC-32 and size
    /// right, nothing after it, at most `max` bytes decompressed: what it decompresses to. nil for anything else, since
    /// what follows a member some decoders read and others drop.
    static func gunzip(_ d: Data, max: Int) -> Data? {
        let b = [UInt8](d)
        guard b.count >= 18, b[0] == 0x1F, b[1] == 0x8B, b[2] == 8, b[3] == 0 else { return nil }
        var out = Data()
        // Raw inflate from after the 10-byte header: zlib stops at the end of the deflate data and says how much
        // input it left, which must be exactly the 8-byte trailer.
        let left: Int? = b.withUnsafeBufferPointer { src -> Int? in
            var z = z_stream()
            guard inflateInit2_(&z, -15, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else { return nil }
            defer { inflateEnd(&z) }
            z.next_in = UnsafeMutablePointer(mutating: src.baseAddress! + 10)
            z.avail_in = UInt32(src.count - 10)
            var buf = [UInt8](repeating: 0, count: 65536)
            while true {
                let st: Int32 = buf.withUnsafeMutableBufferPointer { dst in
                    z.next_out = dst.baseAddress; z.avail_out = UInt32(dst.count)
                    return inflate(&z, Z_NO_FLUSH)
                }
                out.append(contentsOf: buf[0..<(buf.count - Int(z.avail_out))])
                if out.count > max { return nil }
                if st == Z_STREAM_END { return Int(z.avail_in) }
                // Z_BUF_ERROR: no progress possible, the input ended before the deflate data did.
                guard st == Z_OK else { return nil }
            }
        }
        guard left == 8 else { return nil }
        let t = b.count - 8
        let crc = UInt32(b[t]) | UInt32(b[t + 1]) << 8 | UInt32(b[t + 2]) << 16 | UInt32(b[t + 3]) << 24
        let size = UInt32(b[t + 4]) | UInt32(b[t + 5]) << 8 | UInt32(b[t + 6]) << 16 | UInt32(b[t + 7]) << 24
        guard crc == crc32(out), size == UInt32(truncatingIfNeeded: out.count) else { return nil }
        return out
    }

    static let crcTable: [UInt32] = (0..<256).map { n -> UInt32 in
        var c = UInt32(n)
        for _ in 0..<8 { c = c & 1 != 0 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 }
        return c
    }

    static func crc32(_ d: Data) -> UInt32 {
        var c: UInt32 = 0xFFFF_FFFF
        for x in d { c = crcTable[Int((c ^ UInt32(x)) & 0xFF)] ^ (c >> 8) }
        return c ^ 0xFFFF_FFFF
    }
}
