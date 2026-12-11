import Compression
import Foundation

/// A ZIP reader in memory, for 1PUX and other zipped exports (import spec section 6). Stored and deflate only, read
/// through the central directory; nothing is ever extracted to disk. Encrypted entries and Zip64 are refused, as are
/// archives over the entry, size and ratio limits (a zip bomb reads as "could not be read").
public struct ZipArchive {
    public struct Entry: Equatable, Sendable { public var name: String; var method: UInt16; var crc: UInt32; var compressed: Int; var size: Int; var offset: Int }

    public static let maxEntries = 100_000
    public static let maxTotal = 2 * 1024 * 1024 * 1024
    public static let maxRatio = 200

    public let entries: [Entry]
    private let data: Data

    public init(_ data: Data) throws {
        self.data = data
        let bytes = [UInt8](data)
        func u16(_ i: Int) -> UInt16 { UInt16(bytes[i]) | UInt16(bytes[i + 1]) << 8 }
        func u32(_ i: Int) -> UInt32 { UInt32(u16(i)) | UInt32(u16(i + 2)) << 16 }
        guard bytes.count >= 22 else { throw ImportError.unreadable("not a ZIP archive") }
        // End of central directory: the last 22 bytes plus a comment of up to 65,535.
        var eocd = -1
        for i in stride(from: bytes.count - 22, through: max(0, bytes.count - 22 - 65_535), by: -1) where u32(i) == 0x0605_4B50 { eocd = i; break }
        guard eocd >= 0 else { throw ImportError.unreadable("not a ZIP archive") }
        let count = Int(u16(eocd + 10)), cdSize = Int(u32(eocd + 12)), cdStart = Int(u32(eocd + 16))
        guard count != 0xFFFF, cdStart != 0xFFFF_FFFF else { throw ImportError.unreadable("ZIP64 archives are not supported") }
        guard count <= Self.maxEntries else { throw ImportError.tooLarge }
        guard cdStart + cdSize <= eocd else { throw ImportError.unreadable("broken ZIP directory") }
        var out: [Entry] = [], p = cdStart, total = 0
        for _ in 0..<count {
            guard p + 46 <= eocd, u32(p) == 0x0201_4B50 else { throw ImportError.unreadable("broken ZIP directory") }
            let flags = u16(p + 8), method = u16(p + 10), crc = u32(p + 16)
            let csize = Int(u32(p + 20)), size = Int(u32(p + 24))
            let nlen = Int(u16(p + 28)), elen = Int(u16(p + 30)), clen = Int(u16(p + 32)), local = Int(u32(p + 42))
            guard flags & 1 == 0 else { throw ImportError.unreadable("encrypted ZIP entries are not supported") }
            guard csize != 0xFFFF_FFFF, size != 0xFFFF_FFFF, local != 0xFFFF_FFFF else { throw ImportError.unreadable("ZIP64 archives are not supported") }
            guard method == 0 || method == 8 else { throw ImportError.unreadable("unsupported ZIP compression") }
            guard p + 46 + nlen <= eocd, let name = String(bytes: bytes[(p + 46)..<(p + 46 + nlen)], encoding: .utf8) else { throw ImportError.unreadable("broken ZIP name") }
            total += size
            guard total <= Self.maxTotal, size <= max(csize, 1) * Self.maxRatio else { throw ImportError.tooLarge }
            // The data starts after the local header, whose name and extra lengths can differ from the directory's.
            guard local + 30 <= bytes.count, u32(local) == 0x0403_4B50 else { throw ImportError.unreadable("broken ZIP entry") }
            let start = local + 30 + Int(u16(local + 26)) + Int(u16(local + 28))
            guard start + csize <= bytes.count else { throw ImportError.unreadable("ZIP entry runs past the end") }
            if !name.hasSuffix("/") { out.append(Entry(name: name, method: method, crc: crc, compressed: csize, size: size, offset: start)) }
            p += 46 + nlen + elen + clen
        }
        entries = out
    }

    public func entry(_ name: String) -> Entry? { entries.first { $0.name == name } }

    /// The entry's bytes, checked against its CRC-32.
    public func read(_ e: Entry) throws -> Data {
        let raw = data.subdata(in: (data.startIndex + e.offset)..<(data.startIndex + e.offset + e.compressed))
        let out: Data
        if e.method == 0 { out = raw } else {
            guard e.size > 0 else { return Data() }
            var buf = [UInt8](repeating: 0, count: e.size)
            let n = raw.withUnsafeBytes { src in
                compression_decode_buffer(&buf, e.size, src.bindMemory(to: UInt8.self).baseAddress!, raw.count, nil, COMPRESSION_ZLIB)
            }
            guard n == e.size else { throw ImportError.unreadable("ZIP entry does not inflate to its size") }
            out = Data(buf)
        }
        guard CRC32.of(out) == e.crc else { throw ImportError.unreadable("ZIP entry fails its checksum") }
        return out
    }
}

enum CRC32 {
    static let table: [UInt32] = (0..<256).map { n -> UInt32 in
        var c = UInt32(n)
        for _ in 0..<8 { c = c & 1 != 0 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 }
        return c
    }

    static func of(_ d: Data) -> UInt32 {
        var c: UInt32 = 0xFFFF_FFFF
        for b in d { c = table[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
        return c ^ 0xFFFF_FFFF
    }
}
