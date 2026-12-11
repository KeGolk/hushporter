import Foundation
import Testing
@testable import GateCore

/// Stand-in 5.2 (C42): a Basic login read inside its base64, and a gzip body read only when every upstream reads it
/// the same way.
struct BasicSiteTests {
    static let pkt = "0032want 0123456789012345678901234567890123456789\n00000009done\n"
    /// gzip of `pkt` 40 times, flags 0 (Python's gzip, as zlib and git write it).
    static let gz = Data(hex: "1f8b08000000000002ff333030362a4fcc2b513030343236313533b7b0c4cfe2328000cb94fcbc54206754fba8f651eda3da47b58f6a1fd53eaa7d54fba0d00e0082d7f6e4d8090000")

    @Test func oneCleanMemberDecompresses() throws {
        let d = try #require(Encoded.gunzip(BasicSiteTests.gz, max: 1 << 20))
        #expect(String(decoding: d, as: UTF8.self) == String(repeating: BasicSiteTests.pkt, count: 40))
        #expect(Encoded.gunzip(BasicSiteTests.gz, max: 100) == nil, "past max")
    }

    @Test func anythingElseIsNotRead() {
        let g = BasicSiteTests.gz
        var crc = g; crc[crc.count - 6] ^= 1
        var size = g; size[size.count - 2] ^= 1
        var named = g; named[3] = 8
        for (what, d) in [("not gzip", Data("not gzip".utf8)), ("two members", g + g), ("zeros then a member", g + Data(count: 4) + g),
                          ("a bad CRC", crc), ("a bad size", size), ("a name flag", named), ("cut short", g.prefix(g.count - 3))] {
            #expect(Encoded.gunzip(d, max: 1 << 20) == nil, "\(what)")
        }
    }

    @Test func aBasicLoginIsReadOnlyWhenCanonical() {
        let b64 = Data("x-access-token:sti1_K_abc".utf8).base64EncodedString()
        #expect(Encoded.basic("Basic \(b64)") == "x-access-token:sti1_K_abc")
        #expect(Encoded.basic("basic\t\(b64)") == "x-access-token:sti1_K_abc")
        #expect(Encoded.basic("Basic \(b64.replacingOccurrences(of: "=", with: ""))") == nil || !b64.contains("="))
        #expect(Encoded.basic("Bearer \(b64)") == nil && Encoded.basic("Basic") == nil && Encoded.basic("Basic !!") == nil)
    }
}

extension Data {
    init(hex: String) {
        var d = Data(), i = hex.startIndex
        while i < hex.endIndex { let j = hex.index(i, offsetBy: 2); d.append(UInt8(hex[i..<j], radix: 16)!); i = j }
        self = d
    }
}
