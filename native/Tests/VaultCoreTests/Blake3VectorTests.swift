import CBLAKE3
import XCTest

/// The vendored BLAKE3 1.8.2 against the published test vectors (input byte i is i % 251), checked independently
/// with the Python blake3 package on 2026-11-24. The Pages asset keys depend on it.
final class Blake3VectorTests: XCTestCase {
    func hash(_ bytes: [UInt8]) -> String {
        var h = blake3_hasher()
        blake3_hasher_init(&h)
        bytes.withUnsafeBytes { blake3_hasher_update(&h, $0.baseAddress, $0.count) }
        var out = [UInt8](repeating: 0, count: 32)
        blake3_hasher_finalize(&h, &out, out.count)
        return out.map { String(format: "%02x", $0) }.joined()
    }
    func testPublishedVectors() {
        let input = { (n: Int) in (0..<n).map { UInt8($0 % 251) } }
        XCTAssertEqual(hash(input(0)), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        XCTAssertEqual(hash(input(1)), "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213")
        XCTAssertEqual(hash(input(1024)), "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7")
    }
}
