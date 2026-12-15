import Foundation

/// RT-13 (2). An unlocked value the app has to keep for a moment (a value shown in the window for its 30 seconds)
/// lives here instead of in a Swift String: in its own page-aligned allocation, locked with mlock so it is not written
/// to swap, and zeroed with memset_s (which the compiler may not drop) when it is let go, on `wipe()` or on deinit.
///
/// What this cannot cover is in docs/THREAT-MODEL.md: a String made from it to draw on screen, and every String the
/// value passed through before it got here, is copied and freed by the Swift runtime, which never zeroes.
public final class LockedSecret: @unchecked Sendable {
    private let base: UnsafeMutableRawPointer
    private let capacity: Int
    private let lock = NSLock()
    public private(set) var count: Int
    public private(set) var isLocked: Bool

    public convenience init(_ value: String) { self.init(Data(value.utf8)) }

    public init(_ bytes: Data) {
        let page = Int(getpagesize())
        capacity = max(page, (bytes.count + page - 1) / page * page)
        var p: UnsafeMutableRawPointer?
        guard posix_memalign(&p, page, capacity) == 0, let p else { fatalError("LockedSecret: out of memory") }
        base = p
        memset_s(base, capacity, 0, capacity)
        isLocked = mlock(base, capacity) == 0
        count = bytes.count
        bytes.withUnsafeBytes { if let src = $0.baseAddress, !$0.isEmpty { base.copyMemory(from: src, byteCount: $0.count) } }
    }

    deinit {
        wipe()
        free(base)
    }

    /// The bytes, for the length of the call only.
    public func withBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        lock.lock(); defer { lock.unlock() }
        return try body(UnsafeRawBufferPointer(start: base, count: count))
    }

    /// A String to draw at once and let go. It is an ordinary String: keep it no longer than a frame.
    public func string() -> String { withBytes { String(decoding: $0, as: UTF8.self) } }

    /// Zero the pages and unlock them. Safe to call more than once.
    public func wipe() {
        lock.lock(); defer { lock.unlock() }
        memset_s(base, capacity, 0, capacity)
        if isLocked { munlock(base, capacity); isLocked = false }
        count = 0
    }

    /// For tests: every byte of the allocation is zero.
    var storageIsZero: Bool {
        lock.lock(); defer { lock.unlock() }
        return UnsafeRawBufferPointer(start: base, count: capacity).allSatisfy { $0 == 0 }
    }

    /// Zero a buffer in place with memset_s, then leave its length as it was.
    public static func zero(_ data: inout Data) {
        data.withUnsafeMutableBytes { if let p = $0.baseAddress { memset_s(p, $0.count, 0, $0.count) } }
    }

    public static func zero(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { if let p = $0.baseAddress { memset_s(p, $0.count, 0, $0.count) } }
    }
}
