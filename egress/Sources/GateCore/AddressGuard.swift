import Darwin
import Foundation

/// S27: a public host name that resolves to a private address is a way into the Mac's own network (a DNS answer an
/// attacker controls can point a bound host at 127.0.0.1 or the cloud metadata service). The gate resolves first and
/// refuses those, unless the bound host is itself a private name or address the user chose.
public enum AddressGuard {
    /// Loopback, private, link-local (including 169.254.169.254, the metadata service), carrier-grade NAT, benchmarking
    /// (198.18.0.0/15), unspecified, multicast and the IPv6 equivalents (::1, fc00::/7, fe80::/10), and IPv6 forms that
    /// carry an IPv4 address (mapped ::ffff:, compatible ::a.b.c.d, NAT64 64:ff9b::/96, 6to4 2002::/16) when that one is.
    public static func isPrivate(_ ip: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, ip, &v4) == 1 { return privateV4(UInt32(bigEndian: v4.s_addr)) }
        guard inet_pton(AF_INET6, ip, &v6) == 1 else { return true }   // unreadable: refuse
        let b = withUnsafeBytes(of: v6) { Array($0) }
        if b.allSatisfy({ $0 == 0 }) { return true }                                  // ::
        if b[0..<15].allSatisfy({ $0 == 0 }) && b[15] == 1 { return true }            // ::1
        let v4at = { (i: Int) in UInt32(b[i]) << 24 | UInt32(b[i + 1]) << 16 | UInt32(b[i + 2]) << 8 | UInt32(b[i + 3]) }
        if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xff && b[11] == 0xff { return privateV4(v4at(12)) }   // ::ffff:a.b.c.d
        if b[0..<12].allSatisfy({ $0 == 0 }) { return privateV4(v4at(12)) }                                    // ::a.b.c.d
        // L4: NAT64 (64:ff9b::/96) and 6to4 (2002::/16) reach the IPv4 address inside them.
        if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && b[4..<12].allSatisfy({ $0 == 0 }) && privateV4(v4at(12)) { return true }
        if b[0] == 0x20 && b[1] == 0x02 && privateV4(v4at(2)) { return true }
        // Local-use NAT64 (64:ff9b:1::/48, RFC 8215): RFC 6052 puts the IPv4 address in bytes 6, 7, 9 and 10.
        if b[0..<6] == [0x00, 0x64, 0xff, 0x9b, 0x00, 0x01],
           privateV4(UInt32(b[6]) << 24 | UInt32(b[7]) << 16 | UInt32(b[9]) << 8 | UInt32(b[10])) { return true }
        if b[0] & 0xfe == 0xfc { return true }                                        // fc00::/7
        if b[0] == 0xfe && b[1] & 0x80 == 0x80 { return true }                        // fe80::/10, fec0::/10 (old site-local)
        // 1.0.3: special-purpose space no public API lives in. 2001::/23 is the IETF protocol block (Teredo 2001::/32,
        // which carries an obfuscated IPv4 address, benchmarking 2001:2::/48, ORCHID 2001:10::/28 and the rest).
        if b[0] == 0x20 && b[1] == 0x01 && b[2] & 0xfe == 0x00 { return true }        // 2001::/23
        if b[0..<4] == [0x20, 0x01, 0x0d, 0xb8] { return true }                        // 2001:db8::/32 documentation
        if b[0] == 0x3f && b[1] == 0xff && b[2] & 0xf0 == 0x00 { return true }         // 3fff::/20 documentation
        if b[0] == 0x5f && b[1] == 0x00 { return true }                                // 5f00::/16 SRv6 SIDs
        if b[0..<6] == [0x01, 0x00, 0x00, 0x00, 0x00, 0x00] { return true }            // 100::/48 discard and dummy
        if b[0] == 0xff { return true }                                               // multicast
        return false
    }

    static func privateV4(_ a: UInt32) -> Bool {
        let o1 = a >> 24, o2 = (a >> 16) & 0xff
        return o1 == 0 || o1 == 10 || o1 == 127 || (o1 == 169 && o2 == 254) || (o1 == 172 && (16...31).contains(o2))
            || (o1 == 192 && o2 == 168) || (o1 == 100 && (64...127).contains(o2)) || (o1 == 198 && (18...19).contains(o2)) || o1 >= 224
            // 1.0.3: IETF protocol (192.0.0.0/24), documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and
            // the 6to4 relay (192.88.99.0/24).
            || [0xC00000, 0xC00002, 0xC63364, 0xCB0071, 0xC05863].contains(a >> 8)
    }

    /// A host the user bound on purpose to their own network: an address in a private range, or a local-only name.
    public static func isPrivateName(_ host: String) -> Bool {
        let h = host.lowercased()
        if h == "localhost" || [".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp"].contains(where: { h.hasSuffix($0) }) { return true }
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, h, &v4) == 1 || inet_pton(AF_INET6, h, &v6) == 1 { return isPrivate(h) }
        return false
    }

    public static func resolve(_ host: String) -> [String] {
        var hints = addrinfo(), res: UnsafeMutablePointer<addrinfo>?
        hints.ai_socktype = SOCK_STREAM
        guard getaddrinfo(host, "443", &hints, &res) == 0, let first = res else { return [] }
        defer { freeaddrinfo(first) }
        var out: [String] = []
        var p: UnsafeMutablePointer<addrinfo>? = first
        while let a = p {
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(a.pointee.ai_addr, a.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                out.append(String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
            }
            p = a.pointee.ai_next
        }
        return out
    }

    /// Why the gate should not send a key to `host`, or nil. Every resolved address counts: one private answer among
    /// public ones is enough to refuse, since the connection could use it.
    public static func refusal(host: String, resolve: (String) -> [String] = AddressGuard.resolve) -> String? {
        if isPrivateName(host) { return nil }
        let addrs = resolve(host)
        if addrs.isEmpty { return "\(host) does not resolve" }
        if let bad = addrs.first(where: isPrivate) { return "\(host) resolves to \(bad), a private or local address" }
        return nil
    }
}
