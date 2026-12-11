import Foundation

/// S31: observe, then narrow. A key used unscoped through the gate leaves one line per request in the gate log; this
/// turns those lines into the tightest scope that would have allowed every one of them.
public enum ScopeSuggest {
    public struct Suggestion: Equatable, Sendable {
        public var requests = 0
        public var methods: [String] = []
        public var paths: [String] = []
        /// Twice the busiest minute seen, at least 10.
        public var perMinute = 0
        public var hosts: [String] = []
    }

    /// Gate lines read `TIME METHOD HOSTPATH key=NAME status=N why`; a status of 0 is the "sending" line before the
    /// answer, so only answered requests count.
    public static func from(gateLog: String, key: String) -> Suggestion {
        var s = Suggestion()
        var methods = Set<String>(), hosts = Set<String>()
        var paths: [String] = []
        var times: [Date] = []
        let iso = ISO8601DateFormatter()
        for line in gateLog.split(whereSeparator: \.isNewline) {
            let f = line.split(separator: " ").map(String.init)
            guard f.count >= 5, f[3] == "key=\(key)", let st = Int(f[4].dropFirst("status=".count)), f[4].hasPrefix("status="), st != 0 else { continue }
            s.requests += 1
            methods.insert(f[1].uppercased())
            let hp = f[2]
            let slash = hp.firstIndex(of: "/") ?? hp.endIndex
            hosts.insert(String(hp[..<slash]))
            paths.append(slash == hp.endIndex ? "/" : String(hp[slash...]))
            if let t = iso.date(from: f[0]) { times.append(t) }
        }
        guard s.requests > 0 else { return s }
        s.methods = methods.sorted()
        s.hosts = hosts.sorted()
        s.paths = prefixes(paths)
        times.sort()
        var busiest = 0, lo = 0
        for hi in times.indices {
            while times[hi].timeIntervalSince(times[lo]) >= 60 { lo += 1 }
            busiest = max(busiest, hi - lo + 1)
        }
        s.perMinute = max(10, busiest * 2)
        return s
    }

    /// Paths grouped by their first segment, each group cut to the segments all its paths share: /repos/a/x and
    /// /repos/a/y give /repos/a/. A group whose paths share only the first segment keeps that one.
    static func prefixes(_ paths: [String]) -> [String] {
        let split = paths.map { $0.split(separator: "/").map(String.init) }
        var groups: [String: [[String]]] = [:]
        for p in split { groups[p.first ?? "", default: []].append(p) }
        return groups.keys.sorted().map { k in
            let g = groups[k]!
            guard !k.isEmpty else { return "/" }
            var common = g[0]
            for p in g.dropFirst() { common = Array(zip(common, p).prefix { $0 == $1 }.map(\.0)) }
            // One path seen alone keeps all of it; several keep what they share, ending in / so it is a folder.
            if g.count == 1 || Set(g).count == 1 { return "/" + common.joined(separator: "/") }
            return "/" + common.joined(separator: "/") + "/"
        }
    }
}
