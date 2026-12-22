import Foundation

/// Stand-in 7.4 step 7, as the Go swap point reads it (`impl-go/swappoint/decide.go`, Stand-in 1.0.2): the fields a
/// server is known to take a method from, in a query, a form, a multipart name, or a JSON body. `Gate.overridesMethod`
/// asks this as well as its own checks, so the Swift gate refuses at least what the Go one does.
///
/// Every search here looks at each character a fixed number of times: the text is an agent's, up to `Server.maxBody`
/// of it, and a backtracking pattern over a run of white space held the reference for seconds (SPEC 16.15).
enum MethodOverride {
    /// The fields a server is known to take a method from: `_method` (Rack, Laravel, Symfony), `_HttpMethod`
    /// (Salesforce), `$httpMethod` and `$httpHeaders` (Closure's RPC client), and the header names some servers read
    /// as a field too (ASP.NET MVC and Catalyst write a hidden field).
    static let names: Set<String> = ["_method", "_httpmethod", "$httpmethod", "$httpheaders",
                                     "x-http-method-override", "x-http-method", "x-method-override", "x-tunneled-method"]
    static let longest = "x-http-method-override".utf8.count
    static let maxJSONDepth = 64

    /// The query (what follows the first `?`, without it) and the body of a request that carries a handle.
    static func found(query: String, contentType: String, body: Data) -> Bool {
        if !query.isEmpty, formHasMethod(Array(query.utf8)) { return true }
        if body.isEmpty { return false }
        // Read as UTF-8: a byte that is not part of a character stands for U+FFFD.
        let text = String(decoding: body, as: UTF8.self)
        let bytes = Array(text.utf8)
        let bare = bytes.filter { $0 != 0 }
        let nul = bare.count != bytes.count
        let may = nul || mayHoldMethod(bare)
        // Sent as JSON: no Content-Type, an empty one, or one with json in it in any case.
        let jsonType = contentType.isEmpty || containsFold(Array(contentType.utf8), "json")
        if bodyHasMethod(bytes, may: may, jsonType: jsonType) { return true }
        return nul && bodyHasMethod(bare, may: may, jsonType: jsonType)
    }

    // MARK: names

    static func isWS(_ s: Unicode.Scalar) -> Bool { s.properties.isWhitespace || s.value == 0xFEFF }

    static func unhex(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: c - 0x30
        case 0x61...0x66: c - 0x61 + 10
        case 0x41...0x46: c - 0x41 + 10
        default: nil
        }
    }

    /// %XX decoded; `plus` turns `+` into a space. A bad escape stays as it is.
    static func percentDecode(_ b: [UInt8], plus: Bool) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(b.count)
        var i = 0
        while i < b.count {
            var c = b[i]
            if c == 0x25, i + 2 < b.count, let h = unhex(b[i + 1]), let l = unhex(b[i + 2]) {
                out.append(h << 4 | l)
                i += 3
                continue
            }
            if plus, c == 0x2B { c = 0x20 }
            out.append(c)
            i += 1
        }
        return out
    }

    /// Decoded until nothing changes, at most four times: an upstream behind a proxy may decode a name encoded twice.
    static func fullyDecode(_ s: [UInt8], plus: Bool) -> [UInt8] {
        var s = s
        for _ in 0..<4 {
            let n = percentDecode(s, plus: plus)
            if n == s { break }
            s = n
        }
        return s
    }

    /// A field name as PHP reads it: leading white space dropped, cut at a `[` that has a `]` after it, a space at
    /// the end read as `_` and any other white space there dropped; space, `.` and `[` read as `_`. "" for a name
    /// longer than any on the list.
    static func phpName(_ raw: [UInt8]) -> String {
        var u = Array(String(decoding: raw, as: UTF8.self).unicodeScalars)
        var start = 0
        while start < u.count, isWS(u[start]) { start += 1 }
        u = Array(u[start...])
        if let open = u.firstIndex(of: "["), u[open...].contains("]") { u = Array(u[..<open]) }
        var end = u.count
        while end > 0, u[end - 1] != " ", isWS(u[end - 1]) { end -= 1 }
        u = Array(u[..<end])
        var out = String.UnicodeScalarView()
        out.append(contentsOf: u)
        let s = String(out)
        guard s.utf8.count <= longest else { return "" }
        return String(decoding: s.utf8.map { c -> UInt8 in
            switch c {
            case 0x20, 0x2E, 0x5B: 0x5F
            case 0x41...0x5A: c + 32
            default: c
            }
        }, as: UTF8.self)
    }

    /// Whether `hit` takes a name as PHP reads it. PHP ends a name at a NUL (`_method%00x` is `_method`) and other
    /// readers drop the NUL: both count.
    static func readsAs(_ n: [UInt8], _ hit: (String) -> Bool) -> Bool {
        if hit(phpName(n)) { return true }
        guard let i = n.firstIndex(of: 0) else { return false }
        return hit(phpName(Array(n[..<i]))) || hit(phpName(n.filter { $0 != 0 }))
    }

    static func isOverride(_ n: [UInt8]) -> Bool { readsAs(fullyDecode(n, plus: true)) { names.contains($0) } }
    static func isMethodKey(_ k: String) -> Bool { readsAs(Array(k.utf8)) { $0 == "_method" } }

    /// The names of a query or a form body: after one leading `?`, split at `&` and at `;`, which HTML 4.01 told
    /// servers to take as well and some still do.
    static func formHasMethod(_ s: [UInt8]) -> Bool {
        var i = s.first == 0x3F ? 1 : 0
        while i < s.count {
            var j = i
            while j < s.count, s[j] != 0x26, s[j] != 0x3B { j += 1 }
            var k = i
            while k < j, s[k] != 0x3D { k += 1 }
            if isOverride(Array(s[i..<k])) { return true }
            i = j + 1
        }
        return false
    }

    // MARK: scans over the body's characters

    /// ASCII `word` (lowercase) at `i` in any case.
    static func fold(_ u: [Unicode.Scalar], _ i: Int, _ word: String) -> Bool {
        let w = Array(word.unicodeScalars)
        guard i + w.count <= u.count else { return false }
        for k in 0..<w.count {
            let c = u[i + k].value
            let l = (0x41...0x5A).contains(c) ? c + 32 : c
            if l != w[k].value { return false }
        }
        return true
    }

    static func skipWS(_ u: [Unicode.Scalar], _ i: Int) -> Int {
        var i = i
        while i < u.count, isWS(u[i]) { i += 1 }
        return i
    }

    static func bytes(_ u: ArraySlice<Unicode.Scalar>) -> [UInt8] {
        var v = String.UnicodeScalarView()
        v.append(contentsOf: u)
        return Array(String(v).utf8)
    }

    /// `name`, white space, then (when `star`) `*` and white space, then `=`, white space and a value: a quoted one
    /// (`"..."`, preferred when it closes) or a run of anything but `;` and white space. Every match, left to right
    /// and not overlapping, as the Go patterns `multipartNameRe` and `multipartExtRe` find them. `nextQuote[i]` is
    /// the first `"` at or after i.
    static func nameValues(_ u: [Unicode.Scalar], star: Bool, nextQuote: [Int]) -> [[UInt8]] {
        var out: [[UInt8]] = []
        var i = 0
        while i + 4 <= u.count {
            guard fold(u, i, "name") else { i += 1; continue }
            var j = skipWS(u, i + 4)
            if star {
                guard j < u.count, u[j] == "*" else { i += 1; continue }
                j = skipWS(u, j + 1)
            }
            guard j < u.count, u[j] == "=" else { i += 1; continue }
            j = skipWS(u, j + 1)
            guard j < u.count else { i += 1; continue }
            if u[j] == "\"", nextQuote[j + 1] < u.count {
                let close = nextQuote[j + 1]
                out.append(bytes(u[(j + 1)..<close]))
                i = close + 1
                continue
            }
            var e = j
            while e < u.count, u[e] != ";", !isWS(u[e]) { e += 1 }
            guard e > j else { i += 1; continue }
            out.append(bytes(u[j..<e]))
            i = e
        }
        return out
    }

    /// An RFC 2231 continuation, `name*0=` or `name*0*=`, which no check here reassembles.
    static func hasContinuation(_ u: [Unicode.Scalar]) -> Bool {
        var i = 0
        while i + 4 <= u.count {
            defer { i += 1 }
            guard fold(u, i, "name") else { continue }
            var j = skipWS(u, i + 4)
            guard j < u.count, u[j] == "*" else { continue }
            j = skipWS(u, j + 1)
            let d = j
            while j < u.count, ("0"..."9").contains(u[j]) { j += 1 }
            guard j > d else { continue }
            j = skipWS(u, j)
            if j < u.count, u[j] == "*" { j = skipWS(u, j + 1) }
            if j < u.count, u[j] == "=" { return true }
        }
        return false
    }

    /// `name`, white space and `*`: the start of an RFC 2231 parameter, which may split "method" in pieces.
    static func hasNameStar(_ u: [Unicode.Scalar]) -> Bool {
        var i = 0
        while i + 4 <= u.count {
            if fold(u, i, "name") {
                let j = skipWS(u, i + 4)
                if j < u.count, u[j] == "*" { return true }
            }
            i += 1
        }
        return false
    }

    /// A `"_method"` key and a colon anywhere: what a JSON key looks like to a reader that does not stop at the first
    /// error.
    static func hasMethodKey(_ u: [Unicode.Scalar]) -> Bool {
        var i = 0
        while i + 9 <= u.count {
            if fold(u, i, "\"_method\"") {
                let j = skipWS(u, i + 9)
                if j < u.count, u[j] == ":" { return true }
            }
            i += 1
        }
        return false
    }

    /// A backslash and the character after it read as that character, as Rack unquotes a name.
    static func dropBackslashes(_ n: [UInt8]) -> [UInt8] {
        let u = Array(String(decoding: n, as: UTF8.self).unicodeScalars)
        var out = String.UnicodeScalarView()
        var i = 0
        while i < u.count {
            if u[i] == "\\", i + 1 < u.count { out.append(u[i + 1]); i += 2 } else { out.append(u[i]); i += 1 }
        }
        return Array(String(out).utf8)
    }

    static func validUTF8(_ b: [UInt8]) -> Bool { String(bytes: b, encoding: .utf8) != nil }

    static func multipartHasMethod(_ u: [Unicode.Scalar]) -> Bool {
        var nextQuote = [Int](repeating: u.count, count: u.count + 1)
        if !u.isEmpty {
            for i in stride(from: u.count - 1, through: 0, by: -1) { nextQuote[i] = u[i] == "\"" ? i : nextQuote[i + 1] }
        }
        for n in nameValues(u, star: false, nextQuote: nextQuote) {
            // As it stands, and with its backslashes dropped, which is how Rack unquotes it.
            if isOverride(n) || (n.contains(0x5C) && isOverride(dropBackslashes(n))) { return true }
        }
        guard hasNameStar(u) else { return false }
        if hasContinuation(u) { return true }
        for var n in nameValues(u, star: true, nextQuote: nextQuote) {
            let parts = n.split(separator: 0x27, maxSplits: 2, omittingEmptySubsequences: false)
            if parts.count == 3 { n = Array(parts[2]) }
            // A name that does not decode to UTF-8, or has a % that starts no escape, is refused: a lenient reader could take it.
            if !escapesWhole(n) || !validUTF8(percentDecode(n, plus: false)) || isOverride(n) { return true }
        }
        return false
    }

    /// Every % starts a two-digit escape.
    static func escapesWhole(_ s: [UInt8]) -> Bool {
        var i = 0
        while i < s.count {
            if s[i] == 0x25 {
                guard i + 2 < s.count, unhex(s[i + 1]) != nil, unhex(s[i + 2]) != nil else { return false }
                i += 3
            } else { i += 1 }
        }
        return true
    }

    // MARK: JSON

    /// Starts, after a BOM and white space, like a JSON object or array.
    static func looksJSON(_ b: [UInt8]) -> Bool {
        var i = b.starts(with: [0xEF, 0xBB, 0xBF]) ? 3 : 0
        while i < b.count {
            switch b[i] {
            case 0x20, 0x09, 0x0D, 0x0A: i += 1
            case 0x7B, 0x5B: return true
            default: return false
            }
        }
        return false
    }

    /// Nests deeper than 64 levels.
    static func jsonTooDeep(_ b: [UInt8]) -> Bool {
        guard b.lazy.filter({ $0 == 0x7B || $0 == 0x5B }).count > maxJSONDepth else { return false }
        var depth = 0, inStr = false, esc = false
        for c in b {
            if inStr {
                if esc { esc = false } else if c == 0x5C { esc = true } else if c == 0x22 { inStr = false }
                continue
            }
            switch c {
            case 0x22: inStr = true
            case 0x7B, 0x5B:
                depth += 1
                if depth > maxJSONDepth { return true }
            case 0x7D, 0x5D: if depth > 0 { depth -= 1 }
            default: break
            }
        }
        return false
    }

    /// One JSON value and nothing after it but white space, as Go's decoder reads it: no BOM, no control character
    /// in a string.
    static func parseJSON(_ b: [UInt8]) -> Any? {
        if b.starts(with: [0xEF, 0xBB, 0xBF]) { return nil }
        return try? JSONSerialization.jsonObject(with: Data(b), options: [.fragmentsAllowed])
    }

    static func jsonHasMethod(_ v: Any) -> Bool {
        if let d = v as? [String: Any] {
            for (k, x) in d where isMethodKey(k) || jsonHasMethod(x) { return true }
        } else if let a = v as? [Any] {
            for x in a where jsonHasMethod(x) { return true }
        }
        return false
    }

    // MARK: the body

    static func containsFold(_ b: [UInt8], _ w: String) -> Bool {
        let w = Array(w.utf8)
        guard b.count >= w.count else { return false }
        var i = 0
        while i + w.count <= b.count {
            var k = 0
            while k < w.count, b[i + k] | 0x20 == w[k] { k += 1 }
            if k == w.count { return true }
            i += 1
        }
        return false
    }

    /// A body can only name a method field in a way the checks read if it holds "method" or "httpheaders" in some
    /// case, an escape (`%`, `\`) that could spell it, or an RFC 2231 `name*`, whose pieces could.
    static func mayHoldMethod(_ b: [UInt8]) -> Bool {
        b.contains(0x25) || b.contains(0x5C) || containsFold(b, "method") || containsFold(b, "httpheaders")
            || (containsFold(b, "name") && hasNameStar(Array(String(decoding: b, as: UTF8.self).unicodeScalars)))
    }

    /// The step 7 body checks on one reading of the body. A body that looks like JSON and nests deeper than 64 levels
    /// counts; so does one that looks like JSON and does not parse while it is sent as JSON, since a lenient parser
    /// upstream could read a `_method` key in it.
    static func bodyHasMethod(_ b: [UInt8], may: Bool, jsonType: Bool) -> Bool {
        let isJSON = looksJSON(b)
        if isJSON, jsonTooDeep(b) { return true }
        guard may else { return false }
        let u = Array(String(decoding: b, as: UTF8.self).unicodeScalars)
        if formHasMethod(b) || multipartHasMethod(u) || hasMethodKey(u) { return true }
        if isJSON {
            guard let v = parseJSON(b) else { return jsonType }
            return jsonHasMethod(v)
        }
        return false
    }
}
