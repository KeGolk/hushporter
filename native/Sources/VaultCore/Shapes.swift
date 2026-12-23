import Foundation

/// S30: secrets that are not in the vault but look like one (a private key block, a JWT, a vendor token), removed from
/// what goes back to the agent. The vault scrubber knows exact values; this one knows shapes, so a key the agent was
/// never given (another user's token in an API answer, a config file fetched over the gate) is not handed over either.
public enum Shapes {
    // Stand-in 7.5's list, in its order: prefixes each issuer chose so scanners can find them, matched wherever they
    // stand, the run taken greedily. 1.0.3 (Stand-in's list of that release): no upper length where the issuer fixes
    // none; the stream holds a whole run of token characters, up to 1 MiB. Our extras (JWTs, AWS key ids) come after, so a
    // listed shape that holds one (Mapbox's `sk.eyJ`) is taken whole first. The private key block comes first: the
    // CLI marks it; the gate (Stand-in mode) withholds the body instead (Scrubber).
    static let table: [(name: String, pattern: String, anchors: [String])] = [
        ("private key", #"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----"#, ["-----BEGIN "]),
        // ghs_ and ghu_ first: GitHub's installation and user tokens since 2026-10 hold the app id and a JWT with dots,
        // about 520 characters (github.blog changelog 2026-04-24); the older 36-character form is one of them.
        ("github token", #"gh[su]_[A-Za-z0-9._-]{36,}|gh[por]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}"#, ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]),
        ("gitlab token", #"glpat-[A-Za-z0-9_.-]{20,}"#, ["glpat-"]),
        ("slack token", #"xox[abeoprs]-[A-Za-z0-9-]{10,}"#, ["xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-"]),
        ("api key", #"sk-(?:proj|svcacct|admin|ant|None)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{48}"#, ["sk-"]),
        ("stripe key", #"[rs]k_(?:org|live|test)_[A-Za-z0-9_]{16,}"#, ["sk_live_", "sk_test_", "rk_live_", "rk_test_", "sk_org_", "rk_org_"]),
        ("webhook secret", #"whsec_[A-Za-z0-9+/=_-]{24,}"#, ["whsec_"]),
        ("google api key", #"AIza[0-9A-Za-z_-]{35}"#, ["AIza"]),
        // 1.0.3, with Stand-in: Google's newer key form, from one user's report; the length is a guess.
        ("google cloud key", #"AQ\.Ab[A-Za-z0-9_-]{30,}"#, ["AQ.Ab"]),
        ("google oauth token", #"ya29\.[0-9A-Za-z_.-]{20,}"#, ["ya29."]),
        ("npm token", #"npm_[A-Za-z0-9]{36}"#, ["npm_"]),
        ("hugging face token", #"hf_[A-Za-z0-9]{34}"#, ["hf_"]),
        ("digitalocean token", #"dop_v1_[0-9a-f]{64}"#, ["dop_v1_"]),
        ("openrouter key", #"sk-or-v1-[0-9a-f]{64}"#, ["sk-or-v1-"]),
        ("groq key", #"gsk_[A-Za-z0-9]{52}"#, ["gsk_"]),
        ("slack app token", #"xapp-[A-Za-z0-9-]{10,}"#, ["xapp-"]),
        ("shopify token", #"shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}"#, ["shpat_", "shpca_", "shppa_", "shpss_"]),
        ("sendgrid key", #"SG\.[A-Za-z0-9_.-]{66}"#, ["SG."]),
        ("linear key", #"lin_api_[A-Za-z0-9]{40}"#, ["lin_api_"]),
        ("linear oauth token", #"lin_oauth_[0-9a-f]{64}"#, ["lin_oauth_"]),
        ("gitlab service token", #"gl(?:ptt|dt|rtr?|soat|cbt|imt|agent|oas|ft|jsrt|wt|ffct|hcat)-[A-Za-z0-9_.-]{20,}"#,
         ["glptt-", "gldt-", "glrt-", "glrtr-", "glsoat-", "glcbt-", "glimt-", "glagent-", "gloas-", "glft-", "gljsrt-", "glwt-", "glffct-", "glhcat-"]),
        ("grafana token", #"glsa_[A-Za-z0-9_]{32,}"#, ["glsa_"]),
        ("docker hub token", #"dckr_(?:pat|oat)_[A-Za-z0-9_-]{20,}"#, ["dckr_pat_", "dckr_oat_"]),
        ("pypi token", #"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"#, ["pypi-AgEIcHlwaS5vcmc"]),
        ("figma token", #"figd_[A-Za-z0-9_-]{30,}"#, ["figd_"]),
        ("replicate token", #"r8_[A-Za-z0-9]{30,40}"#, ["r8_"]),
        ("xai key", #"xai-[A-Za-z0-9]{60,}"#, ["xai-"]),
        ("perplexity key", #"pplx-[A-Za-z0-9]{40,}"#, ["pplx-"]),
        ("atlassian token", #"ATATT3[A-Za-z0-9_=-]{50,}"#, ["ATATT3"]),
        ("postman key", #"PMAK-[0-9a-f-]{59}"#, ["PMAK-"]),
        ("doppler token", #"dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9]{40,}"#, ["dp.pt.", "dp.st.", "dp.ct.", "dp.sa.", "dp.scim.", "dp.audit."]),
        ("pulumi token", #"pul-[0-9a-f]{40}"#, ["pul-"]),
        ("sentry token", #"sntrys_[A-Za-z0-9+/=_-]{50,}|sntryu_[0-9a-f]{64}"#, ["sntrys_", "sntryu_"]),
        ("databricks token", #"dapi[0-9a-f]{32}"#, ["dapi"]),
        ("digitalocean oauth token", #"do[or]_v1_[0-9a-f]{64}"#, ["doo_v1_", "dor_v1_"]),
        ("netlify token", #"nfp_[A-Za-z0-9]{36}"#, ["nfp_"]),
        ("supabase token", #"sbp_[A-Za-z0-9_]{40,}|sb_secret_[A-Za-z0-9_-]{20,}"#, ["sbp_", "sb_secret_"]),
        ("mapbox secret token", #"sk\.eyJ[A-Za-z0-9_.-]{30,}"#, ["sk.eyJ"]),
        ("square token", #"sq0(?:atp|csp)-[A-Za-z0-9_-]{22,}"#, ["sq0atp-", "sq0csp-"]),
        ("vault token", #"hv[sbr]\.[A-Za-z0-9_-]{24,}"#, ["hvs.", "hvb.", "hvr."]),
        // Stand-in 7.5, 2026-12-02 (suite 976560d): Tailscale `tskey-api-`, `-auth-`, `-client-`, `-scim-`, `-webhook-`
        // and the older untyped `tskey-k`. An API token creates auth keys and returns them as `key`.
        ("tailscale key", #"tskey-[A-Za-z0-9_-]{20,}"#, ["tskey-"]),
        // 2026: Cloudflare's scannable tokens, a prefix, 40 characters and a checksum (developers.cloudflare.com, Token
        // formats): cfk_ global key, cfut_ user token, cfat_ account token, cfoat_ Wrangler's OAuth token; cfast_ was seen
        // too. The older forms have no prefix and stay with the vault scrubber.
        ("cloudflare token", #"cf(?:k|ut|at|oat|ast)_[A-Za-z0-9_-]{40,}"#, ["cfk_", "cfut_", "cfat_", "cfoat_", "cfast_"]),
        // Ours, beyond the list (SPEC 7.5 allows more): lookbehinds keep them off longer words.
        ("jwt", #"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}"#, ["eyJ"]),
        ("aws access key id", #"(?<![A-Z0-9])(AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"#, ["AKIA", "ASIA"]),
    ]
    static let kinds: [(name: String, pattern: String)] = table.map { ($0.name, $0.pattern) }
    /// The literals each pattern must contain (case-sensitive, like the patterns), in `kinds` order. A regex runs only
    /// on text that holds one of its literals: a byte search is far cheaper than NSRegularExpression on every chunk.
    static let anchors: [[Data]] = table.map { $0.anchors.map { Data($0.utf8) } }
    /// The anchors by their first byte, each with its kind: one pass over a chunk finds every kind whose literal it
    /// holds (searching for each of about 80 anchors in turn cost 2.5 times the gate's scrub, measured 2026-10-29).
    static let byFirst: [[(bytes: [UInt8], kind: Int)]] = {
        var t = [[(bytes: [UInt8], kind: Int)]](repeating: [], count: 256)
        for (k, list) in anchors.enumerated() { for a in list { t[Int(a[a.startIndex])].append(([UInt8](a), k)) } }
        return t
    }()

    /// Which kinds have one of their literals in `d`.
    static func wanted(_ d: Data) -> [Bool] {
        var w = [Bool](repeating: false, count: anchors.count)
        d.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let p = raw.bindMemory(to: UInt8.self), n = p.count
            var i = 0
            while i < n {
                let cands = byFirst[Int(p[i])]
                if !cands.isEmpty {
                    for c in cands where !w[c.kind] && i + c.bytes.count <= n {
                        var j = 1
                        while j < c.bytes.count, p[i + j] == c.bytes[j] { j += 1 }
                        if j == c.bytes.count { w[c.kind] = true }
                    }
                }
                i += 1
            }
        }
        return w
    }

    /// Stand-in 7.5's mark for a shape in the gate's responses.
    public static let credential = Data("[credential]".utf8)

    static let compiled: [(Data, NSRegularExpression)] = kinds.map {
        (Data("[secret shape: \($0.name)]".utf8), try! NSRegularExpression(pattern: $0.pattern, options: [.dotMatchesLineSeparators]))
    }

    /// Every shape in `d` replaced by its mark. Bytes are read as Latin-1, one character per byte, so binary bodies
    /// pass through unchanged.
    /// `standIn`: the gate's form (Stand-in 7.5): every shape is `[credential]`, and a private key block is left to the
    /// scrubber, which withholds the body.
    public static func redact(_ d: Data, standIn: Bool = false) -> Data { var none: [ZeroRun] = []; return redact(d, standIn: standIn, zeros: &none) }

    /// `zeros`: the NULs counted and left out of `d`, moved with the text around them.
    static func redact(_ d: Data, standIn: Bool, zeros: inout [ZeroRun]) -> Data {
        var wanted = Shapes.wanted(d)
        if standIn { wanted[0] = false }
        guard wanted.contains(true), var s = String(data: d, encoding: .isoLatin1) else { return d }
        // The leftmost match over the whole list, the earlier kind's on a tie, then on from its end, as Stand-in's own programs do.
        // Marking one kind after the other cut a `r8_` run out of the middle of a longer token and let the rest of that token
        // go (C32, 2026-12-23).
        let ns = s as NSString
        let kinds = wanted.indices.filter { wanted[$0] }
        var next = kinds.map { compiled[$0].1.firstMatch(in: s, range: NSRange(location: 0, length: ns.length))?.range }
        var spans: [(range: NSRange, mark: Data)] = [], at = 0
        while true {
            var best: Int?
            for k in kinds.indices {
                if let r = next[k], r.location < at { next[k] = compiled[kinds[k]].1.firstMatch(in: s, range: NSRange(location: at, length: ns.length - at))?.range }
                if let r = next[k], best == nil || r.location < next[best!]!.location { best = k }
            }
            guard let best, let r = next[best] else { break }
            if !isHandle(ns, r) { spans.append((r, standIn ? credential : compiled[kinds[best]].0)) }
            at = r.location + max(1, r.length)
        }
        guard !spans.isEmpty else { return d }
        let out = NSMutableString(string: ns)
        for x in spans.reversed() { out.replaceCharacters(in: x.range, with: String(decoding: x.mark, as: UTF8.self)) }
        ZeroRun.move(&zeros, spans.map { ($0.range.location, $0.range.location + $0.range.length, $0.mark.count) })
        s = out as String
        return s.data(using: .isoLatin1) ?? d
    }

    /// 1.0.3: a handle the gate gave out, with or without the prefix that makes it look like the vendor's token, is not
    /// a credential. Only a whole one: the match must be exactly a prefix (up to 16 letters, digits, - or _, ending in
    /// - or _, as `hushporter` takes one) and a well-formed handle, with no letter or digit after it. A real token that
    /// holds `sti1_`, or runs on past a handle, is cut.
    static let handleWhole = try! NSRegularExpression(pattern: #"^(?:[A-Za-z0-9_-]{0,15}[_-])?sti1_[A-Z][A-Z0-9_]{0,63}_[A-Za-z0-9]{30}$"#)

    static func isHandle(_ s: NSString, _ r: NSRange) -> Bool {
        guard r.length <= 16 + 5 + 64 + 1 + 30 + 1, r.length >= 37 else { return false }
        let end = r.location + r.length
        if end < s.length, let c = UnicodeScalar(s.character(at: end)), c.isASCII, CharacterSet.alphanumerics.contains(c) { return false }
        return handleWhole.firstMatch(in: s.substring(with: r), range: NSRange(location: 0, length: r.length)) != nil
    }

    /// Whether `d` holds the literal of any shape but the private key block: the cheap test before `holdsAny`.
    static func holdsAnyLiteral(_ d: Data) -> Bool { var w = wanted(d); w[0] = false; return w.contains(true) }

    /// C32 (SPEC 7.5, 2026-12-08): whether any shape but the private key block matches `d`. The scrubber asks this of
    /// the decoded view of text that holds an escape, after the shapes in the text itself are marked.
    static func holdsAny(_ d: Data) -> Bool {
        var w = wanted(d)
        w[0] = false
        guard w.contains(true), let s = String(data: d, encoding: .isoLatin1) else { return false }
        let r = NSRange(s.startIndex..., in: s)
        return compiled.indices.contains { i in w[i] && compiled[i].1.matches(in: s, range: r).contains { !isHandle(s as NSString, $0.range) } }
    }

    /// How much of a stream buffer can go out now without cutting a shape in two: not past the start of an
    /// unfinished private key block, and not into the run of token characters the buffer ends with.
    public static func safeCut(_ d: Data) -> Int { safeCut(d, held: 0).cut }

    /// `safeCut`, and whether nothing can go out because the whole buffer is one held run. `held`: how many bytes at the
    /// start of `d` an earlier call found to be one held run (the scrubber's buffer, nothing sent since): only the
    /// bytes after them, and 256 before, are decoded again. A run that reaches back into them holds everything.
    static func safeCut(_ d: Data, held known: Int) -> (cut: Int, run: Bool) {
        let b = [UInt8](d)
        // `closed`: where a whole key block ends. A cut never falls into it: the dashes at its end read as the start of
        // a token, and a key that was the last thing in the text went out unmarked (2026-12-22).
        var (cut, closed) = (b.count, 0)
        if let begin = lastRange(of: "-----BEGIN ", in: b) {
            let tail = Data(b[begin...])
            if openKeyBlock(tail) { cut = begin } else { closed = begin + wholeKeyBlock(tail) }
        }
        let whole = cut == b.count
        var i = cut
        while i > closed, isToken(b[i - 1]) { i -= 1 }
        // C32: a token written with escapes inside it (`\/`, `\u002B`, `%2F`, `&#47;`) is held whole, so its decoded view
        // is read before any of it goes out. The run is then measured in that view: an escape that decodes to a token
        // character extends it, one that does not (`%20`, `\n`, `&amp;`) ends it, and the cut never falls inside an
        // escape. Counting every escape byte as part of the run held a whole `%20%20...` body up to 1 MiB and read it
        // again for every chunk (9 times slower, measured 2026-12-08).
        guard i > closed, isEscape(b[i - 1]) else { return (i, i == 0 && whole) }
        // An escape byte still in the view is one not finished yet (`ghp\u00` at the end of a chunk, or `ghp\` with
        // nothing to decode yet) or a literal one: held either way.
        let held = { (c: UInt8) in isToken(c) || isEscape(c) }
        // Decoding from inside an escape reads its rest as the bytes they are, all of them held: never a cut too early.
        let w = whole && known > 256 ? min(known, cut) - 256 : 0
        let floor = w > 0 ? min(known, cut) : 0
        guard let (view, from, _) = ScrubNeedles.decodedView(Array(b[w..<cut])) else {
            while i > max(w, closed), held(b[i - 1]) { i -= 1 }
            return i <= floor ? (0, whole) : (i, false)
        }
        var j = view.count
        while j > 0, held(view[j - 1]) { j -= 1 }
        if j == view.count { return (cut, false) }
        let start = max(w + from[j], closed)
        return start <= floor ? (0, whole) : (start, false)
    }

    /// The length of the private key block `tail` starts with; 0 when it starts with none that is whole.
    private static func wholeKeyBlock(_ tail: Data) -> Int {
        guard let s = String(data: tail, encoding: .isoLatin1),
              let m = compiled[0].1.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)), m.range.location == 0 else { return 0 }
        return m.range.length
    }

    /// 1.0.3: where an unfinished private key block starts, when the text ends inside one: a key cut off before its END
    /// line (`head` of a key file) is marked from its BEGIN line on, as the whole block would be.
    static func openKeyBlockStart(_ d: Data) -> Int? {
        let b = [UInt8](d)
        guard let begin = lastRange(of: "-----BEGIN ", in: b), openKeyBlock(Data(b[begin...])) else { return nil }
        return begin
    }

    /// A block start whose header is cut off, or a private key block whose end has not arrived yet. A certificate's
    /// block is not held.
    static func openKeyBlock(_ tail: Data) -> Bool {
        guard let s = String(data: tail, encoding: .isoLatin1) else { return false }
        let afterBegin = s.dropFirst("-----BEGIN ".count)
        guard let close = afterBegin.range(of: "-----") else { return true }
        guard afterBegin[..<close.lowerBound].contains("PRIVATE KEY") else { return false }
        return compiled[0].1.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) == nil
    }

    /// A character a shape's run can hold: `+`, `/` and `=` too (Sentry, Atlassian), so a cut never splits one.
    static func isToken(_ c: UInt8) -> Bool {
        (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || c == 0x5F || c == 0x2D || c == 0x2E
            || c == 0x2B || c == 0x2F || c == 0x3D
    }

    /// A byte that writes an escape (`\`, `%`, `&`, `#`, `;`): a decoded view can read it as a token character.
    static func isEscape(_ c: UInt8) -> Bool { c == 0x5C || c == 0x25 || c == 0x26 || c == 0x23 || c == 0x3B }
    /// Stand-in 7.5: a PEM private key header (`-----BEGIN `, any words, `PRIVATE KEY-----`) is treated like a value.
    static let privateKeyHeader = try! NSRegularExpression(pattern: "-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
    public static func holdsPrivateKeyHeader(_ d: Data) -> Bool {
        // C32 (2026-12-01): `PRIVATE KEY-----` as base64 too. Google's serviceAccounts.keys.create returns the key file
        // as `privateKeyData`, the base64 of JSON holding `private_key`, and a Kubernetes Secret holds `tls.key` as the
        // base64 of the PEM, so the header has no plain text there.
        var marks = 0
        d.withUnsafeBytes { privateKeyMarks.each($0) { which, _ in marks |= which == 0 ? 1 : 2; return marks & 2 == 0 } }
        if marks & 2 != 0 { return true }
        guard marks != 0, let s = String(data: d, encoding: .isoLatin1) else { return false }
        return privateKeyHeader.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil
    }

    /// `PRIVATE KEY-----` in base64, standard and URL-safe, at each of the three alignments it can start at: only the
    /// characters whose six bits all come from it, as the Go reference's b64Aligned.
    static let privateKeyB64: [Data] = {
        var out: [Data] = []
        for urlSafe in [false, true] {
            for k in 0..<3 { if let e = b64Aligned(Array("PRIVATE KEY-----".utf8), offset: k, urlSafe: urlSafe), !out.contains(e) { out.append(e) } }
        }
        return out
    }()

    /// All of them in one pass, the plain text first.
    private static let privateKeyMarks = FormFinder([Array("PRIVATE KEY-----".utf8)] + privateKeyB64.map { [UInt8]($0) })

    static func b64Aligned(_ v: [UInt8], offset k: Int, urlSafe: Bool) -> Data? {
        var e = Data([UInt8](repeating: 0, count: k) + v).base64EncodedString().replacingOccurrences(of: "=", with: "")
        if urlSafe { e = e.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_") }
        let chars = Array(e.utf8)
        let start = (8 * k + 5) / 6, end = min(chars.count, (8 * k + 8 * v.count) / 6)
        guard start < end else { return nil }
        return Data(chars[start..<end])
    }

    static func lastRange(of needle: String, in b: [UInt8]) -> Int? {
        let n = Array(needle.utf8)
        guard b.count >= n.count else { return nil }
        for i in stride(from: b.count - n.count, through: 0, by: -1) where b[i] == n[0] && Array(b[i..<i + n.count]) == n { return i }
        return nil
    }
}
