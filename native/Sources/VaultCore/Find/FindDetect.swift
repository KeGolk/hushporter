import Foundation

/// The finder: bytes of one file in, findings out (spec sections 5 and 8). A pure function over `Data`; it opens no
/// file, and a finding holds a byte range, never the value. The Python reference in scanner/tools/scanref.py says the
/// same thing in another language, and the fixture corpus is checked against both.
///
/// Three layers, each finding tagged with its confidence:
/// 1. structured: the source's parser knows the field is a secret (the catalog's `secretFields`);
/// 2. shape: `Shapes.table`, the same regexes the scrubber uses;
/// 3. name: a secret-looking name and a value that passes the name layer (entropy, or 8 characters for a password).
public enum Finder {
    /// Per text file, and per line for the regexes (spec section 8). A longer line is left out of the shape and line
    /// parsers; a longer file is not read at all.
    public static let maxFile = 2 << 20
    public static let maxLine = 64 << 10

    private struct Cand {
        var start: Int, end: Int
        var value: String
        var key: String?
        var path: [String]
        var structured: Bool
        var fieldKind: String?
        var decoded: String?
        var rule: FindCatalog.Field?
        /// A whole-file candidate (a private key file) counts only when a private key is in it.
        var needsShape = false
    }

    private struct Raw {
        var start: Int, end: Int
        var value: String
        var kind: String
        var confidence: SecretFinding.Confidence
    }

    /// Findings for one file. `path`: under the home folder (so the file's source is known by its place), or absolute.
    /// `source`: read the file as that source although it sits elsewhere. `key`: the scan key for fingerprints and ids;
    /// without one a finding has neither. `decoys`: SHA-256 hex of the planted decoys (N9, `Honey.hash`); a value with one
    /// of those hashes is skipped silently, everywhere.
    public static func detect(path rel: String, data: Data, source sourceID: String? = nil, key: Data? = nil,
                              decoys: Set<String> = []) -> [SecretFinding] {
        let cat = FindCatalog.shared
        let source = sourceID.flatMap(cat.source(id:)) ?? cat.source(forPath: rel)
        let parser = parserName(rel, source)
        var bytes = [UInt8](data)
        let origLength = bytes.count
        var at: [Int]?
        if parser == "zsh-history" { let u = FindParse.unmetafy(bytes); bytes = u.bytes; at = u.at }
        let maxLine = Finder.maxLine

        // 1. candidates from the source's parser
        var cands: [Cand] = []
        func add(_ spans: [FindSpan]) {
            for sp in spans {
                var path = sp.path
                let rule = cat.field(of: source, path: path, key: sp.key)
                if parser == "netrc" { path = [sp.machine ?? ""] }
                var c = Cand(start: sp.start, end: sp.end, value: FindParse.string(sp.value[...]), key: sp.key, path: path,
                             structured: rule != nil, fieldKind: rule?.kind, decoded: nil, rule: rule)
                if let d = rule?.decode, d == "docker-auth" || d == "base64" { c.decoded = d }
                cands.append(c)
            }
        }
        switch parser {
        case "xml-lines": add(FindParse.xmlLines(bytes, maxLine: maxLine))
        case "dotenv": add(FindParse.dotenv(bytes, maxLine: maxLine))
        case "shell": add(FindParse.shell(bytes, maxLine: maxLine))
        case "ini": add(FindParse.ini(bytes, maxLine: maxLine))
        case "properties": add(FindParse.properties(bytes, maxLine: maxLine))
        case "npmrc": add(FindParse.npmrc(bytes, maxLine: maxLine))
        case "netrc": add(FindParse.netrc(bytes))
        case "toml": add(FindParse.toml(bytes, maxLine: maxLine))
        case "yaml-lines": add(FindParse.yaml(bytes, maxLine: maxLine))
        case "json", "jsonc": add(FindParse.json(bytes))
        case "plain-history", "zsh-history": add(FindParse.history(bytes, maxLine: maxLine))
        case "git-credentials":
            for (ls, le) in FindParse.lines(bytes, maxLine: maxLine) {
                guard let m = FindParse.urlPassword(Array(bytes[ls..<le])) else { continue }
                let pw = FindParse.percentDecode(Array(bytes[(ls + m.start)..<(ls + m.end)]))
                cands.append(Cand(start: ls + m.start, end: ls + m.end, value: FindParse.string(pw[...]), key: "password", path: [m.host],
                                  structured: true, fieldKind: "password", decoded: nil, rule: nil))
            }
        case "whole-file", "pem":
            let (a, z) = FindParse.trim(bytes, 0, bytes.count)
            if z > a {
                cands.append(Cand(start: a, end: z, value: FindParse.string(bytes[a..<z]), key: nil, path: ["*"], structured: true,
                                  fieldKind: nil, decoded: nil, rule: nil, needsShape: parser == "pem"))
            }
        default: break
        }

        // A URL with a password in a value: the password is the secret, the rest of the value is not.
        var extra: [Cand] = []
        for i in cands.indices where cands[i].decoded == nil {
            let raw = Array(cands[i].value.utf8)
            guard let m = FindParse.urlPassword(raw) else { continue }
            let pw = FindParse.percentDecode(Array(raw[m.start..<m.end]))
            extra.append(Cand(start: cands[i].start + m.start, end: cands[i].start + m.end, value: FindParse.string(pw[...]), key: cands[i].key,
                              path: cands[i].path, structured: true, fieldKind: "password in URL", decoded: nil, rule: cands[i].rule))
            cands[i].value = ""
        }
        cands += extra

        // 2. shapes, overlaps resolved: the earliest start wins, at one start the earlier table row
        let kept = shapeHits(bytes, maxLine: maxLine)
        var used = Set<Int>()
        var raws: [Raw] = []
        func text(_ s: Int, _ e: Int) -> String { FindParse.string(bytes[s..<e]) }

        // 3. judge the candidates
        for c in cands {
            var v = c.value
            if let d = c.decoded {
                guard let raw = FindParse.base64(Array(v.utf8)) else { continue }
                if d == "docker-auth" {
                    guard let colon = raw.firstIndex(of: 0x3A), let s = String(validatingUTF8Bytes: raw[(colon + 1)...]) else { continue }
                    v = s
                } else {
                    guard let s = String(validatingUTF8Bytes: raw[...]) else { continue }
                    v = s
                }
            }
            let weak = v.isEmpty || FindCatalog.length(FindCatalog.trimmed(v)) < cat.rules.minLength || cat.isReference(v) || cat.isExample(v)
            if weak || (!c.structured && cat.isNotSecret(v, name: c.key ?? "")) {
                for (i, k) in kept.enumerated() where c.start <= k.start && k.end <= c.end { used.insert(i) }
                continue
            }
            let inner = kept.enumerated().filter { c.start <= $0.element.start && $0.element.end <= c.end }
            if c.decoded != nil {
                if let h = firstShape(in: Array(v.utf8)) {
                    raws.append(Raw(start: c.start, end: c.end, value: h.text, kind: h.kind, confidence: c.structured ? .structured : .shape))
                } else {
                    raws.append(Raw(start: c.start, end: c.end, value: v, kind: c.fieldKind ?? "password", confidence: c.structured ? .structured : .shape))
                }
                continue
            }
            if !inner.isEmpty {
                for (i, k) in inner {
                    used.insert(i)
                    raws.append(Raw(start: k.start, end: k.end, value: text(k.start, k.end), kind: Shapes.table[k.kind].name,
                                    confidence: c.structured ? .structured : .shape))
                }
                continue
            }
            if c.needsShape { continue }
            if c.structured {
                let kind = c.fieldKind ?? (c.key.map(cat.isPasswordName) == true ? "password" : "secret by name")
                raws.append(Raw(start: c.start, end: c.end, value: v, kind: kind, confidence: .structured))
                continue
            }
            if let key = c.key, cat.secretName(key), cat.nameLayerAccepts(name: key, value: v) {
                raws.append(Raw(start: c.start, end: c.end, value: v, kind: cat.isPasswordName(key) ? "password" : "secret by name", confidence: .name))
            }
        }
        for (i, k) in kept.enumerated() where !used.contains(i) {
            raws.append(Raw(start: k.start, end: k.end, value: text(k.start, k.end), kind: Shapes.table[k.kind].name, confidence: .shape))
        }

        // 4. names, providers, statuses
        var lineStarts: [Int]?
        func line(of offset: Int) -> Int {
            if lineStarts == nil {
                var starts = [0]
                for (i, ch) in data.enumerated() where ch == 0x0A { starts.append(i + 1) }
                lineStarts = starts
            }
            var lo = 0, hi = lineStarts!.count
            while hi - lo > 1 { let mid = (lo + hi) / 2; if lineStarts![mid] <= offset { lo = mid } else { hi = mid } }
            return lo + 1
        }
        var out: [SecretFinding] = []
        for r in raws {
            let v = r.value
            if !decoys.isEmpty, decoys.contains(Honey.hash(v)) { continue }
            var status = SecretFinding.Status.new
            var provider: String?, providerName: String?
            if let p = cat.providerByKind[r.kind] {
                let variant = variant(of: p, value: v)
                let prefix = variant?.prefix ?? p.generator?.prefix ?? ""
                if cat.isReference(v) || cat.isExample(v, prefixLength: FindCatalog.length(prefix)) { continue }
                provider = variant?.provider ?? p.provider
                providerName = variant?.name ?? p.name
                if let s = variant?.status, let st = SecretFinding.Status(rawValue: s) { status = st }
                if p.lifetime == "short" { status = .shortLived }
                if r.kind == "private key", pemProtected(v) { status = .protected }
            } else {
                if cat.isReference(v) { continue }
                if let fk = cat.fieldKinds.first(where: { $0.kind == r.kind }), fk.provider != nil { provider = fk.provider; providerName = fk.name }
            }
            let c = cands.first { $0.start <= r.start && r.end <= $0.end && !$0.value.isEmpty }
                ?? cands.first { $0.start <= r.start && r.end <= $0.end }
                ?? Cand(start: r.start, end: r.end, value: v, key: nil, path: [], structured: false, fieldKind: nil, decoded: nil, rule: nil)
            // The name must be one the vault takes (KeyName), or the finding has none and the review asks.
            let name = suggestName(c, source: source, providerName: providerName, rel: rel).flatMap { KeyName.isValid($0) ? $0 : nil }
            if let p = c.rule?.provider { provider = p }
            if status == .new, let s = c.rule?.status, let st = SecretFinding.Status(rawValue: s) { status = st }
            if provider == nil, let k = c.key {
                let parts = cat.nameParts(k)
                if let hint = cat.nameHints.first(where: { parts.contains($0.word) }) { provider = hint.provider }
            }
            var st = r.start, en = r.end
            if let at {
                st = at[st]
                en = en < at.count ? at[en] : origLength
            }
            var f = SecretFinding(path: rel, start: st, end: en, line: line(of: st), kind: r.kind, name: name, provider: provider,
                            confidence: r.confidence, status: status)
            // Rule 7: a guessable value gets no fingerprint, so nothing can group it or compare it.
            if let key, !KeyShape.guessable(v, score: nil) {
                f.fingerprint = SecretFinding.fingerprint(of: Data(v.utf8), key: key)
            }
            if let key { f.id = SecretFinding.id(path: rel, kind: r.kind, token: f.fingerprint ?? "\(st)-\(en)", key: key) }
            out.append(f)
        }
        return out.sorted { $0.start < $1.start }
    }

    // MARK: which parser

    static func parserName(_ rel: String, _ source: FindCatalog.Source) -> String {
        if source.parser != "by-file-type" { return source.parser }
        let base = rel.split(separator: "/").last.map(String.init) ?? rel
        if base == ".env" || base == ".envrc" || base == ".dev.vars" || base.hasPrefix(".env.") || base.hasSuffix(".env") { return "dotenv" }
        if base == ".npmrc" { return "npmrc" }
        // A repository's own config can hold a remote URL with a password in it.
        if base == "config", rel.hasSuffix("/.git/config") || rel == ".git/config" { return "ini" }
        let ext = base.contains(".") ? base.split(separator: ".", omittingEmptySubsequences: false).last!.lowercased() : ""
        switch ext {
        case "json": return "json"
        case "yaml", "yml": return "yaml-lines"
        case "toml": return "toml"
        case "ini", "cfg", "conf": return "ini"
        case "properties": return "properties"
        default: return "text"
        }
    }

    // MARK: shapes

    /// Every shape in `b`, non-overlapping: the earliest start wins, and at one start the earlier table row. Lines over
    /// the limit are blanked first, so a 300 KB line costs nothing.
    static func shapeHits(_ b: [UInt8], maxLine: Int) -> [(start: Int, end: Int, kind: Int)] {
        guard !b.isEmpty else { return [] }
        var masked = b
        var s = 0
        while s <= b.count {
            var e = s
            while e < b.count, b[e] != 0x0A { e += 1 }
            if e - s > maxLine { for i in s..<e { masked[i] = 0x20 } }
            s = e + 1
        }
        let d = Data(masked)
        let wanted = Shapes.wanted(d)
        guard wanted.contains(true), let str = String(data: d, encoding: .isoLatin1) else { return [] }
        // Latin-1: one UTF-16 unit per byte, so a match's range is a byte range.
        let whole = NSRange(location: 0, length: str.utf16.count)
        var found: [(Int, Int, Int)] = []
        for (idx, (_, rx)) in Shapes.compiled.enumerated() where wanted[idx] {
            // The key block pattern is lazy up to an END line, so a file of BEGIN lines with no END would cost the square of its
            // length. The same matches come from one pass over the headers.
            if idx == 0 { for (s, e) in privateKeyBlocks(masked) { found.append((s, 0, e)) }; continue }
            for m in rx.matches(in: str, range: whole) { found.append((m.range.location, idx, m.range.location + m.range.length)) }
        }
        found.sort { ($0.0, $0.1, $0.2) < ($1.0, $1.1, $1.2) }
        var kept: [(start: Int, end: Int, kind: Int)] = []
        var lastEnd = -1
        for (st, idx, en) in found where st >= lastEnd {
            kept.append((st, en, idx))
            lastEnd = en
        }
        return kept
    }

    /// What `Shapes.table`'s private key pattern matches, in one linear pass: from a `-----BEGIN ... PRIVATE KEY-----` line to
    /// the first `-----END ... PRIVATE KEY-----` after it, then on from there.
    static func privateKeyBlocks(_ b: [UInt8]) -> [(Int, Int)] {
        let beginMark = Array("-----BEGIN ".utf8), endMark = Array("-----END ".utf8), dashes = Array("-----".utf8)
        let tails = [Array("PRIVATE KEY".utf8), Array("PRIVATE KEY BLOCK".utf8)]
        func header(at i: Int, _ mark: [UInt8]) -> Int? {
            guard i + mark.count <= b.count, b[i] == 0x2D, Array(b[i..<(i + mark.count)]) == mark else { return nil }
            var j = i + mark.count
            let run = j
            while j < b.count, (b[j] >= 0x41 && b[j] <= 0x5A) || (b[j] >= 0x30 && b[j] <= 0x39) || b[j] == 0x20 { j += 1 }
            guard j + 5 <= b.count, Array(b[j..<(j + 5)]) == dashes else { return nil }
            let text = b[run..<j]
            return tails.contains(where: { text.count >= $0.count && Array(text.suffix($0.count)) == $0 }) ? j + 5 : nil
        }
        var begins: [(Int, Int)] = [], ends: [(Int, Int)] = []
        var i = 0
        while i < b.count {
            if b[i] == 0x2D {
                if let e = header(at: i, beginMark) { begins.append((i, e)); i = e; continue }
                if let e = header(at: i, endMark) { ends.append((i, e)); i = e; continue }
            }
            i += 1
        }
        var out: [(Int, Int)] = []
        var next = 0, k = 0
        for (s, headerEnd) in begins where s >= next {
            while k < ends.count, ends[k].0 < headerEnd { k += 1 }
            guard k < ends.count else { break }
            out.append((s, ends[k].1))
            next = ends[k].1
        }
        return out
    }

    /// The first shape (in table order) found anywhere in `b`, and the text it matched.
    private static func firstShape(in b: [UInt8]) -> (kind: String, text: String)? {
        let d = Data(b)
        let wanted = Shapes.wanted(d)
        guard wanted.contains(true), let str = String(data: d, encoding: .isoLatin1) else { return nil }
        let whole = NSRange(location: 0, length: str.utf16.count)
        for (idx, (_, rx)) in Shapes.compiled.enumerated() where wanted[idx] {
            if let m = rx.firstMatch(in: str, range: whole) {
                return (Shapes.table[idx].name, FindParse.string(b[m.range.location..<(m.range.location + m.range.length)]))
            }
        }
        return nil
    }

    private static func variant(of p: FindCatalog.Provider, value: String) -> FindCatalog.Variant? {
        var best: FindCatalog.Variant?
        for v in p.variants ?? [] where value.hasPrefix(v.prefix) && (best == nil || v.prefix.count > best!.prefix.count) { best = v }
        return best
    }

    /// An encrypted private key: ENCRYPTED in the header, a Proc-Type line, or an OpenSSH key whose cipher is not none.
    static func pemProtected(_ block: String) -> Bool {
        let lines = block.split(separator: "\n", omittingEmptySubsequences: false)
        if lines.first?.contains("ENCRYPTED") == true || block.contains("Proc-Type: 4,ENCRYPTED") { return true }
        if block.contains("OPENSSH PRIVATE KEY") {
            let body = lines.dropFirst().dropLast().joined()
            guard let raw = FindParse.base64(Array(body.utf8)), raw.count > 19, raw.starts(with: Array("openssh-key-v1".utf8) + [0]) else { return false }
            let n = Int(raw[15]) << 24 | Int(raw[16]) << 16 | Int(raw[17]) << 8 | Int(raw[18])
            guard raw.count >= 19 + n else { return false }
            return Array(raw[19..<(19 + n)]) != Array("none".utf8)
        }
        return false
    }

    // MARK: names

    /// `to_name` of the reference: a variable-name form of a key or host, nil when it cannot be one.
    static func toName(_ s: String) -> String? {
        var spaced = ""
        var prev: Character?
        for c in s {
            if let p = prev, p.isASCII, p.isLowercase || p.isNumber, c.isASCII, c.isUppercase { spaced.append("_") }
            spaced.append(c)
            prev = c
        }
        var out = ""
        var gap = false
        for c in spaced {
            if c.isASCII, c.isLetter || c.isNumber { if gap, !out.isEmpty { out.append("_") }; gap = false; out.append(c) } else { gap = true }
        }
        let n = out.uppercased()
        guard let f = n.unicodeScalars.first, f == "_" || ("A"..."Z").contains(f), n.unicodeScalars.count <= 64 else { return nil }
        return n
    }

    private static let genericLast: Set<String> = ["SECRET", "KEY", "TOKEN", "PASSWORD", "PASSWD", "PASS", "API", "APIKEY", "AUTH", "SECRET_KEY",
        "API_KEY", "API_TOKEN", "AUTH_TOKEN", "ACCESS_TOKEN", "CLIENT_SECRET", "PRIVATE_KEY"]

    private static func suggestName(_ c: Cand, source: FindCatalog.Source, providerName: String?, rel: String) -> String? {
        let cat = FindCatalog.shared
        if let n = c.rule?.name { return n }
        switch source.id {
        case "terraform": return "TF_TOKEN_" + (toName(c.path.count > 1 ? c.path[c.path.count - 2] : "") ?? "")
        case "aws-credentials", "aws-config":
            let prof = c.path.count > 1 ? c.path[0] : "default"
            let base = (c.key ?? "").uppercased()
            return prof == "default" ? base : "\(base)_\(toName(prof) ?? "")"
        case "ssh-keys": return "SSH_KEY_" + (toName((rel as NSString).lastPathComponent) ?? "")
        case "kube": return "KUBE_" + (c.key == "client-key-data" ? "KEY" : "TOKEN")
        case "git-credentials", "netrc", "docker":
            if let p = providerName { return p }
            let host = source.id == "docker" && c.path.count > 1 ? c.path[c.path.count - 2] : (c.path.first ?? "")
            return ["git-credentials": "GIT_", "netrc": "NETRC_", "docker": "DOCKER_"][source.id]! + (toName(host) ?? "")
        default: break
        }
        if let fixed = source.nameFrom, fixed.range(of: "^[A-Z_][A-Z0-9_]*$", options: .regularExpression) != nil { return fixed }
        if c.fieldKind == "password in URL" { return (c.key.flatMap(toName) ?? "URL") + "_PASSWORD" }
        if let key = c.key, key.range(of: "^[A-Za-z_][A-Za-z0-9_-]*$", options: .regularExpression) != nil,
           c.structured || cat.secretName(key), !["authorization", "auth", "x-api-key"].contains(key.lowercased()) {
            var n = toName(key)
            if let nn = n, genericLast.contains(nn), c.path.count > 1 {
                let parent = c.path[c.path.count - 2]
                if !["*", "env", "headers"].contains(parent) { n = toName(parent + "_" + key) }
            }
            if let n { return n }
        }
        return providerName
    }
}

extension String {
    /// The string for bytes that are valid UTF-8, nil otherwise.
    init?(validatingUTF8Bytes b: ArraySlice<UInt8>) {
        guard let s = String(validating: b, as: UTF8.self) else { return nil }
        self = s
    }
}
