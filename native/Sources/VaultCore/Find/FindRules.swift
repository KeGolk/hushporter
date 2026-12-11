import Foundation

/// The name and value rules of the scanner (spec section 5), on the catalog's lists. Pure functions over strings.
extension FindCatalog {
    private static let handle = try! NSRegularExpression(pattern: FindCatalog.shared.rules.references.standInHandle)
    private static let envRef = try! NSRegularExpression(pattern: "^(?:" + FindCatalog.shared.rules.references.envRef + ")$")
    private static let uuid = try! NSRegularExpression(pattern: "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    private static let urlNoUser = try! NSRegularExpression(pattern: "^[a-z][a-z0-9+.-]*://[^/@\\s]*(/|$)")

    static func hasMatch(_ rx: NSRegularExpression, _ s: String) -> Bool {
        rx.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil
    }

    /// The parts of a name: split at lower-to-upper changes (secretKey), upper-cased, cut at `_`, `-` and `.`.
    func nameParts(_ n: String) -> [String] {
        var spaced = String.UnicodeScalarView()
        var prev: Unicode.Scalar?
        for c in n.unicodeScalars {
            if let p = prev, (("a"..."z").contains(p) || ("0"..."9").contains(p)), ("A"..."Z").contains(c) { spaced.append("_") }
            spaced.append(c)
            prev = c
        }
        return String(spaced).uppercased().split(whereSeparator: { $0 == "_" || $0 == "-" || $0 == "." }).map(String.init)
    }

    /// Whether a variable or key name usually holds a secret. The same rule as `AgentDoctor.secretName`, plus camelCase
    /// and the scanner's extra last parts that are never secrets (ENDPOINT, REGION, TTL...).
    func secretName(_ n: String) -> Bool {
        let parts = nameParts(n)
        guard let last = parts.last else { return false }
        let sn = rules.secretName
        if sn.excludedLastParts.contains(last) || sn.scannerExtraExcludedLastParts.contains(last) { return false }
        return parts.contains { p in sn.words.contains(p) || sn.suffixes.contains { p.hasSuffix($0) } }
    }

    /// A name whose last part ends in PASSWORD, PASSWD or PASS: passwords are short, so 8 characters are enough.
    func isPasswordName(_ n: String) -> Bool {
        guard let last = nameParts(n).last else { return false }
        return rules.secretName.passwordWords.contains { last.hasSuffix($0) }
    }

    /// Shannon entropy in bits per character (Unicode scalar).
    static func entropy(_ s: String) -> Double {
        var counts: [Unicode.Scalar: Int] = [:]
        var n = 0
        for c in s.unicodeScalars { counts[c, default: 0] += 1; n += 1 }
        guard n > 0 else { return 0 }
        return -counts.values.reduce(0.0) { $0 + Double($1) / Double(n) * log2(Double($1) / Double(n)) }
    }

    static func trimmed(_ v: String) -> String { v.trimmingCharacters(in: .whitespacesAndNewlines) }
    static func length(_ s: String) -> Int { s.unicodeScalars.count }

    /// A reference to a secret held elsewhere, a Hushporter placeholder or a scrub mark: never a finding.
    func isReference(_ v: String) -> Bool {
        let lit = rules.literal, t = Self.trimmed(v)
        if (lit.notPrefixes + lit.scannerExtraNotPrefixes).contains(where: { t.hasPrefix($0) }) { return true }
        if (lit.notContains + lit.scannerExtraNotContains).contains(where: { t.contains($0) }) { return true }
        if Self.hasMatch(Self.handle, t) { return true }
        if rules.references.marks.contains(where: { t.contains($0) }) { return true }
        return Self.hasMatch(Self.envRef, t)
    }

    /// What docs write: an example word, or a long run of one or two characters. `prefixLength`: the part of a shape
    /// hit that is the issuer's prefix, which does not count toward the entropy.
    func isExample(_ v: String, prefixLength: Int = 0) -> Bool {
        let low = v.lowercased(), ex = rules.exampleMarkers
        if ex.words.contains(where: { low.contains($0) }) { return true }
        let rest = String(String.UnicodeScalarView(v.unicodeScalars.dropFirst(prefixLength)))
        return Self.length(rest) >= ex.entropyMinLength && Self.entropy(rest) < ex.maxEntropyBits
    }

    /// Values that are plainly not secrets. Applied to the name layer only: a structured field is a secret whatever its
    /// value looks like.
    func isNotSecret(_ v: String, name: String) -> Bool {
        let ns = rules.notSecretValues, t = Self.trimmed(v)
        if Self.length(t) < rules.minLength { return true }
        if ns.booleans.contains(t.lowercased()) || (ns.digitsOnly && t.unicodeScalars.allSatisfy { ("0"..."9").contains($0) }) { return true }
        if Self.hasMatch(Self.uuid, t), ns.uuidWhenNameEndsWith.contains(where: { name.uppercased().hasSuffix($0) }) { return true }
        if ns.urlWithoutUserinfo, Self.hasMatch(Self.urlNoUser, t) {
            let authority = t.split(separator: "/", omittingEmptySubsequences: false)
            if authority.count > 2, !authority[2].contains("@") { return true }
        }
        if ns.absolutePath, t.hasPrefix("/") { return true }
        return false
    }

    /// Passwords are short; any other secret name needs a long, random-looking value.
    func nameLayerAccepts(name: String, value: String) -> Bool {
        let n = Self.length(value)
        if isPasswordName(name) { return n >= rules.minLength }
        return n >= rules.nameLayer.entropyMinLength && Self.entropy(value) >= rules.nameLayer.entropyBits
    }
}
