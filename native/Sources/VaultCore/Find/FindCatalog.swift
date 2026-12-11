import Foundation

/// The scanner catalog (scanner/catalog/*.json) read from the generated Swift strings in FindCatalogData.swift, so the
/// data is inside the signed binary. Data only: places, parsers, provider facts and the thresholds of the name layer.
/// The decoders ignore keys they do not use (notes, generators for fake test values).
struct FindCatalog: Sendable {
    // MARK: rules.json

    struct Rules: Decodable, Sendable {
        struct SecretName: Decodable, Sendable {
            let words, suffixes, excludedLastParts, scannerExtraExcludedLastParts, passwordWords: [String]
        }
        struct Literal: Decodable, Sendable {
            let notPrefixes, notContains, scannerExtraNotPrefixes, scannerExtraNotContains: [String]
        }
        struct NameLayer: Decodable, Sendable { let entropyMinLength: Int; let entropyBits: Double }
        struct NotSecret: Decodable, Sendable {
            let booleans: [String]
            let digitsOnly: Bool
            let uuidWhenNameEndsWith: [String]
            let urlWithoutUserinfo, absolutePath: Bool
        }
        struct ExampleMarkers: Decodable, Sendable { let words: [String]; let maxEntropyBits: Double; let entropyMinLength: Int }
        struct References: Decodable, Sendable { let standInHandle: String; let marks: [String]; let envRef: String }
        struct Walk: Decodable, Sendable { let skipDirs: [String]; let maxTextFile, maxLine: Int; let skipHomeChildren: [String] }
        let minLength: Int
        let secretName: SecretName
        let literal: Literal
        let nameLayer: NameLayer
        let notSecretValues: NotSecret
        let exampleMarkers: ExampleMarkers
        let references: References
        let testKeyMarkers: [String]
        let walk: Walk
    }

    // MARK: sources.json

    struct Field: Decodable, Sendable {
        let path: String
        let when, kind, name, provider, status, decode: String?
    }

    struct Source: Decodable, Sendable {
        let id, group: String
        let paths: [String]
        let parser: String
        let secretFields: [Field]
        let phase: String
        let nameFrom: String?
    }

    private struct SourcesFile: Decodable { let sources: [Source] }

    // MARK: providers.json

    struct Variant: Decodable, Sendable {
        let prefix, provider, name: String
        let status: String?
    }

    struct Provider: Decodable, Sendable {
        struct Generator: Decodable, Sendable { let prefix: String? }
        let kind, provider, name: String
        let generator: Generator?
        let variants: [Variant]?
        let lifetime: String?
    }

    struct NameHint: Decodable, Sendable { let word, provider: String }
    struct FieldKind: Decodable, Sendable { let kind: String; let provider, name: String? }

    private struct ProvidersFile: Decodable { let providers: [Provider]; let nameHints: [NameHint]; let fieldKinds: [FieldKind] }

    // MARK: the loaded catalog

    let rules: Rules
    let sources: [Source]
    let providers: [Provider]
    let nameHints: [NameHint]
    let fieldKinds: [FieldKind]
    /// `Shapes.table` kind name to its provider row.
    let providerByKind: [String: Provider]
    /// The source patterns, in catalog order; a later match wins (the same order the Python reference uses).
    let sourcePatterns: [(pattern: [UInt8], source: Int)]
    let homeWalk: Source

    static let shared = FindCatalog()

    private init() {
        let d = JSONDecoder()
        // The catalog is built into the binary and checked by scripts/scannercheck and a unit test, so a bad one is a
        // build mistake, not a runtime condition.
        rules = try! d.decode(Rules.self, from: Data(FindCatalogData.rules.utf8))
        sources = try! d.decode(SourcesFile.self, from: Data(FindCatalogData.sources.utf8)).sources
        let p = try! d.decode(ProvidersFile.self, from: Data(FindCatalogData.providers.utf8))
        providers = p.providers; nameHints = p.nameHints; fieldKinds = p.fieldKinds
        providerByKind = Dictionary(uniqueKeysWithValues: p.providers.map { ($0.kind, $0) })
        var pats: [(pattern: [UInt8], source: Int)] = []
        for (i, s) in sources.enumerated() { for path in s.paths where path != "**" { pats.append((Array(path.utf8), i)) } }
        sourcePatterns = pats
        homeWalk = sources.first { $0.id == "home-walk" }!
    }

    func source(id: String) -> Source? { sources.first { $0.id == id } }

    /// The source a file belongs to by its path under the home folder; the home walk's rules for any other file.
    func source(forPath rel: String) -> Source {
        let p = Array(rel.utf8)
        var best: Source?
        for (pat, i) in sourcePatterns where Self.glob(pat, 0, p, 0) { best = sources[i] }
        return best ?? homeWalk
    }

    /// `*` matches any run without a slash, `**` any run.
    static func glob(_ p: [UInt8], _ pi: Int, _ s: [UInt8], _ si: Int) -> Bool {
        if pi == p.count { return si == s.count }
        if p[pi] == 0x2A {
            let double = pi + 1 < p.count && p[pi + 1] == 0x2A
            let next = pi + (double ? 2 : 1)
            var k = si
            while true {
                if glob(p, next, s, k) { return true }
                if k >= s.count || (!double && s[k] == 0x2F) { return false }
                k += 1
            }
        }
        guard si < s.count, p[pi] == s[si] else { return false }
        return glob(p, pi + 1, s, si + 1)
    }

    /// A secret field of the source for a key path, or nil. `*` in a pattern segment matches any run of characters, so
    /// `*:_authToken` matches `//registry.npmjs.org/:_authToken`; a pattern of only `*` matches any path.
    func field(of source: Source?, path: [String], key: String?) -> Field? {
        guard let source else { return nil }
        for f in source.secretFields where Self.fieldMatches(f.path, path) {
            if f.when == "secretName", !(key.map(secretName) ?? false) { continue }
            return f
        }
        return nil
    }

    static func fieldMatches(_ pattern: String, _ path: [String]) -> Bool {
        if pattern == "*" { return true }
        let segs = pattern.split(separator: ".", omittingEmptySubsequences: false)
        guard segs.count == path.count else { return false }
        for (s, p) in zip(segs, path) where !wild(Array(s.utf8), Array(p.utf8)) { return false }
        return true
    }

    /// `*` matches any run, including none.
    static func wild(_ p: [UInt8], _ t: [UInt8]) -> Bool {
        var pi = 0, ti = 0, star = -1, mark = 0
        while ti < t.count {
            if pi < p.count, p[pi] == 0x2A { star = pi; mark = ti; pi += 1 }
            else if pi < p.count, p[pi] == t[ti] { pi += 1; ti += 1 }
            else if star >= 0 { pi = star + 1; mark += 1; ti = mark }
            else { return false }
        }
        while pi < p.count, p[pi] == 0x2A { pi += 1 }
        return pi == p.count
    }
}
