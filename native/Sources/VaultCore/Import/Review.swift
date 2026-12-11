import Foundation

/// What the review panel shows before the one Touch ID (import spec section 5.3): counts only, computed in memory.
/// Weak passwords are scored by the main process with zxcvbn, as Health does; everything else is here.
public struct ImportReview: Equatable, Sendable {
    public var byType: [ItemType: Int] = [:]
    public var duplicatesMerged = 0
    public var hadAnotherPassword = 0
    public var wouldChangeExisting = 0
    /// Logins sharing a password with another login in the import.
    public var reused = 0
    public var passkeysStored = 0
    public var attachments = 0
    public var skipped: [String: Int] = [:]
    /// Fields that look like a provider's API key: the "Let agents use the N API keys" switch, off by default.
    public var apiKeys: [APIKeyOffer] = []
    /// Logins with a one-time code.
    public var withOTP = 0
    /// Logins zxcvbn scores below 3; nil when no scorer was given.
    public var weak: Int?
    /// Browser passwords still encrypted at review time (read after the touch): left out of weak and reused.
    public var sealed = 0
    /// Items per source, in the order the user picked them. Filled by the engine.
    public var sources: [SourceCount] = []
    /// Sources that are only read after the touch, so not counted yet (the linked Bitwarden while the vault is locked).
    public var pending: [String] = []
    /// Per file source whose columns were mapped by the generic CSV reader: which column became what, and whether
    /// that was a guess from the cells. Numbers, targets and known header names only, never a value.
    public var columnMaps: [ColumnMap] = []

    public struct ColumnMap: Equatable, Sendable {
        public var app: String
        public var report: ColumnReport
        public init(app: String, report: ColumnReport) { self.app = app; self.report = report }
    }

    /// True when any source's columns were worked out from what the cells look like. Nothing is stored for those
    /// until the choices say the user saw the mapping and accepted it.
    public var hasGuessedColumns: Bool { columnMaps.contains { $0.report.basis == .content } }

    public struct SourceCount: Equatable, Sendable {
        public var app: String
        public var items: Int
        public init(app: String, items: Int) { self.app = app; self.items = items }
    }

    public struct APIKeyOffer: Equatable, Sendable {
        public var item: String
        public var field: String
        /// "a GitHub token": the provider, never the value.
        public var provider: String
        /// A free vault key name from the item's title (KeyName rules).
        public var suggestedName: String
    }

    public init(_ r: ImportMerge.Result, existingKeyNames: Set<String> = [], weak isWeak: ((Data) -> Bool)? = nil) {
        duplicatesMerged = r.duplicatesMerged; hadAnotherPassword = r.hadAnotherPassword
        wouldChangeExisting = r.wouldChangeExisting; skipped = r.skipped
        var passwords: [Data: Int] = [:]
        var taken = existingKeyNames
        for i in r.put {
            byType[i.type, default: 0] += 1
            attachments += i.attachments.count
            passkeysStored += i.fields.filter { $0.kind == .passkey }.count
            if i.type == .login, let o = i.field(.otp)?.value, !o.isEmpty { withOTP += 1 }
            if i.type == .login, let p = i.field(.password)?.value, !p.isEmpty {
                if Chromium.isSealed(p) { sealed += 1 } else { passwords[p, default: 0] += 1 }
            }
            for f in i.fields where f.isHidden && f.kind != .passkey {
                guard let provider = Self.provider(of: f.value) else { continue }
                let name = Self.keyName(i.title, provider: provider, taken: taken)
                taken.insert(name)
                apiKeys.append(.init(item: i.id, field: f.id, provider: provider, suggestedName: name))
            }
        }
        reused = passwords.values.filter { $0 > 1 }.reduce(0, +)
        if let isWeak { weak = passwords.reduce(0) { $0 + (isWeak($1.key) ? $1.value : 0) } }
    }

    /// The provider whose key shape this value has. The loose shapes (any 40 hex characters for old GitHub tokens,
    /// any 40 characters for AWS secrets) are left out: a password can look like those by chance.
    static func provider(of value: Data) -> String? {
        guard value.count >= KeyShape.minLength, value.count <= 512, let s = String(data: value, encoding: .utf8),
              s.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else { return nil }
        for p in KeyShape.providers where !p.name.contains("AWS secret") {
            let pattern = p.pattern.replacingOccurrences(of: "|[0-9a-f]{40}", with: "")
            if s.range(of: pattern, options: .regularExpression) != nil { return p.name }
        }
        return nil
    }

    /// `Example App` with a GitHub token becomes `EXAMPLE_APP_TOKEN`; a taken name gets `_2`, `_3`.
    static func keyName(_ title: String, provider: String, taken: Set<String>) -> String {
        var base = title.uppercased().map { $0.isLetter && $0.isASCII || $0.isNumber && $0.isASCII ? String($0) : "_" }.joined()
        while base.contains("__") { base = base.replacingOccurrences(of: "__", with: "_") }
        base = base.trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        if base.isEmpty || base.first!.isNumber { base = "KEY_" + base }
        let suffix = provider.contains("token") ? "_TOKEN" : "_KEY"
        if !base.hasSuffix(suffix) { base += suffix }
        base = String(base.prefix(60))
        var name = base, n = 2
        while taken.contains(name) || !KeyName.isValid(name) { name = "\(base.prefix(58))_\(n)"; n += 1 }
        return name
    }
}
