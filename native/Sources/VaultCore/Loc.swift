import Foundation
import Synchronization

/// A language the app can show. English is the key language of the catalog, so it is also what every lookup falls back to.
public enum LocLanguage: String, Sendable, CaseIterable {
    case english = "en"
    case serbianCyrillic = "sr-Cyrl"
    case serbianLatin = "sr-Latn"
}

/// Values written by Preferences. System is represented by an absent setting.
public enum LanguagePreference: String, CaseIterable, Sendable {
    case system = "System", english = "English", cyrillic = "sr-Cyrl", latin = "sr-Latn"

    public init(stored: String?) {
        self = stored == "en" ? .english : (Self(rawValue: stored ?? "") ?? .system)
    }

    public var storedValue: String? { self == .system ? nil : rawValue }

    public func save(in policy: Policy, using write: (Policy) throws -> Void) throws {
        var updated = policy
        updated.settings.language = storedValue
        try write(updated)
    }
}

/// A CLI command that never draws localized text does not need to read the policy.
final class LanguageState: Sendable {
    private struct State: Sendable {
        var chosen: LocLanguage?
        var read: (@Sendable () -> String?)?
    }
    private let state = Mutex(State())

    func configure(_ read: @escaping @Sendable () -> String?) {
        state.withLock { $0 = State(read: read) }
    }

    func use(_ chosen: LocLanguage) {
        state.withLock { $0 = State(chosen: chosen) }
    }

    var language: LocLanguage {
        state.withLock { value in
            if let chosen = value.chosen { return chosen }
            let chosen = Loc.resolve(setting: value.read?())
            value = State(chosen: chosen, read: value.read)
            return chosen
        }
    }

    func refresh() {
        state.withLock { value in
            guard let read = value.read else { return }
            value = State(chosen: Loc.resolve(setting: read()), read: read)
        }
    }
}

/// The plural forms Serbian and English use (CLDR). English has `one` and `other`; Serbian adds `few`.
public enum PluralForm: String, Sendable, CaseIterable {
    case one, few, other
}

/// Words on screen come from the catalog (`native/Resources/Localizable.xcstrings`) through the generated
/// `StringsData`, which lives inside the binary: nothing an agent or another process can write changes what a panel says.
public enum Loc {
    private static let state = LanguageState()
    public static var language: LocLanguage { state.language }

    public static func loadSettingOnFirstUse(_ read: @escaping @Sendable () -> String?) {
        state.configure(read)
    }

    /// Re-reads the policy setting when configured via `loadSettingOnFirstUse`, so long-running processes pick up Preferences changes.
    public static func refreshSetting() {
        state.refresh()
    }

    /// Reads a setting value (`System`, `English`, `sr-Cyrl`, `sr-Latn`) and makes it the language.
    public static func use(setting: String?) {
        state.use(resolve(setting: setting))
    }

    /// Values in the order the Preferences row offers them.
    public static let settingValues = LanguagePreference.allCases.map(\.rawValue)

    /// The menu bar app runs as a LaunchAgent without a bundle. Honor AppleLanguages in its preferences
    /// domain before the system list, so its window and its command-line panels use the same language.
    public static func resolve(setting: String?) -> LocLanguage {
        resolve(setting: setting, appDomain: "hushporter.app", systemLanguages: Locale.preferredLanguages)
    }

    static func resolve(setting: String?, appDomain: String, systemLanguages: [String]) -> LocLanguage {
        let appLanguages = CFPreferencesCopyValue("AppleLanguages" as CFString, appDomain as CFString,
                                                  kCFPreferencesCurrentUser, kCFPreferencesAnyHost) as? [String] ?? []
        return resolve(setting: setting, preferred: appLanguages + systemLanguages)
    }

    /// Which language a setting means. `System` (and no value, and a value we do not know) follows the Mac's preferred
    /// languages: the first one that is English or Serbian decides. `sr`, `sr-Cyrl` and `sr-RS` are Cyrillic;
    /// `sr-Latn` is Latin. If none of them is English or Serbian, English.
    public static func resolve(setting: String?, preferred: [String]) -> LocLanguage {
        switch setting {
        case "English", "en": return .english
        case "sr-Cyrl": return .serbianCyrillic
        case "sr-Latn": return .serbianLatin
        default: break
        }
        for tag in preferred {
            let parts = tag.split(separator: "-").map { $0.lowercased() }
            guard let lang = parts.first else { continue }
            if lang == "en" { return .english }
            if lang == "sr" { return parts.contains("latn") ? .serbianLatin : .serbianCyrillic }
        }
        return .english
    }

    /// Which form a count takes. Serbian: `one` when it ends in 1 but not 11, `few` when it ends in 2 to 4 but not 12
    /// to 14, otherwise `other` (0 included). English: `one` only for 1.
    public static func form(_ n: Int, in lang: LocLanguage) -> PluralForm {
        switch lang {
        case .english:
            return n == 1 ? .one : .other
        case .serbianCyrillic, .serbianLatin:
            let a = n.magnitude
            let last = a % 10, last2 = a % 100
            if last == 1 && last2 != 11 { return .one }
            if (2...4).contains(last) && !(12...14).contains(last2) { return .few }
            return .other
        }
    }

    /// A string with no number. The chosen language first, then English (the key itself).
    public static func text(_ key: String, _ args: [String] = [], in lang: LocLanguage) -> String {
        fill(StringsData.simple[lang.rawValue]?[key] ?? key, args: args, count: nil)
    }

    /// A string whose wording depends on a count. The chosen language's form, then its `other`, then English.
    public static func text(plural key: String, _ n: Int, _ args: [String] = [], in lang: LocLanguage) -> String {
        let form = form(n, in: lang)
        let own = StringsData.plural[lang.rawValue]?[key]
        let english = StringsData.plural[LocLanguage.english.rawValue]?[key]
        let english1 = english?[Loc.form(n, in: .english).rawValue] ?? english?["other"]
        let pick = own?[form.rawValue] ?? own?["other"] ?? english1 ?? key
        return fill(pick, args: args, count: n)
    }

    /// Puts the arguments in: `%1$@`, `%2$@` and so on take the argument with that number, `%lld` takes the count and
    /// `%%` is a percent sign. An argument is never read as a format, so a hostile value cannot add a placeholder.
    /// A placeholder with no argument stays as written (the parity test keeps that from shipping).
    static func fill(_ template: String, args: [String], count: Int?) -> String {
        guard template.contains("%") else { return template }
        var out = ""
        let s = Array(template)
        var i = 0
        while i < s.count {
            guard s[i] == "%", i + 1 < s.count else { out.append(s[i]); i += 1; continue }
            if s[i + 1] == "%" { out.append("%"); i += 2; continue }
            if let count, i + 3 < s.count, s[i + 1] == "l", s[i + 2] == "l", s[i + 3] == "d" {
                out += String(count); i += 4; continue
            }
            var j = i + 1
            var digits = ""
            while j < s.count, s[j].isASCII, s[j].isNumber { digits.append(s[j]); j += 1 }
            if !digits.isEmpty, j + 1 < s.count, s[j] == "$", s[j + 1] == "@", let n = Int(digits), n >= 1, n <= args.count {
                out += args[n - 1]; i = j + 2; continue
            }
            out.append(s[i]); i += 1
        }
        return out
    }
}

/// The text for `key` in the language the app shows. English is the key.
public func L(_ key: String) -> String {
    Loc.text(key, in: Loc.language)
}

/// `key` with its `%1$@`, `%2$@` ... filled from `args`, in whatever order the language puts them.
public func L(_ key: String, _ args: String...) -> String {
    Loc.text(key, args, in: Loc.language)
}

/// `key` (a plural entry such as `"%lld reads"`) in the form that fits `n`; `%lld` becomes `n`, and any `%1$@` takes `args`.
public func L(plural key: String, _ n: Int, _ args: String...) -> String {
    Loc.text(plural: key, n, args, in: Loc.language)
}
