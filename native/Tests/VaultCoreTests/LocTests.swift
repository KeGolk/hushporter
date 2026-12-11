import Foundation
import Testing
@testable import VaultCore

/// P23 step 4: the lookup, the Serbian plural rule, the Latin made from the Cyrillic, and the checks that keep the
/// generated strings in step with the catalog and each translation in step with its English.
struct LocTests {
    // MARK: plurals

    /// Serbian: one = ends in 1 but not 11; few = ends in 2 to 4 but not 12 to 14; other = the rest, 0 included.
    @Test func serbianPluralForms() {
        let want: [(Int, PluralForm)] = [
            (0, .other), (1, .one), (2, .few), (3, .few), (4, .few), (5, .other), (10, .other),
            (11, .other), (12, .other), (13, .other), (14, .other), (15, .other),
            (21, .one), (22, .few), (24, .few), (25, .other), (31, .one),
            (101, .one), (102, .few), (111, .other), (112, .other), (121, .one), (1000, .other),
        ]
        for lang in [LocLanguage.serbianCyrillic, .serbianLatin] {
            for (n, form) in want { #expect(Loc.form(n, in: lang) == form, "sr \(n)") }
        }
    }

    @Test func englishPluralFormsAreOneAndOther() {
        for n in [0, 1, 2, 5, 11, 12, 21, 22, 25, 101, 111] { #expect(Loc.form(n, in: .english) == (n == 1 ? .one : .other), "en \(n)") }
    }

    /// The real catalog entries, through the whole lookup.
    @Test func pluralLookupPicksTheForm() {
        let reads: [Int: String] = [0: "0 читања", 1: "1 читање", 2: "2 читања", 5: "5 читања", 11: "11 читања", 12: "12 читања",
                                    21: "21 читање", 22: "22 читања", 25: "25 читања", 101: "101 читање", 111: "111 читања"]
        for (n, text) in reads { #expect(Loc.text(plural: "%lld reads", n, in: .serbianCyrillic) == text, "\(n)") }
        #expect(Loc.text(plural: "%lld reads", 1, in: .english) == "1 read")
        #expect(Loc.text(plural: "%lld reads", 2, in: .english) == "2 reads")
        // The three Serbian forms that differ.
        let hidden: [Int: String] = [0: "0 скривених знакова уклоњено", 1: "1 скривени знак уклоњен", 2: "2 скривена знака уклоњена",
                                     5: "5 скривених знакова уклоњено", 11: "11 скривених знакова уклоњено",
                                     12: "12 скривених знакова уклоњено", 21: "21 скривени знак уклоњен",
                                     22: "22 скривена знака уклоњена", 25: "25 скривених знакова уклоњено"]
        for (n, text) in hidden { #expect(Loc.text(plural: "%lld hidden characters removed", n, in: .serbianCyrillic) == text, "\(n)") }
        #expect(Loc.text(plural: "%lld hidden characters removed", 21, in: .serbianLatin) == "21 skriveni znak uklonjen")
        #expect(Loc.text(plural: "%lld hidden characters removed", 1, in: .english) == "1 hidden character removed")
        #expect(Loc.text(plural: "%lld hidden characters removed", 4, in: .english) == "4 hidden characters removed")
    }

    @Test func pluralWithPositionalArguments() {
        let key = "approve %lld reads of %1$@ %2$@ with %3$@"
        #expect(Loc.text(plural: key, 5, ["GET", "https://x.example", "K"], in: .english) == "approve 5 reads of GET https://x.example with K")
        #expect(Loc.text(plural: key, 5, ["GET", "https://x.example", "K"], in: .serbianCyrillic)
                == "одобрење 5 читања за GET https://x.example са кључем K")
    }

    // MARK: lookup and arguments

    @Test func englishIsTheKeyItself() {
        #expect(Loc.text("Deny", in: .english) == "Deny")
        #expect(Loc.text("Allow %1$@ to %2$@ with %3$@?", ["ci", "POST", "K"], in: .english) == "Allow ci to POST with K?")
        #expect(Loc.text("Allow a %1$@ with %2$@?", ["POST", "K"], in: .english) == "Allow a POST with K?")
    }

    @Test func approvedWindowWordsInBothSerbianScripts() {
        let words = [
            ("Health", "Безбедност", "Bezbednost"),
            ("Nothing yet.", "Још нема активности.", "Još nema aktivnosti."),
            ("Weak passwords", "Слабе лозинке", "Slabe lozinke"),
            ("Show", "Прикажи", "Prikaži"),
        ]
        for (key, cyrillic, latin) in words {
            #expect(Loc.text(key, in: .english) == key)
            #expect(Loc.text(key, in: .serbianCyrillic) == cyrillic)
            #expect(Loc.text(key, in: .serbianLatin) == latin)
        }
    }

    @Test func sharedDeviceLabelsInBothScripts() {
        for (key, cyrillic, latin) in [
            ("Items", "Ставке", "Stavke"),
            ("first restore on this device", "прво враћање на овом уређају", "prvo vraćanje na ovom uređaju"),
            ("An agent on this device", "Агент на овом уређају", "Agent na ovom uređaju"),
            ("Same as system", "Исто као на систему", "Isto kao na sistemu"),
        ] {
            #expect(Loc.text(key, in: .english) == key)
            #expect(Loc.text(key, in: .serbianCyrillic) == cyrillic)
            #expect(Loc.text(key, in: .serbianLatin) == latin)
        }
    }

    @Test func aKeyWithNoTranslationFallsBackToEnglish() {
        #expect(Loc.text("A sentence nobody translated", in: .serbianCyrillic) == "A sentence nobody translated")
        #expect(Loc.text("A sentence for %1$@", ["X"], in: .serbianLatin) == "A sentence for X")
        #expect(Loc.text(plural: "%lld unknowns", 3, in: .serbianCyrillic) == "3 unknowns")
    }

    @Test func positionalArgumentsGoWhereTheLanguageNeedsThem() {
        #expect(Loc.text("Allow %1$@ to %2$@ with %3$@?", ["ci-runner-7", "POST", "GITHUB_TOKEN"], in: .serbianCyrillic)
                == "Дозволити агенту ci-runner-7 POST захтев са кључем GITHUB_TOKEN?")
        // The order can differ from the English.
        #expect(Loc.fill("Дати %2$@ програму %1$@?", args: ["A", "B"], count: nil) == "Дати B програму A?")
    }

    /// A value from an agent is an argument, never part of a format.
    @Test func anArgumentIsNeverReadAsAFormat() {
        let hostile = "%2$@ %lld %1$@ %@ %%"
        #expect(Loc.text("Allow a %1$@ with %2$@?", [hostile, "K"], in: .english) == "Allow a \(hostile) with K?")
        #expect(Loc.text(plural: "approve %lld reads of %1$@ %2$@ with %3$@", 2, [hostile, "h", "K"], in: .english)
                == "approve 2 reads of \(hostile) h with K")
    }

    @Test func percentAndMissingArguments() {
        #expect(Loc.fill("100%% sure", args: [], count: nil) == "100% sure")
        #expect(Loc.fill("%1$@ and %2$@", args: ["a"], count: nil) == "a and %2$@")
        #expect(Loc.fill("50% off", args: [], count: nil) == "50% off")
        #expect(Loc.fill("ends with %", args: [], count: nil) == "ends with %")
    }

    // MARK: language choice

    @Test func oldAndFutureSettingsKeepWorking() throws {
        let old = Data(#"{"unlockHours":3,"touchIDForSudo":true}"#.utf8)
        var settings = try JSONDecoder().decode(Policy.Settings.self, from: old)
        #expect(LanguagePreference(stored: settings.language) == .system)
        settings.language = "future-script"
        #expect(LanguagePreference(stored: settings.language) == .system)
        #expect(LanguagePreference(stored: "en") == .english)
    }

    @Test func preferenceSurvivesRelaunchAndClearsOnlyItsOwnField() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        var initial = Policy()
        initial.settings.unlockHours = 3
        initial.settings.source = "keychain"
        try JSONEncoder().encode(initial).write(to: file)
        func load() throws -> Policy { try JSONDecoder().decode(Policy.self, from: Data(contentsOf: file)) }
        for choice in [LanguagePreference.english, .cyrillic, .latin, .system] {
            try choice.save(in: load()) { try JSONEncoder().encode($0).write(to: file, options: .atomic) }
            let reopened = try load()
            var expected = initial
            expected.settings.language = choice.storedValue
            #expect(reopened == expected)
            let freshProcess = LanguageState()
            freshProcess.configure { (try? Data(contentsOf: file)).flatMap { try? JSONDecoder().decode(Policy.self, from: $0) }?.settings.language }
            #expect(freshProcess.language == Loc.resolve(setting: choice.storedValue))
        }
        let before = try Data(contentsOf: file)
        #expect(throws: CocoaError.self) {
            try LanguagePreference.latin.save(in: load()) { _ in throw CocoaError(.fileWriteNoPermission) }
        }
        #expect(try Data(contentsOf: file) == before)
    }

    @Test func snapshotChoiceOverridesPolicyBeforeFirstLookup() {
        let state = LanguageState()
        state.configure { Issue.record("a snapshot accessed the policy"); return nil }
        state.use(.serbianLatin)
        #expect(state.language == .serbianLatin)
    }

    @Test func refreshPicksUpPolicyChangeInRunningProcess() {
        final class Box: @unchecked Sendable { var value: String? = "English" }
        let box = Box()
        let state = LanguageState()
        state.configure { box.value }
        #expect(state.language == .english)
        box.value = "sr-Latn"
        state.refresh()
        #expect(state.language == .serbianLatin)
        state.use(.english)
        box.value = "sr-Cyrl"
        state.refresh()
        #expect(state.language == .english)
    }

    @Test func settingPicksTheLanguage() {
        #expect(Loc.resolve(setting: "English", preferred: ["sr-Cyrl"]) == .english)
        #expect(Loc.resolve(setting: "sr-Cyrl", preferred: ["en-US"]) == .serbianCyrillic)
        #expect(Loc.resolve(setting: "sr-Latn", preferred: ["en-US"]) == .serbianLatin)
    }

    @Test func systemFollowsThePreferredLanguages() {
        func sys(_ p: [String]) -> LocLanguage { Loc.resolve(setting: "System", preferred: p) }
        #expect(sys(["sr"]) == .serbianCyrillic)
        #expect(sys(["sr-Cyrl"]) == .serbianCyrillic)
        #expect(sys(["sr-RS"]) == .serbianCyrillic)
        #expect(sys(["sr-Cyrl-RS"]) == .serbianCyrillic)
        #expect(sys(["sr-Latn"]) == .serbianLatin)
        #expect(sys(["sr-Latn-RS"]) == .serbianLatin)
        #expect(sys(["en-US", "sr"]) == .english)
        #expect(sys(["de-DE", "sr-Latn"]) == .serbianLatin)
        #expect(sys(["de-DE", "fr-FR"]) == .english)
        #expect(sys([]) == .english)
        // No setting and a value we do not know both mean System.
        #expect(Loc.resolve(setting: nil, preferred: ["sr-Latn"]) == .serbianLatin)
        #expect(Loc.resolve(setting: "Klingon", preferred: ["sr"]) == .serbianCyrillic)
    }

    @Test func theLaunchAgentLanguageTakesPrecedence() {
        let domain = "hushporter.test.Loc." + UUID().uuidString
        let key = "AppleLanguages" as CFString
        let app = domain as CFString
        func set(_ languages: [String]?) {
            CFPreferencesSetValue(key, languages as CFArray?, app, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)
        }
        defer { set(nil) }

        func chosen(_ setting: String? = nil) -> LocLanguage {
            Loc.resolve(setting: setting, appDomain: domain, systemLanguages: ["en-US"])
        }
        #expect(chosen() == .english)
        set(["sr-Latn-RS"])
        #expect(chosen() == .serbianLatin)
        #expect(chosen("English") == .english)
        set(["sr-Cyrl"])
        #expect(chosen() == .serbianCyrillic)
        set(["de-DE"])
        #expect(chosen() == .english)
    }

    @Test func theAppStartsInThePreferredLanguage() {
        // Check startup without mutating the shared language used by the other tests.
        let chosen = Loc.resolve(setting: nil)
        #expect(Loc.language == chosen)
        #expect(L("Deny") == Loc.text("Deny", in: chosen))
        #expect(L("Allow a %1$@ with %2$@?", "GET", "K") == Loc.text("Allow a %1$@ with %2$@?", ["GET", "K"], in: chosen))
        #expect(L(plural: "%lld reads", 5) == Loc.text(plural: "%lld reads", 5, in: chosen))
    }

    // MARK: transliteration

    /// The Latin text is made from the Cyrillic by a one-to-one table; Latin words inside are left alone.
    @Test func latinIsMadeFromTheCyrillic() {
        let latin = StringsData.simple["sr-Latn", default: [:]]
        #expect(latin["Allow a %1$@ with %2$@?"] == "Dozvoliti %1$@ zahtev sa ključem %2$@?")
        #expect(latin["Touch ID to approve once"] == "Touch ID za jednokratno odobrenje")
        #expect(latin["Mac password"] == "Lozinka za Mac")
        #expect(latin["Deny"] == "Odbij")
        #expect(Loc.text("Request ID", in: .serbianLatin) == "ID zahteva")
        #expect(Loc.text(plural: "%lld reads", 2, in: .serbianLatin) == "2 čitanja")
    }

    /// A second, separate copy of the table (this one in Swift; the generator is Python) over the whole catalog: two
    /// implementations that agree are not both wrong the same way.
    @Test func generatedLatinMatchesAnIndependentTransliteration() {
        let cyr = StringsData.simple["sr-Cyrl", default: [:]], lat = StringsData.simple["sr-Latn", default: [:]]
        #expect(!cyr.isEmpty)
        for (k, v) in cyr { #expect(lat[k] == Self.transliterate(v), "\(k)") }
        let cyrPlural = StringsData.plural["sr-Cyrl", default: [:]]
        #expect(!cyrPlural.isEmpty)
        for (k, forms) in cyrPlural {
            for (f, v) in forms { #expect(StringsData.plural["sr-Latn"]?[k]?[f] == Self.transliterate(v), "\(k) \(f)") }
        }
    }

    @Test func transliterationTable() {
        #expect(Self.transliterate("абвгдђежзијклљмнњопрстћуфхцчџш") == "abvgdđežzijklljmnnjoprstćufhcčdžš")
        #expect(Self.transliterate("АБВГДЂЕЖЗИЈКЛМНОПРСТЋУФХЦЧШ") == "ABVGDĐEŽZIJKLMNOPRSTĆUFHCČŠ")
        #expect(Self.transliterate("Љубав, Њива, Џем") == "Ljubav, Njiva, Džem")
        #expect(Self.transliterate("ЉУБАВ ЊИВА ЏЕМ") == "LJUBAV NJIVA DŽEM")
        #expect(Self.transliterate("Touch ID, sudo, Bitwarden и Mac") == "Touch ID, sudo, Bitwarden i Mac")
        #expect(Self.transliterate("Дати %1$@ програму %2$@?") == "Dati %1$@ programu %2$@?")
        #expect(Self.transliterate("") == "")
    }

    /// The test's own copy of the table (kept apart from scripts/gen-strings.py on purpose).
    static func transliterate(_ s: String) -> String {
        let one: [Character: String] = [
            "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "ђ": "đ", "е": "e", "ж": "ž", "з": "z", "и": "i", "ј": "j",
            "к": "k", "л": "l", "љ": "lj", "м": "m", "н": "n", "њ": "nj", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t",
            "ћ": "ć", "у": "u", "ф": "f", "х": "h", "ц": "c", "ч": "č", "џ": "dž", "ш": "š",
        ]
        let chars = Array(s)
        var out = ""
        for (i, c) in chars.enumerated() {
            guard let l = one[Character(String(c).lowercased())] else { out.append(c); continue }
            if !c.isUppercase { out += l; continue }
            if l.count == 1 { out += l.uppercased(); continue }
            let neighbours = [i - 1, i + 1].filter { chars.indices.contains($0) }.map { chars[$0] }
            out += neighbours.contains { $0.isUppercase } ? l.uppercased() : l.prefix(1).uppercased() + l.dropFirst()
        }
        return out
    }

    // MARK: catalog, generated file, translations

    static let root: URL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    /// The generated file is what the catalog makes. Fails after a catalog edit that was not followed by
    /// scripts/gen-strings.py. Positive control: the same check on a copy of the file with one string changed must fail.
    @Test func generatedFileMatchesTheCatalog() throws {
        let fm = FileManager.default
        let script = Self.root.appendingPathComponent("scripts/gen-strings.py")
        let catalog = Self.root.appendingPathComponent("native/Resources/Localizable.xcstrings")
        let gen = Self.root.appendingPathComponent("native/Sources/VaultCore/Strings.generated.swift")
        let (rc, out) = try Self.run("/usr/bin/env", ["python3", script.path, "--check"])
        #expect(rc == 0, "\(out)")

        // Control: the script finds its files from its own place, so a copy in a scratch tree checks that tree's files.
        let tmp = fm.temporaryDirectory.appendingPathComponent("loc-stale-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: tmp) }
        for d in ["scripts", "native/Resources", "native/Sources/VaultCore"] {
            try fm.createDirectory(at: tmp.appendingPathComponent(d), withIntermediateDirectories: true)
        }
        try fm.copyItem(at: script, to: tmp.appendingPathComponent("scripts/gen-strings.py"))
        try fm.copyItem(at: catalog, to: tmp.appendingPathComponent("native/Resources/Localizable.xcstrings"))
        let fresh = try String(contentsOf: gen, encoding: .utf8)
        let stale = fresh.replacingOccurrences(of: "\"Одбиј\"", with: "\"Одбиј!\"")
        #expect(stale != fresh, "the control must change something")
        let copy = tmp.appendingPathComponent("native/Sources/VaultCore/Strings.generated.swift")
        try fresh.write(to: copy, atomically: true, encoding: .utf8)
        let (rcFresh, _) = try Self.run("/usr/bin/env", ["python3", tmp.appendingPathComponent("scripts/gen-strings.py").path, "--check"])
        #expect(rcFresh == 0, "an up to date copy passes")
        try stale.write(to: copy, atomically: true, encoding: .utf8)
        let (rcStale, _) = try Self.run("/usr/bin/env", ["python3", tmp.appendingPathComponent("scripts/gen-strings.py").path, "--check"])
        #expect(rcStale != 0, "a stale generated file must fail the check")
    }

    static func run(_ exe: String, _ args: [String]) throws -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe; p.standardError = pipe
        try p.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    /// The placeholders of a string, sorted: `%1$@`, `%2$@`, `%lld`.
    static func placeholders(_ s: String) -> [String] {
        let re = try! NSRegularExpression(pattern: #"%(?:\d+\$)?(?:@|lld)"#)
        let ns = s as NSString
        return re.matches(in: s, range: NSRange(location: 0, length: ns.length)).map { ns.substring(with: $0.range) }.sorted()
    }

    /// Every translation has the placeholders its English has. `simple` is language, then key, then text; `plural` is
    /// language, then key, then form, then text, with the English plurals under `en`. For a simple string the key is the English.
    static func parityProblems(simple: [String: [String: String]], plural: [String: [String: [String: String]]]) -> [String] {
        var problems: [String] = []
        for (lang, table) in simple {
            for (key, text) in table where placeholders(text) != placeholders(key) {
                problems.append("\(lang) \"\(key)\": has \(placeholders(text)), the English has \(placeholders(key))")
            }
        }
        for (lang, table) in plural where lang != "en" {
            for (key, forms) in table {
                guard let en = plural["en"]?[key]?["other"] else { problems.append("\(lang) \"\(key)\": no English plural"); continue }
                for (form, text) in forms where placeholders(text) != placeholders(en) {
                    problems.append("\(lang) \"\(key)\" \(form): has \(placeholders(text)), the English has \(placeholders(en))")
                }
            }
        }
        return problems
    }

    @Test func everyTranslationHasItsEnglishPlaceholders() {
        #expect(!StringsData.simple["sr-Cyrl", default: [:]].isEmpty)
        #expect(Self.parityProblems(simple: StringsData.simple, plural: StringsData.plural) == [])
    }

    /// Positive control: a Serbian line that loses `%2$@` (and a plural that loses `%lld`) must be reported.
    @Test func parityCheckCatchesAPlantedBadTranslation() {
        var simple = StringsData.simple
        simple["sr-Cyrl"]?["Allow %1$@ to %2$@ with %3$@?"] = "Дозволити агенту %1$@ захтев са кључем %3$@?"
        let bad = Self.parityProblems(simple: simple, plural: StringsData.plural)
        #expect(bad.count == 1)
        #expect(bad.first?.contains("Allow %1$@ to %2$@ with %3$@?") == true)

        var plural = StringsData.plural
        plural["sr-Cyrl"]?["%lld reads"]?["few"] = "читања"
        #expect(Self.parityProblems(simple: StringsData.simple, plural: plural).count == 1)

        // A placeholder swapped for another number is also a difference.
        var swapped = StringsData.simple
        swapped["sr-Latn"]?["Allow a %1$@ with %2$@?"] = "Dozvoliti %1$@ zahtev sa ključem %3$@?"
        #expect(Self.parityProblems(simple: swapped, plural: StringsData.plural).count == 1)
    }

    @Test func everyKeyHasEveryLanguageAndForm() {
        #expect(Set(StringsData.simple["sr-Cyrl", default: [:]].keys) == Set(StringsData.simple["sr-Latn", default: [:]].keys))
        let english = StringsData.plural["en", default: [:]]
        #expect(!english.isEmpty)
        for (key, forms) in english {
            #expect(Set(forms.keys) == ["one", "other"], "en \(key)")
            for lang in ["sr-Cyrl", "sr-Latn"] { #expect(Set(StringsData.plural[lang]?[key].map { Array($0.keys) } ?? []) == ["one", "few", "other"], "\(lang) \(key)") }
        }
        #expect(Set(StringsData.plural["sr-Cyrl", default: [:]].keys) == Set(english.keys))
    }

    /// A word that mixes Cyrillic and Latin letters is a homoglyph slip (a Latin "a" typed inside a Cyrillic word): it
    /// looks right on screen and is a different string. Fails on any word in any translation that mixes the two.
    @Test func noWordMixesScripts() {
        func scripts(_ w: String) -> Set<String> {
            Set(w.unicodeScalars.filter { $0.properties.isAlphabetic }.map { $0.value >= 0x400 && $0.value <= 0x4FF ? "cyrillic" : "other" })
        }
        var texts: [String] = Array(StringsData.simple["sr-Cyrl", default: [:]].values) + Array(StringsData.simple["sr-Latn", default: [:]].values)
        for lang in ["sr-Cyrl", "sr-Latn"] { texts += StringsData.plural[lang, default: [:]].values.flatMap { Array($0.values) } }
        #expect(texts.count > 30)
        for t in texts {
            for w in t.split(whereSeparator: { !$0.isLetter }) where scripts(String(w)).count > 1 { Issue.record("mixed scripts in \"\(w)\" of \"\(t)\"") }
        }
        // Positive control: the check does see a Latin "a" inside a Cyrillic word.
        #expect(scripts("з\u{0061}хтев").count == 2)
        #expect(scripts("захтев").count == 1)
    }

    /// Product names stay Latin in the Cyrillic text, and no other Latin word comes from a half-done translation.
    @Test func cyrillicStringsKeepOnlyTheLatinWordsThatShould() {
        let allowed: Set<String> = ["Touch", "ID", "Mac", "E0", "GET", "POST", "Hushporter", "Claude", "Code"]
        for (key, text) in StringsData.simple["sr-Cyrl", default: [:]] {
            // The approved weak-password explanation names its scoring library and the product using it.
            let namesByKey = [
                "Easy to guess (zxcvbn score below 3, as Bitwarden scores).": ["zxcvbn", "Bitwarden"],
            ]
            let allowedHere = allowed.union(namesByKey[key] ?? [])
            let words = text.split { !$0.isLetter && !$0.isNumber }.map(String.init)
            for w in words where w.unicodeScalars.allSatisfy(\.isASCII) && !allowedHere.contains(w) && !w.allSatisfy(\.isNumber) {
                Issue.record("\"\(key)\": unexpected Latin word \"\(w)\" in \"\(text)\"")
            }
        }
    }

    /// Pass step 5: the always-ask mark, its spoken label and the card shortcut read in Serbian, both scripts.
    @Test func passStringsAreInSerbian() {
        let keys = ["Always asks", "Always asks, even in a pass", "Start a 1 hour pass for %1$@ (reads)", "this agent"]
        for lang in ["sr-Cyrl", "sr-Latn"] {
            for k in keys { #expect(StringsData.simple[lang]?[k] != nil, "\(lang) \(k)") }
        }
        #expect(Loc.text("Start a 1 hour pass for %1$@ (reads)", ["Claude"], in: .serbianLatin) == "Pokreni propusnicu od 1 sata za Claude (čitanja)")
    }
}
