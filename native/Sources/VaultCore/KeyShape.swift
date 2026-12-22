import Foundation

/// What a value should look like, checked when it is added (S36, M8). The answer never quotes the value, only a
/// provider, its prefixes and the length, and it is shown in our own panels, never printed.
public enum KeyShape {
    /// Shorter values are refused: they are not real keys, and scrubbing them would hit ordinary text (M8).
    public static let minLength = 8

    struct Provider: Sendable {
        let name, hint: String    // name with its article: "a GitHub token"
        let fits: @Sendable (String) -> Bool  // the key name, upper-cased
        let pattern: String
        /// Older forms accepted for a name that fits, but too loose to recognise a value by (a password can match).
        var older: String? = nil
    }

    // ponytail: prefixes and lengths from each provider's docs. A format change gets a warning, never a refusal, so a
    // stale row costs one extra click.
    static let github = #"^(gh[su]_[A-Za-z0-9._-]{36,}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|[0-9a-f]{40})$"#
    static let providers: [Provider] = [
        .init(name: "a GitHub token", hint: "they start with ghp_, github_pat_, gho_, ghu_, ghs_ or ghr_",
              fits: { $0.contains("GITHUB") || $0.hasPrefix("GH_") }, pattern: github),
        .init(name: "an Anthropic key", hint: "they start with sk-ant-", fits: { $0.contains("ANTHROPIC") }, pattern: #"^sk-ant-[A-Za-z0-9_-]{20,}$"#),
        .init(name: "an OpenAI key", hint: "they start with sk-", fits: { $0.contains("OPENAI") }, pattern: #"^sk-(?!ant-)[A-Za-z0-9_-]{20,}$"#),
        .init(name: "an AWS access key id", hint: "they are 20 characters starting with AKIA or ASIA",
              fits: { $0.contains("AWS") && $0.contains("ACCESS_KEY_ID") }, pattern: #"^(AKIA|ASIA)[A-Z0-9]{16}$"#),
        .init(name: "an AWS secret access key", hint: "they are 40 characters",
              fits: { $0.contains("AWS") && $0.contains("SECRET_ACCESS_KEY") }, pattern: #"^[A-Za-z0-9/+]{40}$"#),
        .init(name: "a Stripe key", hint: "they start with sk_, rk_ or pk_, then live_ or test_", fits: { $0.contains("STRIPE") },
              pattern: #"^(sk|rk|pk)_(live|test)_[A-Za-z0-9]{10,}$"#),
        .init(name: "a Slack token", hint: "they start with xoxb-, xoxp-, xoxa- or xapp-", fits: { $0.contains("SLACK") },
              pattern: #"^(xox[abposr]|xapp)-[A-Za-z0-9-]{10,}$"#),
        .init(name: "a Hugging Face token", hint: "they start with hf_", fits: { $0.contains("HUGGINGFACE") || $0.hasPrefix("HF_") },
              pattern: #"^hf_[A-Za-z0-9]{30,}$"#),
        .init(name: "a Cloudflare token", hint: "new ones start with cfut_, cfat_ or cfk_; older ones are 40 letters and digits",
              // API tokens and keys only: R2 and Access secrets under the same word have other shapes.
              fits: { ($0.contains("CLOUDFLARE") || $0.hasPrefix("CF_")) && ($0.contains("API_TOKEN") || $0.contains("API_KEY")) },
              pattern: #"^cf(k|ut|at|oat|ast)_[A-Za-z0-9_-]{40,}$"#, older: #"^([A-Za-z0-9_-]{40}|[0-9a-f]{37,45})$"#),
        .init(name: "a Google API key", hint: "they start with AIza and are 39 characters",
              fits: { $0.contains("GEMINI") || $0.contains("GOOGLE_API_KEY") }, pattern: #"^AIza[0-9A-Za-z_-]{35}$"#),
    ]

    /// Only names that hold a secret are checked: OPENAI_BASE_URL is not a key.
    static let secretWords = ["TOKEN", "KEY", "PAT", "SECRET"]

    public static func tooShort(_ value: String) -> Bool { value.count < minLength }

    /// nil when the value looks right for its name or the name is not one we know; otherwise one sentence for the panel.
    public static func warning(name: String, value: String) -> String? {
        if value.rangeOfCharacter(from: .whitespacesAndNewlines) != nil {
            return "The value has spaces or line breaks in it. Keys almost never do: check what you copied."
        }
        let n = name.uppercased()
        guard secretWords.contains(where: n.contains), let p = providers.first(where: { $0.fits(n) }),
              !matches(value, p), !(p.older.map { value.range(of: $0, options: .regularExpression) != nil } ?? false) else { return nil }
        var s = "This does not look like \(p.name): \(p.hint). It is \(value.count) characters."
        // The AWS secret shape (any 40 characters) is too loose to name as a guess.
        if let other = providers.first(where: { $0.name != p.name && !$0.name.contains("AWS secret") && matches(value, $0) }) {
            s += " It looks like \(other.name)."
        }
        return s
    }

    /// L5: the scrubber replaces exact copies of a vault value, so an agent that writes a guess and sees it come back
    /// as [secret NAME] has confirmed it. A short or guessable value (zxcvbn below 3, as Bitwarden scores) is warned
    /// about when it is added. `score` nil: zxcvbn was not available, so only the length counts.
    public static func guessable(_ value: String, score: Int?) -> Bool { value.count < 16 || (score ?? 4) < 3 }

    public static let guessableWarning = "Short or easy to guess. Hushporter hides every exact copy of a vault value from agents, so an agent could confirm a guess of this one. Real keys are long and random."

    static func matches(_ value: String, _ p: Provider) -> Bool { value.range(of: p.pattern, options: .regularExpression) != nil }
}
