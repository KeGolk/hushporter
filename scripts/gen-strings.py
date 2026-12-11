#!/usr/bin/env python3
"""Turns native/Resources/Localizable.xcstrings into native/Sources/VaultCore/Strings.generated.swift.

    scripts/gen-strings.py            write the file
    scripts/gen-strings.py --check    exit 1 when the file on disk is not what the catalog makes (the staleness test runs this)

The catalog has English keys. `sr-Cyrl` is written by hand. `sr-Latn` is made here from `sr-Cyrl`, one letter for one
letter (Cyrillic to Latin is one to one; the other way is not), and Latin text inside a string (Touch ID, sudo, Mac)
is left alone. A catalog entry for `sr-Latn` wins over the transliteration, for the rare word that needs it.

Also refuses a catalog whose translations do not carry the same placeholders as the English (%1$@, %lld), whose
plurals miss a form, or whose Cyrillic strings are missing. Standard library only, so the system python3 runs it.
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG = os.path.join(ROOT, "native", "Resources", "Localizable.xcstrings")
OUT = os.path.join(ROOT, "native", "Sources", "VaultCore", "Strings.generated.swift")

# One letter for one letter. A capital that becomes two letters (Lj, Nj, Dž) is handled in `latin`.
LOWER = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "ђ": "đ", "е": "e", "ж": "ž", "з": "z", "и": "i", "ј": "j",
    "к": "k", "л": "l", "љ": "lj", "м": "m", "н": "n", "њ": "nj", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t",
    "ћ": "ć", "у": "u", "ф": "f", "х": "h", "ц": "c", "ч": "č", "џ": "dž", "ш": "š",
}
UPPER = {k.upper(): v.capitalize() if len(v) > 1 else v.upper() for k, v in LOWER.items()}
PLACEHOLDER = re.compile(r"%(?:\d+\$)?(?:@|lld)")


def latin(s):
    """Serbian Cyrillic to Latin. A two-letter capital (Љ, Њ, Џ) is all capitals when a capital letter touches it."""
    out = []
    for i, ch in enumerate(s):
        if ch in LOWER:
            out.append(LOWER[ch])
        elif ch in UPPER:
            t = UPPER[ch]
            if len(t) > 1:
                near = [s[j] for j in (i - 1, i + 1) if 0 <= j < len(s)]
                if any(c in UPPER or (c.isupper() and c.isalpha()) for c in near):
                    t = t.upper()
            out.append(t)
        else:
            out.append(ch)
    return "".join(out)


def placeholders(s):
    return sorted(PLACEHOLDER.findall(s))


def swift(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def unit(loc, where):
    u = loc.get("stringUnit")
    if not u or "value" not in u:
        sys.exit("gen-strings: %s has no stringUnit value" % where)
    return u["value"]


def forms(loc, where):
    plural = loc.get("variations", {}).get("plural")
    if not plural:
        sys.exit("gen-strings: %s is not a plural" % where)
    return {cat: unit(v, where + " " + cat) for cat, v in plural.items()}


def load():
    with open(CATALOG, encoding="utf-8") as f:
        cat = json.load(f)
    simple = {"sr-Cyrl": {}, "sr-Latn": {}}
    plural = {"en": {}, "sr-Cyrl": {}, "sr-Latn": {}}
    problems = []
    for key, entry in cat["strings"].items():
        locs = entry.get("localizations", {})
        is_plural = any("variations" in l for l in locs.values())
        if is_plural:
            en = forms(locs["en"], key + " en") if "en" in locs else {}
            sr = forms(locs["sr-Cyrl"], key + " sr-Cyrl") if "sr-Cyrl" in locs else {}
            for cat_name, need in (("en", ("one", "other")), ("sr-Cyrl", ("one", "few", "other"))):
                have = en if cat_name == "en" else sr
                for n in need:
                    if n not in have:
                        problems.append("%s: %s has no '%s' form" % (key, cat_name, n))
            if problems and any(p.startswith(key + ":") for p in problems):
                continue
            want = placeholders(en["other"])
            for lang, d in (("en", en), ("sr-Cyrl", sr)):
                for c, v in d.items():
                    if placeholders(v) != want:
                        problems.append("%s: %s '%s' has placeholders %s, the English has %s" % (key, lang, c, placeholders(v), want))
            plural["en"][key] = en
            plural["sr-Cyrl"][key] = sr
            if "sr-Latn" in locs:
                plural["sr-Latn"][key] = forms(locs["sr-Latn"], key + " sr-Latn")
            else:
                plural["sr-Latn"][key] = {c: latin(v) for c, v in sr.items()}
        else:
            if "sr-Cyrl" not in locs:
                problems.append("%s: no sr-Cyrl" % key)
                continue
            cy = unit(locs["sr-Cyrl"], key + " sr-Cyrl")
            if placeholders(cy) != placeholders(key):
                problems.append("%s: sr-Cyrl has placeholders %s, the English has %s" % (key, placeholders(cy), placeholders(key)))
            simple["sr-Cyrl"][key] = cy
            simple["sr-Latn"][key] = unit(locs["sr-Latn"], key + " sr-Latn") if "sr-Latn" in locs else latin(cy)
    if problems:
        sys.exit("gen-strings: refused:\n  " + "\n  ".join(problems))
    return simple, plural


def render(simple, plural):
    lines = [
        "// Generated by scripts/gen-strings.py from native/Resources/Localizable.xcstrings. Do not edit by hand:",
        "// change the catalog and run the script. A test fails when this file is out of date.",
        "",
        "/// What the catalog holds, one dictionary per language. English is the key itself, so only its plurals are here.",
        "enum StringsData {",
        "    /// Whole strings: language, then English key.",
        "    static let simple: [String: [String: String]] = [",
    ]
    for lang in ("sr-Cyrl", "sr-Latn"):
        lines.append("        %s: [" % swift(lang))
        for k in sorted(simple[lang]):
            lines.append("            %s: %s," % (swift(k), swift(simple[lang][k])))
        lines.append("        ],")
    lines += [
        "    ]",
        "",
        "    /// Strings with a number: language, English key, then plural form (one, few, other).",
        "    static let plural: [String: [String: [String: String]]] = [",
    ]
    for lang in ("en", "sr-Cyrl", "sr-Latn"):
        lines.append("        %s: [" % swift(lang))
        for k in sorted(plural[lang]):
            inner = ", ".join("%s: %s" % (swift(c), swift(plural[lang][k][c])) for c in sorted(plural[lang][k]))
            lines.append("            %s: [%s]," % (swift(k), inner))
        lines.append("        ],")
    lines += ["    ]", "}", ""]
    return "\n".join(lines)


def main():
    text = render(*load())
    if "--check" in sys.argv:
        try:
            have = open(OUT, encoding="utf-8").read()
        except OSError:
            have = None
        if have != text:
            sys.exit("gen-strings: %s is out of date with the catalog; run scripts/gen-strings.py" % OUT)
        print("gen-strings: up to date")
        return
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print("gen-strings: wrote %s" % OUT)


if __name__ == "__main__":
    main()
