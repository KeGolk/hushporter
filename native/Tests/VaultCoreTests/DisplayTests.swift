import Testing
@testable import VaultCore

@Test func plainTextIsUnchanged() {
    let s = "sudo installer -pkg /tmp/Café Ünïcode.pkg -target /"
    #expect(Display.safe(s) == s)
}

@Test func bidiOverridesAreDropped() {
    // U+202E makes the tail draw right to left: the panel would show "rm -rf /gpj.txt" as something else.
    #expect(Display.safe("cat \u{202E}txt.hs\u{202C}") == "cat txt.hs")
    for c in ["\u{202A}", "\u{202B}", "\u{202D}", "\u{2066}", "\u{2067}", "\u{2068}", "\u{2069}", "\u{200E}", "\u{200F}", "\u{061C}"] {
        #expect(Display.safe("a\(c)b") == "ab")
    }
}

@Test func zeroWidthAndTagsAreDropped() {
    for c in ["\u{200B}", "\u{200C}", "\u{200D}", "\u{2060}", "\u{FEFF}", "\u{00AD}", "\u{FE0F}", "\u{3164}", "\u{E0041}", "\u{E0100}"] {
        #expect(Display.safe("gh\(c) auth") == "gh auth")
    }
}

@Test func controlCharactersBecomeVisible() {
    #expect(Display.safe("ls\nrm -rf ~") == "ls\u{240A}rm -rf ~")
    #expect(Display.safe("a\tb\u{1B}[2Jc\u{7F}") == "a\u{2409}b\u{241B}[2Jc\u{2421}")
    #expect(Display.safe("a\rb\u{85}c\u{2028}d") == "a\u{240D}b\u{FFFD}c\u{FFFD}d")
}
