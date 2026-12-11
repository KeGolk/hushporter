import Testing
@testable import VaultCore

/// M19: an unknown command word is an error with help, not a password prompt; real prompts still are prompts.
struct HelpTests {
    @Test func commandWordsAndPromptsAreTold() {
        for w in ["frobnicate", "backup", "help", "gate", "ssh-agent"] { #expect(Help.isCommandWord(w), "\(w)") }
        for p in ["Password:", "[sudo] password for ivan: ", "Password for 'https://github.com': ",
                  "Enter passphrase for key '/Users/x/.ssh/id_ed25519': ", "ivan@host's password: ", "yes/no?", "",
                  "Are you sure you want to continue connecting (yes/no/[fingerprint])? "] {
            #expect(!Help.isCommandWord(p), "\(p)")
        }
    }

    @Test func everyCommandHasHelpAndUnknownOnesSaySo() {
        #expect(Help.commands.count >= 40)
        for c in Help.commands { #expect(Help.text(for: c.name)?.contains(c.synopsis) == true, "\(c.name)") }
        #expect(Help.text(for: "frobnicate") == nil)
        let all = Help.overview
        for c in Help.commands { #expect(all.contains(c.name), "\(c.name) missing from help") }
        #expect(Set(Help.commands.map(\.name)).count == Help.commands.count, "a command listed twice")
    }

    /// Pass step 5: `help pass` matches what `pass` takes, and says what a pass does not do.
    @Test func passHelpMatchesThePassCommand() throws {
        let c = try #require(Help.commands.first { $0.name == "pass" })
        #expect(c.synopsis == "pass [15m|1h|4h] [--writes] | pass full [15m|30m|1h] | pass allow-full on|off | pass end | pass status")
        for words in ["--writes", "first hour", "always ask", "full pass", "Allow full passes", "20 vault changes", "Undo",
                      "cannot call back a request already sent"] {
            #expect(c.summary.contains(words), "\(words)")
        }
    }
}
