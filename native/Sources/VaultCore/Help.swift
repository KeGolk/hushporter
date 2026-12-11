import Foundation

/// M19: `hushporter help`, `hushporter help COMMAND` and `COMMAND --help`. Every command word, what it takes and what it
/// does, in plain words. An unknown word gets an error and this list instead of falling through to the password prompt.
public enum Help {
    public struct Command: Sendable {
        public let name: String, synopsis: String, summary: String
    }

    public static let commands: [Command] = [
        // Keys
        Command(name: "add", synopsis: "add NAME [--from-file FILE [KEY] | --stdin] [--host HOST] [--reason TEXT]", summary: "Store a key. Our panel asks for the value; the agent never sees it."),
        Command(name: "claude", synopsis: "claude [ARGS...]", summary: "Claude Code with its Anthropic key behind the gate: it gets the placeholder, never the value."),
        Command(name: "list", synopsis: "list [--hosts]", summary: "Key names and rules, never values; --hosts: names and the hosts each may go to."),
        Command(name: "status", synopsis: "status [--json]", summary: "Whether the vault is unlocked, for how long, and its health."),
        Command(name: "has", synopsis: "has NAME", summary: "Prints found or missing."),
        Command(name: "store", synopsis: "store status", summary: "How many items the login store holds and whether it passed its tamper checks; never titles or values."),
        Command(name: "forget", synopsis: "forget NAME", summary: "Delete a key, after Touch ID."),
        Command(name: "rename", synopsis: "rename OLD NEW", summary: "Rename a key and its rules."),
        Command(name: "generate", synopsis: "generate NAME [LENGTH]", summary: "Make a random value and store it, never shown."),
        Command(name: "put", synopsis: "put NAME --to github OWNER/REPO [SECRET] | wrangler [WORKER] [SECRET] | fly APP [SECRET] | vercel ENVIRONMENT [SECRET]", summary: "Send a key to a deploy target's secret store."),
        Command(name: "rule", synopsis: "rule NAME ask|automatic | hosts HOST... | unbind PROGRAM | subcommands PROGRAM 'sub cmd'...|clear | bitwarden ITEM [FIELD] | env-allow [VAR...] | login https://SITE USERNAME [TOTP_KEY] | postgres HOST[:PORT] USER [DATABASE] [tls|plain] | item ITEM_ID FIELD_ID | mint KIND TOKEN_URL CLIENT_ID [BODY] [--audience HTTPS_ISSUER] [--subject SUBJECT]", summary: "Where and how a key may be used; `item` makes the key read a hidden field of a store item. `rule gate ...` sets the gate's notify command, approve link, interception and peers."),
        Command(name: "scope", synopsis: "scope suggest NAME", summary: "Suggest a narrower rule from how the key has been used."),
        Command(name: "update", synopsis: "update check | on | off", summary: "Opt-in check of a signed update feed: says whether a newer or a required version exists. Off by default; it never downloads or installs."),
        Command(name: "check", synopsis: "check [NAME]", summary: "Test that keys still work; with no name, check passwords for breaches and reuse."),
        // Using keys
        Command(name: "run", synopsis: "run [--stdin 'TEMPLATE with {NAME}'] NAME... -- program [args]", summary: "Start a program with the keys in its environment (or on stdin). Its output comes back scrubbed."),
        Command(name: "gate", synopsis: "gate [--port N] [--relay] NAME...", summary: "The local gate: agents call APIs with placeholders, the gate puts the real key in on the way out."),
        Command(name: "receipts", synopsis: "receipts reset", summary: "Start a new receipt log for the gate after Touch ID (the old one is kept; every quota starts over)."),
        Command(name: "pg", synopsis: "pg NAME [--port N]", summary: "A local Postgres front door that logs in for the agent."),
        Command(name: "relay", synopsis: "relay add NAME [only KEY,KEY] [except KEY,KEY] [hosts HOST,HOST] [dpop THUMBPRINT] | remove NAME | list", summary: "Consumers that may use the gate from another machine."),
        Command(name: "mcp", synopsis: "mcp wrap NAME... -- SERVER [args] | mcp config SERVER_NAME KEY... -- SERVER [args] | mcp pins | mcp approve SERVER_PATH", summary: "Give an MCP server keys without putting them in its config."),
        Command(name: "api", synopsis: "api import NAME KEY SPEC.json [--base https://HOST/PATH] | policy NAME TOOL allow|ask|block | list | remove NAME", summary: "Turn an OpenAPI spec into tools that call the API through the gate."),
        Command(name: "connect", synopsis: "connect github --client-id ID [--name NAME] [--scope 'repo read:org']", summary: "Connect an account with the device flow; the token goes straight to the vault."),
        Command(name: "fill", synopsis: "fill NAME [--reason TEXT]", summary: "Fill a login page in Chrome through the extension, after Touch ID."),
        Command(name: "browser", synopsis: "browser install", summary: "Register the login fill host with Chrome."),
        Command(name: "ssh-agent", synopsis: "ssh-agent [--upstream SOCKET]", summary: "An agent socket that asks before a key signs."),
        Command(name: "ssh-ca", synopsis: "ssh-ca new NAME", summary: "Make an SSH certificate authority kept in the vault."),
        Command(name: "ssh-cert", synopsis: "ssh-cert CA_NAME --pub PUBLIC_KEY_FILE [--principal USER] [--minutes N]", summary: "Sign a short-lived SSH certificate."),
        Command(name: "bw", synopsis: "bw ARGS...", summary: "The Bitwarden CLI with its session from the vault, for you in a terminal (refused when Claude runs it: it prints vault contents)."),
        // Vault
        Command(name: "unlock", synopsis: "unlock", summary: "Unlock the vault for Claude, with Touch ID."),
        Command(name: "lock", synopsis: "lock", summary: "Lock the vault now."),
        Command(name: "pass", synopsis: "pass [15m|1h|4h] [--writes] | pass full [15m|30m|1h] | pass allow-full on|off | pass end | pass status", summary: "Ask for a use pass: after your Touch ID in the menu bar app's panel, reads (GET, HEAD) and keys for programs you already allowed stop asking for a while (500 requests at most). With --writes, writes stop asking too, for the first hour only (50 at most). Key rules still apply, a refused request is still refused (three end the pass), and keys marked always ask always ask. `pass full` (only with Allow full passes on, in Preferences or `pass allow-full on`) also covers vault changes from the asking agent's own processes: add, replace, forget and narrowing rules, 20 vault changes at most; widening a key still asks. When a full pass ends, its summary lists every change; Undo puts keys, rules and values back as they were, but cannot call back a request already sent. Every pass ends when the Mac locks or sleeps, and on `pass end`."),
        Command(name: "hours", synopsis: "hours N", summary: "How long an unlock lasts, from 0 to 24 hours."),
        Command(name: "backup", synopsis: "backup FILE | backup | backup --scheduled | status [--json] | places | add-place DIR | remove-place DIR | off | on | drill | launchagent", summary: "An encrypted backup. With no argument it backs up now to your places; status, drill and the scheduled job live under it. Needs your recovery kit (hushporter recovery setup)."),
        Command(name: "restore", synopsis: "restore FILE [--dry-run] [--mode whole|add-missing|replace --keys NAME,... --logins ID,...] [--from-another-vault]", summary: "Restore from a backup after your passphrase and kit code. --dry-run shows the plan and changes nothing. A backup another vault made is refused unless you add --from-another-vault. The audit log and this Mac's program fingerprints are never restored."),
        Command(name: "incident", synopsis: "incident FILE [--confirm] | incident consumer NAME [--confirm]", summary: "After a loss: an ordered list of what to rotate, from a backup. Nothing changes without --confirm."),
        Command(name: "recovery", synopsis: "recovery status | setup | kit", summary: "The recovery kit: set it up, show it again after Touch ID, or see its state."),
        Command(name: "export-bitwarden", synopsis: "export-bitwarden FILE", summary: "An encrypted export of your Bitwarden vault."),
        Command(name: "export", synopsis: "export --rules-only [--out FILE] | --bundle FILE [--cxf]", summary: "Export policy rules with zero values, or seal a portable cross-platform HPVAULT1 archive."),
        Command(name: "integrations", synopsis: "integrations list [--json] | wire TOOL [--port N] [--keys K1,K2] | env-standin FILE | import FORMAT FILE", summary: "Connect open-source secret managers, API clients, and agent hosts through Hushporter."),
        Command(name: "sync", synopsis: "sync init --target TARGET | status | push | pull", summary: "Zero-knowledge cross-device vault sync across macOS, Linux, and Windows."),
        Command(name: "license", synopsis: "license status [--json] | activate HPLIC1... | deactivate", summary: "Inspect or activate an offline Hushporter Pro or Team license."),
        Command(name: "import", synopsis: "import | import EXPORT_FILE... | import ENV_FILE... | import --sources", summary: "With no file: the import panels, from browsers read directly (Chrome, Brave and other Chromium browsers), the linked Bitwarden, and exports from Apple Passwords, Firefox, Bitwarden, 1Password or any CSV; one Touch ID, and every export file is deleted afterwards. A password export given as a file opens the same panels. .env files: every KEY=value into the vault, one panel lists the names, one Touch ID, the files stay. `--sources` lists what this Mac has, with counts only. Prints counts, never names."),
        Command(name: "team", synopsis: "team init DIR NAME | export | join DIR | pull | status", summary: "Share key names and rules (never values) with a team."),
        Command(name: "mark", synopsis: "mark ITEM_ID FIX done|undo", summary: "Mark an account fix done that the check cannot see."),
        // Safety nets
        Command(name: "scan", synopsis: "scan PATH... | --staged | --push | --agents | --install-hook", summary: "Find vault values in files, commits or agent transcripts (names only)."),
        Command(name: "find", synopsis: "find [--quick | --folders PATH...] [--json]", summary: "Find keys and passwords sitting in plain files: place, kind and a suggested name, never a value. With no flag: the known places, then the whole home folder. Exits 1 when anything new is found."),
        Command(name: "scrub", synopsis: "scrub --stdin [--if-unlocked] [--decoys [--where TEXT]]", summary: "Replace any vault value in the text with [secret NAME]."),
        Command(name: "honeytoken", synopsis: "honeytoken plant aws [--profile NAME] [--file PATH] | plant env FILE [--name VAR] | list | check --stdin", summary: "Plant decoy keys that tell you when something touches them."),
        Command(name: "audit", synopsis: "audit verify", summary: "Check the audit log's chain."),
        Command(name: "agents", synopsis: "agents connect [--dry-run] [--undo]", summary: "Point every installed agent (Claude Code, Claude Desktop, Codex, Cursor, VS Code, Gemini CLI, Windsurf, Zed) at Hushporter's MCP server; --undo takes it out again."),
        Command(name: "doctor", synopsis: "doctor agents", summary: "Check that each agent is set up to use Hushporter."),
        // The app and installs
        Command(name: "app", synopsis: "app [--window]", summary: "The menu bar app; --window opens its window (once, after a first install, if it is already running)."),
        Command(name: "setup", synopsis: "setup touch", summary: "Check that Touch ID approves, in our own panel. The Get Started card runs it; no vault item is read."),
        Command(name: "snapshot", synopsis: "snapshot DIR [--demo | --setup]", summary: "Pictures of the window and panels, for review."),
        Command(name: "handover", synopsis: "handover NEW_BUILD", summary: "Move the vault to a new build (install.sh does this)."),
        Command(name: "receive", synopsis: "receive", summary: "The new build's side of a handover."),
        Command(name: "uninstall", synopsis: "uninstall [--dry-run] [--delete-vault]", summary: "Remove Hushporter from this Mac, listed in one Touch ID panel first; your keys stay in the keychain unless --delete-vault."),
        Command(name: "help", synopsis: "help [COMMAND]", summary: "This list, or one command's details."),
    ]

    /// A bare word: what a command looks like, and what no password prompt from sudo, ssh or git does (theirs have a
    /// colon, a space, a question mark or quotes).
    public static func isCommandWord(_ s: String) -> Bool {
        s.range(of: "^[a-z][a-z0-9-]*$", options: .regularExpression) != nil
    }

    public static func text(for name: String) -> String? {
        commands.first { $0.name == name }.map { "usage: hushporter \($0.synopsis)\n\n\($0.summary)" }
    }

    public static var overview: String {
        let width = commands.map(\.name.count).max() ?? 0
        return "usage: hushporter COMMAND [ARGS]   (hushporter help COMMAND for its details)\n\n"
            + commands.map { "  " + $0.name.padding(toLength: width, withPad: " ", startingAt: 0) + "  " + $0.summary }.joined(separator: "\n")
            + "\n\nAs SUDO_ASKPASS, SSH_ASKPASS or GIT_ASKPASS it is called with a prompt and shows the password panel."
    }
}
