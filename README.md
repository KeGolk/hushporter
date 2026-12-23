<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
  <img alt="Hushporter: lets Claude use your passwords and keys without ever seeing them" src="assets/banner-light.png">
</picture>

# Hushporter

Hushporter lets Claude Code, Codex, Cursor and other AI agents use API keys, tokens, passwords and logins without the
real value ever reaching the model, a transcript, a log, a command line or a cloud session across **macOS, Linux, and Windows**. Keys live on your device in an encrypted vault (hardware-bound Keychain with Touch ID on macOS; Argon2id + AES-256-GCM with hardened OS prompts on Linux and Windows). When an agent needs one, an approval prompt shows you who is asking and for what, you approve, and the value goes straight to the program or the API that needs it. If anything prints it back, the agent sees `[secret NAME]`.

Release 1.0.3 · macOS (Touch ID), Linux & Windows (`x64`/`arm64`) · FSL-1.1-ALv2 public release

## What it does

- **Passwords for sudo, ssh and git.** The mod points sudo, ssh and git at Hushporter's panel. You type the password
  there; it goes to the program, never through Claude.
- **API keys by name.** `hushporter run NAME -- program` hands keys to one verified program. The gate swaps a
  placeholder for the real key on the way out, only for the hosts the key is bound to. The MCP server gives any MCP
  client the same, with no tool that returns a value.
- **Your own password store.** Logins live in the vault, each item sealed with its own key and tied to its place,
  under a signed manifest that shows a deleted or rolled-back item.
- **One-click import.** `hushporter import` opens the import panels: Chrome, Brave and other Chromium browsers read
  directly, the linked Bitwarden, and exports from Apple Passwords, Firefox, Bitwarden, 1Password or any CSV. One
  Touch ID; every export file is deleted afterwards.
- **Every agent, one command.** `hushporter agents connect` points Claude Code, Claude Desktop, Codex, Cursor, VS
  Code, Gemini CLI, Windsurf and Zed at the MCP server, with `--undo` to take it out.
- **Cross-platform gate & ecosystem integrations.** Native macOS build (`./install.sh`) plus Linux and Windows gate & CLI ([cross/README.md](cross/README.md)), 22 open-source secret-tool connectors + drop-in JSON manifests (`hushporter integrations`), portable `HPVAULT1` encrypted bundles (`hushporter export|import --bundle`), zero-knowledge `HPSYNC1` cross-device sync (`hushporter sync`), and offline Ed25519 `HPLIC1` Pro/Team licensing (`hushporter license`).
- **Safety nets.** Pre-commit and pre-push hooks that stop a vault value going out, a scan of agent transcripts, decoy
  keys that alert you, password health reports, and a hash-chained log of every use.

## How it works

| Step | What happens |
| --- | --- |
| 1. The agent asks by name | Claude runs `hushporter run GITHUB_TOKEN -- gh api user`, or calls the gate with a placeholder like `hp_GITHUB_TOKEN_…` |
| 2. Hushporter checks | The kernel's real path and code hash of the program (not its `ps` name), the key's rule (programs, hosts, methods, paths, hours, quota) and whether the vault is unlocked |
| 3. You approve | When the vault is locked or the rule asks, a Hushporter panel names the program and the exact command or request. Touch ID runs inside the panel, with no second system popup. "Always allow" makes later uses of that key by that program automatic |
| 4. The value goes to its one place | The program's environment or stdin, or the bound header of a request to the bound host. Never the agent, never argv, never a file |
| 5. The answer comes back scrubbed | Every vault value, and its base64, hex, JSON, HTML and percent forms, becomes `[secret NAME]` before the agent reads it |

## What you see

| When | Panel | You do |
| --- | --- | --- |
| A command runs `sudo` | "Allow Claude to run this as administrator?" with the root command, the verified asker and Claude's command | Touch the sensor, or type your Mac password once with "Use Touch ID next time" ticked |
| ssh or git asks for a password | The same panel with ssh's or git's own prompt | Type it into the panel |
| First key use after a lock | "Unlock your vault for Claude?" | Touch: unlocked for the hours you chose, or until the Mac locks or sleeps |
| A program wants a key for the first time | "Give KEY to program?" with "Always allow for program" | Touch |
| Starting a use pass | The menu bar app shows the agent, duration and requested access | Touch to start. Writes require a separate checkbox, initially clear |
| Adding a key | "Add KEY to your vault": paste, Save | Touch |

## Install

### macOS (recommended: source build)

You need a Mac with Touch ID, Xcode 27.1 (the version CI and the maintainer's Mac build with; Xcode 16 does not build
this code) and Claude Code for the mod. Supported macOS versions are the current major and the one before, today 27
and 26 ([MAINTENANCE.md](MAINTENANCE.md)). The macOS release tarballs on GitHub are signed with an Apple Developer ID
and notarized. Building locally with `./install.sh` is still the recommended way on macOS, because it sets up the local
signing identity that the Keychain and Touch ID trust.

```zsh
git clone https://github.com/KeGolk/hushporter.git
cd hushporter
./install.sh
```

### Linux & Windows

Download the `1.0.3` release archive for `linux/amd64`, `linux/arm64`, `windows/amd64`, or `windows/arm64`, unpack it, and run its script in the unpacked folder:

```bash
# Linux
bash install-linux.sh

# Windows (PowerShell, as administrator)
pwsh -File install.ps1
```

Each script installs the programs that lie beside it. To build them yourself, use `cross/` with Go 1.26 or newer.

On a Mac, install and update with `./install.sh` from a clone of this repository. The Mac archives hold the signed
programs only. The script builds every program, creates a local code-signing identity on the first run, moves your vault to the new build (the keychain ties items to a build's code hash), and installs
root-owned in `/usr/local/libexec/hushporter/` after one administrator prompt. It also starts the menu bar app at login.

Then add the mod to Claude Code from the installed copy, not from the working tree, and connect your agents:

```zsh
claude plugin marketplace add /usr/local/libexec/hushporter/mod
claude plugin install hushporter@hushporter
/usr/local/libexec/hushporter/hushporter agents connect
```

The program is not on your `PATH`. The examples below call it `hushporter`; to type it that way, add
`path+=(/usr/local/libexec/hushporter)` to `~/.zprofile`.

The macOS programs in the release archives are signed with an Apple Developer ID and notarized. A bare program cannot
carry a stapled ticket, so Gatekeeper looks the ticket up online the first time each one runs. `./install.sh` builds
from source instead and creates a local signing identity for your Mac.

## First steps

```zsh
hushporter add GITHUB_TOKEN                        # paste the value into the panel, never into the chat
hushporter rule GITHUB_TOKEN hosts api.github.com  # where the key may go
hushporter import                                  # bring in your passwords
hushporter status                                  # locked or unlocked, keys, age and last use
```

Then ask Claude to use the key by name: "call the GitHub API for my user with GITHUB_TOKEN". In Claude, `/vault` opens
the vault pane, `/vault lock` locks it, and `/hushporter on|off` turns the mod on or off.

Key names start with an ASCII letter and can contain up to 64 letters, digits and underscores in total.
Hushporter reserves leading underscores for its own records.

## Commands

No command prints a value. `hushporter help` lists every command; `hushporter help COMMAND` shows one.

| Area | Commands |
| --- | --- |
| Keys | `add`, `list`, `status`, `has`, `rename`, `forget`, `generate`, `rule`, `scope suggest`, `check` |
| Using keys | `run`, `gate`, `pass`, `pg`, `mcp wrap`, `api import`, `relay`, `connect github`, `put` |
| Logins | `store status`, `import`, `rule NAME login`, `fill`, `browser install`, `bw` |
| SSH | `ssh-agent`, `ssh-ca new`, `ssh-cert` |
| Vault | `unlock`, `lock`, `hours`, `backup`, `restore`, `export-bitwarden`, `team`, `mark` |
| Safety nets | `scan`, `scrub`, `honeytoken`, `audit verify`, `agents connect`, `doctor agents` |
| The app | `app`, `snapshot`, `uninstall`, `help` |

The [user guide](docs/GUIDE.md) walks through each way an agent uses a key. [docs/AGENTS.md](docs/AGENTS.md) covers
each agent and MCP client, [Troubleshooting](docs/TROUBLESHOOTING.md) and the [FAQ](docs/FAQ.md) the rest. Every
security-relevant change is in the [changelog](CHANGELOG.md).

## Stand-in

The mark is **Stand-in**: two brackets holding a sealed bar, the placeholder an agent sees where a key would be. It is
also the name of the protocol Hushporter's gate is moving to, a small, testable rulebook for using static keys at a
swap point: placeholders, bound hosts, approvals and refusals an agent can read. Since 0.4.54 the gate refuses with
Stand-in codes (an `STI-Refusal` header and an RFC 9457 problem body) and never sends `STI-*` headers upstream.
Conformance work is in [docs/STANDIN-CONFORMANCE-STEP1.md](docs/STANDIN-CONFORMANCE-STEP1.md); brand files and rules
are in [brand/](brand/README.md).

## Security model

| Claim | How it holds |
| --- | --- |
| A fake asker gets no panel | The helper reads the kernel's real executable path (`proc_pidpath`), not `ps` names, so a shell renamed to `sudo` is refused |
| Only this build reads the vault | Keychain access is bound to the signed binary; a copy with one changed byte reads nothing |
| A swapped program loses its key | Each rule pins the program's content; a different file at the same path asks again with Touch ID |
| Shells never get a key | Shells, interpreters and launchers (`sh`, `python`, `node`, `env`, `xargs` and more) are refused; `git`, `gh`, `aws`, `psql`, `mysql` and `sqlite3` get a key only for the subcommands their rule lists |
| Rules change only with you | Policy lives in the keychain. Widening a rule needs Touch ID; narrowing does not |
| A printed key never reaches Claude | Output is scrubbed before Claude reads it: a planted random key printed by `printenv` came back as `[secret NAME]`, and a search of every transcript and log found zero copies |
| No injected code | Hardened runtime, root-owned install; the mod and the browser extension load from the root-owned copy |
| Updates keep the vault | `install.sh` hands items from the installed build to the new one, after Touch ID, before replacing it |

Limits, stated plainly: a script running as you can delete vault items, not read them. A key given to a program sits
in that program's environment while it runs; use `--stdin` where the program supports it. If macOS ever asks whether
an app other than Hushporter may use a "hushporter" keychain item, click Deny. The full analysis is in
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and [ARCHITECTURE.md](ARCHITECTURE.md).

Nothing phones home: no telemetry, analytics or update pings. Report a vulnerability as [SECURITY.md](SECURITY.md)
says, never in a public issue.

## Uninstall

```zsh
hushporter agents connect --undo      # take Hushporter out of every agent's MCP config
hushporter uninstall --dry-run        # list what would be removed
hushporter uninstall                  # remove it, after one Touch ID panel; your keys stay in the keychain
```

`hushporter uninstall --delete-vault` deletes the keys too. Back them up first with `hushporter backup FILE`.

## Development

```zsh
swift build -c release --package-path native
swift test --package-path native
claude plugin test .
scripts/local-ci                      # the release gate: every test suite, the leak checks and gitleaks
```

GitHub Actions is off for now, so `scripts/local-ci` is the CI. It writes a log to `~/.cache/hushporter-repo/` and
ends in `LOCAL CI PASS` or `LOCAL CI FAIL`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the rules every change follows.

Where Hushporter is going and how it is kept safe: [ROADMAP.md](ROADMAP.md), [STRATEGY.md](STRATEGY.md),
[MAINTENANCE.md](MAINTENANCE.md).

## Licence

Hushporter is licensed under the Functional Source License ([LICENSE](LICENSE), `FSL-1.1-ALv2`): free to use, modify, and self-host (including commercially at work), with each release converting to Apache-2.0 after two years. Protocol files under `protocol/` remain Apache-2.0.
See [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies, including zxcvbn (MIT).
