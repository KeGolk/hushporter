# Contributing

Thank you for helping. Hushporter guards passwords and keys, so every change is held to a few strict rules, and every
claim in a pull request is proven by running something.

Found a security problem? Do not open an issue: follow [SECURITY.md](SECURITY.md).

## Before you start

- For anything larger than a small fix, open an issue first and say what you want to change and why.
- Read [ARCHITECTURE.md](ARCHITECTURE.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and the hardening lessons in
  [MAINTENANCE.md](MAINTENANCE.md#lessons-from-the-2026-10-28-hardening-review). New code is reviewed against them.

## Set up

You need a Mac with Touch ID, Xcode 27.1 (Xcode 16 does not build this code), Claude Code and gitleaks. The local CI
also uses Postgres 17 and Playwright, all free; the checks that need those two skip without them:

```zsh
brew install gitleaks postgresql@17
mkdir -p ~/.cache/hushporter-repo/playwright && cd ~/.cache/hushporter-repo/playwright
npm install playwright && npx playwright install chromium
```

## Build and test

```zsh
swift build --package-path native
swift test --package-path native
swift test --package-path egress
swift test --package-path mcp
claude plugin test .
```

`./install.sh` installs a signed build on your own Mac, after one administrator prompt. Test panels and Touch ID
there; no CI can. Never rebuild `native/.build` while it holds vault items that are not installed yet: install first.

## Local CI

GitHub Actions is off for now, so the release gate runs on a Mac:

```zsh
scripts/local-ci
```

It runs every test suite, the planted-value leak checks (`leakcheck`, `importcheck`, `memcheck`), the end-to-end
checks for ssh, Postgres, SSH certificates, spawning, help and login fill, and gitleaks over the full history. It needs
no vault item and no Touch ID. It writes `~/.cache/hushporter-repo/local-ci-YYYYMMDD-HHMM.log` and ends in
`LOCAL CI PASS` or `LOCAL CI FAIL`.

Run it from a clean worktree at your commit and paste its summary lines into the pull request. A new version ships
only with a passing log, recorded in the ROADMAP Status table.

## Rules

1. **Never put a real secret anywhere.** Not in code, tests, fixtures, screenshots, issues, logs or commit messages.
   Test values are obviously fake (`fixture-value-not-a-key`), or random values planted by a check.
2. **No value ever leaves through output.** No command prints a stored value. A value never goes in argv, an
   environment you did not mean, a log or a plain file; tokens and links go on stdin or in a 0600 file.
3. **Prove it by execution.** A security change comes with a test that failed on the old code, plus a positive
   control showing the test can see what it looks for. A change to how values are handled reruns the planted-value
   leak check.
4. **Touch ID only inside Hushporter's panels**, through LocalAuthenticationEmbeddedUI, started asynchronously. Never a
   blocking wait in a button action.
5. **Nothing an agent can write is trusted.** The repository, `/opt/homebrew`, rc files, the state folder and the
   environment are not config. Pin by content and keep state in the keychain.
6. **Show visible changes first.** Panels, the window and the menu bar need a sample (`hushporter snapshot DIR`, light
   and dark) before the rest is built.
7. **No new dependencies without a written reason.** There are no third-party Swift packages today.
8. **Mod code** (`hooks/register.tsx`) uses no `process` and no `Buffer`, and a guard never throws: a thrown exception
   makes the engine skip the whole hook.
9. **No personal data**: no home paths, emails, account names or certificate hashes. Use `/Users/someone/...`.
10. **Small pull requests**, one change each, saying what you tested and how.

## Style

Swift and TypeScript follow the surrounding code. Text people read, in panels, errors and docs, is plain sentences:
say what happened and what to do next. No em dashes and no arrows.

## Releasing the mod

Bump the version in `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` together with the helper's,
install with `./install.sh`, then run `claude plugin marketplace update hushporter` and
`claude plugin update hushporter@hushporter`. Diff the installed cache against the repository and test in a new
session before calling it done.

## Licence

Hushporter is under [FSL-1.1-ALv2](LICENSE); the Stand-in protocol in `protocol/` is Apache-2.0 and takes changes
in its own repository. Hushporter needs a contributor licence agreement before it can accept code from outside the
project; until it has one, please open an issue instead of a pull request. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
