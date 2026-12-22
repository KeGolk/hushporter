# Maintaining Hushporter

Hushporter guards other people's keys. A slow security fix, a silent break after a macOS update, or a release
nobody can reproduce costs more trust than any missing feature. This file is the promise and the procedure.

## Release process

1. **Version.** Semantic versioning on the whole product (binary, mod, proxy, MCP server share one number).
   Patch: fixes only. Minor: new features, no change to vault format or policy meaning. Major: anything that
   changes the vault format, the keychain service, a command's meaning or a default that loosens security.
2. **Gate before tagging** (all must pass on a clean checkout, by execution):
   - `swift test` in `native/`, mod tests, `egress/` and `mcp/` tests.
   - The planted-value leak check (`scripts/leakcheck`): a random value goes through every path (run, proxy, MCP,
     askpass) and is searched for in transcripts, logs, proxy logs and a capture of the agent-side network leg.
     Zero hits, and the positive control must find the value where it is supposed to be.
   - Handover test: install the previous release, store a key, install the candidate, read the key.
   - Tamper test: a copy with one changed byte reads "missing".
3. **Build and sign.** Release builds come from a tag, on a clean macOS runner or the maintainer's Mac with the release
   identity. The macOS programs are signed with the Developer ID and notarized (`macsign notarize`). Check each one
   with `spctl -a -t install`, which fetches the ticket from Apple. `codesign --test-requirement="=notarized"` reads
   only this Mac's ticket cache, so it says no until Gatekeeper has looked that program up once. The local-identity
   install (`install.sh`) stays the recommended path for Keychain and Touch ID trust.
4. **Publish.** GitHub release with SHA-256 of every artifact, a signed tag, and release notes that name every
   security-relevant change in plain words ("the broker now strips HTTPS_PROXY before starting a program").
5. **Mod release.** Bump the plugin version, then `claude plugin update`; the desktop app runs the cached copy
   until the version changes. When a release fixes a security bug in the helper, raise `MIN_SAFE_HELPER` in
   `hooks/register.tsx` to it (M16): the mod then refuses an older helper's commands and says to update.
6. **Cadence.** No calendar. Release when a fix or feature is ready; security fixes go out on their own.

## Security response and disclosure

- **Report** as `SECURITY.md` says (a private GitHub security advisory). It is the source of truth for how to
  report, the response promise and which releases get fixes; the targets below are the internal goals behind it.
- **Service levels:**

| Step | Target |
| --- | --- |
| First answer to the reporter | within 7 days (`SECURITY.md`); aim for 72 hours |
| Triage and severity (CVSS 4.0) | 7 days |
| Fix released, critical or high (value disclosure, approval bypass) | 14 days |
| Fix released, medium or low | 60 days |
| Public advisory and CVE (GitHub Security Advisory) | with the fix, or 90 days after the report, whichever is first |

- **Scope in:** any path where a stored value, or a usable placeholder, reaches the agent, a transcript, a log,
  disk, the network outside its bound host, or another user; approval bypass; askpass spoofing; policy edits
  without Touch ID.
- **Scope out:** a user who types a secret into chat; malware already running as root; physical access to an
  unlocked Mac.
- Reporters are credited in the advisory unless they ask not to be. No bounty money until there is a sponsor
  budget for it; say so up front.
- **Kill switch.** A security release can raise the minimum version the mod accepts, so the mod refuses to point
  agents at a known-bad binary and tells the user how to update.

## Dependency and CVE watch

| Dependency | Why it matters | Watch |
| --- | --- | --- |
| Swift toolchain, Security.framework, LocalAuthentication | Vault, Touch ID | Apple security releases (support.apple.com/100100), Xcode release notes |
| Third-party Swift packages | None today; adding one needs a written reason in the PR | n/a |
| Mod runtime (Claude Code plugin API, TypeScript) | Env injection, guards, panes | Claude Code changelog on every update |
| Bitwarden CLI | Source of items | bitwarden/clients releases and advisories |
| Datasets (2fa.directory, justdeleteme, Apple password-manager-resources, zxcvbn) | Health reports | Pinned by hash; weekly refresh refuses a file whose schema changed |
| HIBP range API | Exposed-password check | Status page; the check fails closed and says so |

GitHub Dependabot alerts and secret scanning stay on. Every dependency is pinned by version and hash.

## Compatibility policy

- **macOS:** builds for macOS 15 or later: `platforms` in `native/`, `egress/` and `mcp/` Package.swift, the lowest
  the code compiles for (checked 2026-10-29 by building at lower targets: at 14 the gate's `kSecImportToMemoryOnly`
  fails, at 12 the panels' Observation does). Supported: the current major and the one before (today 27 and 26).
  Tested by execution on 27 only (this Mac and the xcode-27 CI runner); 26 and 15 are not tested yet. Each June beta: run the full gate
  on the beta within two weeks of WWDC, file issues for anything Apple changed (keychain ACLs, Touch ID embedded
  UI, `proc_pidpath`), and ship a fix before the September release.
- **Claude Code:** the mod declares the minimum version it was tested on. Every Claude Code release is smoke-tested
  by a scheduled job (env reaches Bash, guards fire, `/vault` pane draws); a failure opens an issue the same day.
  Codex, Cursor and other MCP clients are supported through the MCP server and the proxy; each has a one-page
  setup doc and a smoke test.
- **Vault format:** never changes in a minor release. A major release ships a migration that runs through
  `handover`, plus a tested way back for one version.
- **Deprecations:** announced one minor release ahead, with the replacement working in that release.

## Test strategy

| Layer | What | Where |
| --- | --- | --- |
| Unit | Policy, scrub forms, asker check, health math, placeholder parsing, swap rules | `swift test`, `egress/`, `mcp/` |
| Integration | Real keychain item, real broker, real proxy to a local TLS test server | gate script, needs one Touch ID |
| Adversarial | Planted value plus every channel in THREAT-MODEL.md (env, `ps`, encodings, proxy-env steering, body reflection, wrong host) | `scripts/leakcheck` |
| Positive controls | Every negative test proves it can fail: the planted value is found where it should be | same |
| Manual before release | Panels in light and dark, Touch ID, menu bar app | checklist in the release issue |

A test that has never failed is not trusted until its positive control has been seen failing.

## Bus factor

Today one maintainer (the maintainer) and one signing identity. To reduce the risk:
- Release steps live in this file and in scripts, not in anyone's head; a second person can cut a release from
  a clean Mac by following it.
- The signing identity and its backup live in the maintainer's password manager; a second maintainer gets
  release rights before the project goes public.
- Users never depend on our servers: everything runs on their Mac or their own relay. If the project stops, the
  installed version keeps working and `export` gets their keys out.

## Sustainability

- Free for every person and company to use, forever, including the proxy and MCP server. Fair source under
  FSL-1.1-ALv2: competing commercial products are not allowed, and each release becomes Apache-2.0 two years after it
  is published (Ivan, 2026-12-09). The Stand-in protocol stays Apache-2.0.
- Ideas for income, none built yet: GitHub Sponsors; a paid team relay (hosted placeholder swap with audit log and
  phone approvals for teams whose agents run in the cloud); paid support for companies; a signed, notarized build
  and Homebrew cask as the convenient path while the source stays free.
- No feature that protects a single user's keys is ever paywalled.

## Privacy

- No telemetry. Nothing phones home; no analytics, crash reporting or update pings by default.
- Network calls Hushporter makes, all listed in the README and all off unless the feature is used: HIBP range
  API (5-character hash prefix only), dataset refresh (static files), Bitwarden sync (Bitwarden's servers), the
  proxy's own forwarding to the hosts you bound.
- Audit logs hold key names, programs, hosts and times, never values, and stay on the Mac.
- An opt-in update check, if ever added, sends nothing but the request itself.

## Lessons from the 2026-10-28 hardening review

Each rule below came from a real finding in that review (ROADMAP Status, H1 to H5, M1 to M6, G1 to G6, L1 to L9).
Hold new code to them.

1. **Every privileged path checks who is on the other end.** A certificate, a socket name or a port is not an
   identity. The handover accepted any binary the local identity signed, and that identity signs silently, so it
   asks with Touch ID first (H1). The login fill's native host ran for whoever started it, so it now runs only as
   Chrome's child, and `fill` checks who holds the socket (H2). The gate's inner TLS port served any local process
   until it checked that the client end was its own (M2).
2. **No secret or token in argv, for the programs we start too.** `ps` shows every process's command line to every
   user. The approval link went to the notify command as an argument, and a POST to it approves (H3). Links, tokens
   and keys go on stdin or in a 0600 file. That holds for the test harness as well, which now hands curl its URL
   on stdin.
3. **Scopes match at boundaries, not by prefix or suffix.** `/user` allowed `/users/x` (G3). A DPoP proof for
   `/user` passed for `/api.evil.test/user` (L1). A remembered approval dropped the query, so `?id=1` approved
   `?id=2` (G2). Compare whole segments, whole paths and whole queries.
4. **Host checks fail closed on anything unparseable.** curl read `evil.example`, `HTTPS://`, `--url`, `-x`, `-K`,
   globs and user info differently from our check, so the key went past its host list (H4). Parse a tool's real
   grammar, and ask on anything it cannot read for sure. Treat a method override anywhere in a request as a write
   (G1). After building the outgoing URL, check it still has the checked host and path (G4).
5. **Anything an agent can write is never trusted code or config.** That covers the repo folder, `/opt/homebrew`,
   rc files, `~/.curlrc`, the state folder and the environment the agent passes. bw (a Node script in Homebrew)
   got the caller's NODE_OPTIONS and the Bitwarden master password (H5). curl read the caller's .curlrc (H4). The
   decoy list lived in a writable file (L2). The extension loaded from the repo (H2). Pin what runs by content.
   Start it suspended and check the kernel's cdhash before it runs (M5). Give it a bare environment, and keep
   state in the keychain.
6. **Values are checked, never trusted, when they come from a file.** A backup's header is not authenticated, and
   its rounds crashed the decoder (L9). Bound every number before it reaches a C API.
7. **A scrub cut can leak.** A streaming check must judge the text at the cut, not at the buffer's end (M1). Shapes
   need no vault, so a locked vault still scrubs them (M6). Every encoding a template or serialiser uses (HTML
   entities, \uXXXX, UTF-16) is a form to scrub (G6). An exact-match scrubber also confirms guesses, so a short
   value gets a warning when it is added (L5).
8. **Build with the CI runner's Xcode.** Code that built on this Mac's Swift 6.4 failed on the runner's Swift 6.0
   (an ambiguous `+`, an expression too slow to type-check). CI now runs on the same Xcode as the Mac (xcode-27,
   Xcode 27.1). Check new code with `-warn-long-expression-type-checking=200`.
9. **A test proves something only after it has failed on the old code.** Every fix in the review first got a test
   or check that failed or crashed without it. A positive control shows the check can see what it looks for. When
   a count does not fit (a ps check once counted 2), the harness is a suspect too: rerun it 20 times with the
   harness out of the way before trusting either answer.
10. **Measure before and after with the same script.** `scripts/bench/run`, on the same machine. One speedup was
    only real once the matcher scanned each byte once and skipped regexes whose literal was absent. Another
    (sharing one URLSession) needed a queue per response to stay parallel.
