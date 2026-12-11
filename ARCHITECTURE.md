# askpass: vault, broker and password dialogs for Claude Code (plan, 2026-10-24)

Goal: Claude can run anything that needs a password or key, in the desktop Code tab, after one Touch ID per
session. No secret ever reaches the model, the transcript, a log, a command line or a plaintext file.

## Approval and storage in 0.5.0-rc.5

The menu bar app holds the active pass in memory. A caller asks the app for a decision each time. The use pass
binds held requests to the first gate session and consumer it covers. Lock, sleep, expiry, closing that gate
or a third refusal ends it. A card for a key marked always ask requires a fresh answer.

A full pass additionally binds vault changes to the requesting agent’s process tree by PID and process start time.
The app journals covered changes before they take effect, sealing replaced values for Undo. Expanding the scope
of an existing key still shows an approval panel. User key names begin with an ASCII letter. Leading underscores
belong to internal vault records. See [agent commands and limits](docs/AGENTS.md#asking-for-a-pass).

## Confirmed facts this plan rests on (all checked 2026-10-24)

| Fact | How checked |
| --- | --- |
| Desktop sessions start with `isInteractive=false`, `surface=null` (why cc-askpass is off) | live probe mod |
| A mod's `$.env.set` reaches the Bash tool | live probe: variable seen in Bash |
| A native macOS dialog opens from the desktop Bash tool | osascript dialog, gave up after 3 s |
| sudo 1.9.17 uses an askpass helper only with `DISPLAY` set or `-A`; cancel fails cleanly | helper that cancels |
| Touch ID is usable from an unsigned Swift command-line tool (`biometryType` = Touch ID) | compiled probe |
| Keychain item with no trusted apps cannot be read silently; default item can (rc 0, 0 s) | dummy items |
| `ps` program names can be faked; the kernel's real path (`proc_pidpath`) cannot | spoof test |
| Apple Passwords has no CLI, no AppleScript, no URL into Security view | Info.plist, `--help` |
| Bitwarden: open source, free plan has unlimited devices and passkeys; vault health reports are Premium ($19.80/yr); Cure53 and ETH Zurich audits in 2025 | bitwarden.com pricing and audit pages |
| Bitwarden CLI unlocks with the master password only (no Touch ID); session lasts until `bw lock` | bitwarden.com/help/cli |
| Bitwarden MCP server lets an agent read passwords, no per-use approval found | press coverage, July 2025 |
| Touch ID for sudo (`pam_tid`) is not enabled here; no-terminal behaviour unproven | `/etc/pam.d`, research |

## The pieces

```
Claude (names only)
  |
  |  sudo / ssh / git          with-secret NAME -- program      /vault pane
  v                            v                                 v
askpass-helper  <-------->  askpass-vault (one signed Swift binary, three roles)
  dialog / Touch ID            broker: checks unlock + policy, reads keychain, starts the program
  |                            |
  v                            v
sudo, ssh, git              the program (gets the key in its env or stdin; output scrubbed)

Website logins: Bitwarden app + browser extension (you tap); Claude works in the signed-in browser.
```

1. **`askpass-vault`**, one native Swift binary, ad-hoc signed, installed root-owned in
   `/usr/local/libexec/askpass/` (only sudo can change it). Roles by first argument:
   - `askpass` (SUDO_ASKPASS / SSH_ASKPASS): a native panel with a secure text field. Shows what asked (kernel
     path of the asker, refused unless it is `/usr/bin/sudo`, `/usr/bin/ssh`, `/usr/bin/ssh-add` or Apple's git),
     the root command sudo will run, and the command Claude ran. The answer goes to the asker's pipe only.
   - `run NAME... -- program`: the broker. Unlocked and allowed: reads the keys from the keychain and starts the
     program with them. Otherwise: one panel (Touch ID button, or "Allow once" / "Always for this program").
   - `store`, `list`, `forget`, `status --json`, `lock`: vault management. The full pass described above can cover
     an eligible change after its start approval.
2. **Vault storage**: one keychain item per key, service `askpass-vault`, trusted app = this binary only. A
   changed binary is no longer trusted, so a tampered copy cannot read anything. Policy (which key may go to
   which program) lives in the keychain too, so a script cannot edit it.
3. **Unlock window**: the first use after a lock asks for Touch ID (fallback: Mac password in the same panel).
   The "unlocked until" state is one keychain item (`_session`, never key values) that each Hushporter process
   reads for itself; whichever reads it first after a screen lock or a sleep deletes it, and the menu bar app also
   deletes it on lock and sleep. The window lasts until then or its end (default 8 h). No separate agent process
   holds it. A pass (docs/specs/pass-design.md) lives in the menu bar app's memory only.
4. **Policy per key**: `ask every time`, or `automatic for <program>` after one "Always" tap. Refused bindings:
   shells and interpreters (`sh`, `bash`, `zsh`, `python`, `node -e`, `perl`, `osascript`, `env`, `xargs`), because
   they can run code that leaks the key. `curl` bindings carry a host list (`api.cloudflare.com`).
   Each binding also pins the program's content (0.4, M7): the cdhash of a program validly signed with a real
   identity, else the SHA-256 of the file (ad-hoc Homebrew bottles, scripts, a signature that no longer verifies).
   A different file at the same path loses the automatic hand-out; the approval panel names what changed and
   "Always" re-pins. Bindings made before 0.4 take their pin on the next allowed run. A script's pin covers its own
   bytes, not the modules it loads.
4b. **`hushporter gate [--port N] [--relay] NAME...`** (0.4, SPEC-2): starts the installed, root-owned
   `hushporter-gate` (signed by the same certificate, identifier `hushporter-gate`) after the same unlock and
   approval as `run`, and writes one JSON grant per key to its stdin. Hosts, header, format, env names and scopes come
   from the Touch ID policy (`rule NAME hosts|header|format|env|base-env|scope`); a key with no hosts is refused. No
   value reaches the gate's argv or env, and its output is scrubbed. `--relay` listens on 0.0.0.0 with a token held in
   the vault as `HUSHPORTER_RELAY_TOKEN`, passed in a 0600 file that is deleted once the gate prints.
   Receipts (0.4.60, Stand-in 9): the gate writes one value-free line per decision to `receipts.jsonl` in its state
   folder, chained by HMAC under a receipt key from the vault (`_receipts`), before any request leaves. The broker
   sends the key and the head it kept (`_receipts_head`) on the gate's stdin; the gate hands each new head back on a
   framed stdout line, which the broker stores and never shows. A log that does not match its head stops the start.
5. **Output scrub**: the program's stdout and stderr pass through the broker; each key and its base64, URL and
   hex forms become `[secret NAME]`.
6. **The `askpass` mod** (`hooks/register.ts`): sets `SUDO_ASKPASS`, `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force`,
   `DISPLAY` (only when unset); adds a short system-prompt note (use `with-secret`, never ask for secrets in
   chat); denies commands that would leak stored credentials (`git credential fill`, direct `security` reads of the
   vault, `cat ~/.secrets/*` after migration); `/askpass on|off|status|lock`; draws the `/vault` pane.
7. **`/vault` pane** (premium, follows LOOK.md): lock state and time left, key names with policy and last use,
   audit log (key, program, time, allowed or refused; never values), health (unused keys, keys older than 180 days,
   plaintext leftovers in `~/.secrets`), breach list for the 4 emails, change-password checklist with each site's
   `/.well-known/change-password` link. Lock and Forget buttons; adding a key opens the native panel, never a pane
   field.
8. **Bitwarden CLI with Touch ID** (no change to Bitwarden's code): the Bitwarden master password is one vault
   item. On unlock, `askpass-vault` runs `bw unlock --passwordenv` with the password in that one child's env
   only, keeps the session key in the unlock agent's memory, and serves `bw get` through the broker like any key.
   The session ends with the window (`bw lock`). Rejected: forking `bw` (GPL TypeScript, rebase on every
   release); upstream PR bitwarden/clients#18273 (biometric CLI unlock) closed unmerged; jeanregisser/bitwarden-cli-bio
   (MIT, desktop-app IPC, last push 2026-02-11, App Store desktop build required): kept as a fallback only.
9. **Website logins**: Bitwarden free (app + browser extension) or Apple Passwords. Origin-bound autofill stays
   theirs. Claude never fills, submits or reads website passwords, and never screenshots a password screen.

## Threats and what blocks each

| Threat | Block |
| --- | --- |
| Claude or a script asks the vault to print a key | No command prints values; scrub catches the program printing it |
| Key sent to an unexpected place | Per-program binding, curl host list, interpreters refused, panel shows the full command |
| Bound program replaced in place (`/opt/homebrew/bin/gh` rewritten) | Content pin per binding; a change asks again with Touch ID |
| Agent picks the hosts a gate grant may reach | Grants are built from the policy; `gate` takes names only |
| Fake "sudo" prompt to phish your password | Kernel path check; anything but real sudo, ssh or git is refused |
| Tampered helper logs passwords | Root-owned install; keychain stops trusting a changed binary |
| Policy edited to allow more | Policy lives in the keychain, writes need Touch ID |
| Stored git token printed via `git credential fill` | Mod denies the command |
| Key read from env with `ps` while a program runs | `--stdin` mode for tools that accept it; short runs; documented |
| Unlock left open | Ends on lock, sleep or window end; `/askpass lock` |
| Computer use clicks an approval | Every unlock needs Touch ID or the Mac password, which Claude cannot give |

## Build order (each step proven before the next)

| Step | Proof |
| --- | --- |
| 1. Swift binary: askpass role, native panel, kernel-path check | sudo test passes in a new desktop session; fake asker refused |
| 2. Mod: env, prompt note, guards, toggle; repo + marketplace + cache | `claude plugin test`, `validate`, cache diff empty |
| 3. Touch ID for sudo (`sudo_local`, your one line) and timestamp window (your choice) | `sudo -k; sudo true` with Touch ID only |
| 4. Vault + broker + unlock window + policy + scrub | planted fake key never in transcript JSONL or logs; tampered binary refused |
| 5. Migrate `~/.secrets` into the vault (values never shown) | each key works through `with-secret`; you decide on deleting the files |
| 6. `/vault` pane | screenshot to you before calling it done |
| 7. Bitwarden install and import (your clicks), breach list, change-password checklist | items in the pane, links open |
| 8. Final: all tests, leak checks, install hash vs repo, commit own paths | command output in the report |

## Yours

- Install step: one `sudo` command to put the binary root-owned (step 1), one line in `sudo_local` (step 3).
- Bitwarden account and the import clicks (step 7); HIBP sign-in per email.
- Touch ID taps when the tests ask.
