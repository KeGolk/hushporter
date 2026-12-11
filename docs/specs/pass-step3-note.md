# Pass step 3: the full pass (design note, for review before code)

Builds on `pass-design.md` (approved) and the pictures in `samples-ui-audit` `pass/full-*` (96c5e6a). This note
states only the choices the design leaves open and the security edges found while reading the code. Nothing here is
built yet.

## 0. Precondition: reserved names (fix first, own commit)

`KeyName.isValid` accepts a leading `_`, and the vault's own items are keychain accounts in the same service:
`_session` (the unlock window), `_pass` (the crash mark), and the step 3 journal and tombstones below. Today
`add _session --stdin`, `forget _session` and `rule _pass ...` are reachable behind one Touch ID panel (read
from the code: `Keychain.service` is `hushporter` for keys and for `_session`; not run against a real vault). In a full
pass that panel goes away, so an agent could write its own unlock window or pass mark. Fix: `add`, `forget`, `rule`,
`import` and every covered path refuse any name that starts with `_` (exit 64), with a fails-first test per command.
This is worth doing now even without step 3 (F sweep).

## 1. Switching full passes on

- Preferences "Allow full passes" (picture `full-pref-off`). On takes Touch ID, through `Auth.begin` in the panel (never
  a blocking wait). Off takes nothing.
- Stored as the keychain item `_passprefs` (`{"full":true}`, not backed up), written only by the app's Preferences
  action. No CLI command, file, default or env var turns it on (lesson 18). Read by the holder when a full pass is
  asked for. Absent or unreadable: off.

## 2. Asking and the tree it binds to

- `hushporter pass full [15m|30m|1h]` (default 1 h). The holder refuses without a panel when full passes are off, when
  a pass already runs, within 60 s after a Deny or timeout from the same chain, or when the root below cannot be found.
- The root is the agent: walking up from the asking `hushporter`'s parent (kernel view, `Proc.ancestors` of the peer pid
  from `LOCAL_PEERTOKEN`, never anything the request says), skip shells and `env` (sh, bash, zsh, dash, ksh, tcsh, csh,
  fish, `/usr/bin/env`, `/usr/bin/login`, by real path). The first other process is the root. Its identity is the
  (pid, start time) pair (`Proc.startTime`), so a reused pid never matches.
- Refused as too wide when that first process is a terminal, a multiplexer or the system: Terminal, iTerm2, Ghostty,
  WezTerm, kitty, Alacritty, Warp, tmux, screen, sshd, launchd or loginwindow (pid 1 or a GUI terminal bundle). A
  person typing `hushporter pass full` in a terminal gets: "a full pass is for an agent; ask from the agent".
- The panel (picture `full-start`) shows the whole chain and the root's pid. It is the existing start panel's host,
  resting-finger Touch ID, 15 min, 30 min or 1 hour.

## 3. What it covers, and for whom

- Covered only when the asking `hushporter`'s kernel ancestor chain holds the root (same pid and start time). Anything
  else gets the normal panel. Checked per request, never cached.
- Everything a use pass covers, for the whole span (at most 1 h, so writes are covered throughout): reads, writes and
  the SSH sign card, 500 requests and 50 writes. Gate cards are covered only for a broker whose chain holds the root,
  and keep the step 2 binding to the first broker and consumer.
- Vault changes, at most 20, counting only the changes the pass answered (as in step 2). When they are spent, panels
  return and the pass runs on.
- Always asks, as today: show, copy, export, backup, restore, kit; new program trust, grants, relay; lock hours,
  updates, backups; install and vault move; anything on an always-ask key; `rule gate ...` (the approval hook could
  redirect every card); starting or extending a pass.

## 4. Which rule changes widen an existing key

"Existing" means the key was in the policy when the pass started. A pure function `FullPass.classify(args, before:
KeyRule?, existing: Bool) -> covered | widen(panel) | asks`, table-tested. On a key added during the pass every
change is covered except the "always asks" column.

| Rule | Existing key | Key added in the pass |
| --- | --- | --- |
| `ask`, `automatic`, `approve on/off`, `unbind`, `pg-temp-role`, `placeholder-prefix` | covered | covered |
| `scope rate`, `hours`, `quota` | covered | covered |
| `scope methods`, `paths` | covered if a subset of today's (any non-empty set narrows "any"); else widen | covered |
| `hosts` | covered if a non-empty subset of today's; else widen (panel `full-widen`, naming the new hosts). An empty list means any host, so it widens | covered |
| `env-allow`, `subcommands` | covered if narrower; else widen | covered |
| `expires` | earlier: covered; later or never: widen | covered |
| `header`, `query`, `format`, `add-header`, `env`, `base-env`, `body-handles pass`, `sign`, `mint`, `postgres` | widen | covered, unless a template names `{key:OTHER}` |
| `bitwarden`, `item`, `login`, any template with `{key:OTHER}` | asks | asks |
| `always-ask`, `rule gate ...` | asks (always-ask is refused while a pass runs) | asks |

The last two rows matter: `bitwarden`, `item` and `{key:OTHER}` pull a value that already exists in the vault into a
key the agent controls, and `login` sends one to a site. That is exfiltration of a stored secret, so a new key is no
excuse.

Value changes: `add NAME --from-file` and `--stdin` (new or replacing) and `import` are covered. Typing a value still
shows the entry panel. `forget` is covered. Replacing or forgetting an always-ask key asks.

## 5. Journal, sealed tombstones, summary and Undo

- The holder (app) writes, not the asking command. On a covered change it reserves a sequence number, reads the
  key's rule and value as they are now, writes the value to `_pass.t.<id>.<seq>` and appends `{seq, kind, key, rule
  before, value tombstone or none, existed}` to `_pass.journal`, then answers covered. The command makes the change and
  reports done. Both items are not backed up and are refused by every command (section 0).
- The summary (picture `full-end`) lists every change the tree made during the pass, including the ones a person
  approved in a widen panel, plus the request and write counts. It shows when the pass ends. If it ended on lock or
  sleep, it shows after the next unlock. The menu keeps "Full pass summary" until it is closed. If the app died, the
  journal survives and the summary shows at the next start ("the app stopped").
- Done deletes the journal and the tombstones. Undo takes one Touch ID and restores each touched key to its state
  before the pass's first change to it: rule, value, or absent. Undo cannot recall a sent request; the help says so.
- Done is the main button, Undo quieter (`pass-design.md`; one of Ivan's three changes to the pictures). Undo checks
  each journal entry's and tombstone's pass id before it restores anything.

## 6. Endings

The step 1 and 2 endings, plus: the root process exits (ExitWatch on the root pid with a start time check), and a
new build installed (already covered: an app restart ends any pass). Spending the 20 changes does not end the pass.

## 7. Stand-in

Gate cards answered by a full pass carry its pass id, exactly as a use pass (8.2 holds: policy only, always-ask out,
never remembered). The vault changes are outside the protocol. My SPEC 8.2 text says a wider mode "MUST NOT call it a
pass", which contradicts the approved name "full pass". Proposed wording for the protocol side: "Vault changes without
a card are outside this protocol; an implementation that offers them MUST label them as outside Stand-in."

## 7a. Review additions (coordinator, 2026-12-09)

- Program trust stays behind its panel in every form. Any flag or rule that binds a program to a key, and any gate
  start or `run` that hands a key added in the pass to a program, shows the usual panel: a new key has no programs.
- `import` counts each key it adds or replaces against the 20. A big import stops at the budget; the rest ask.
- Switching "Allow full passes" off ends a running full pass at once, with the summary.
- Journal and tombstone names (`_pass.journal`, `_pass.t.*`) are covered by the reserved-name refusal (PR 86).

## 8. Tests, each failing first

1. Reserved names refused by `add`, `forget`, `rule`, `import` (section 0).
2. `_passprefs` absent or false: `pass full` refused without a panel; a planted file or env var is ignored.
3. Root: shells skipped, too-wide roots refused, a reused pid with another start time does not match.
4. Coverage: the asking tree is covered; a sibling process, another agent and a process whose chain lacks the root
   get the panel.
5. `classify` table: every row above, existing and new; `{key:OTHER}` in each template rule.
6. Budget: the 21st change shows its panel and the pass keeps running.
7. Journal: replace, forget and rule change each write their tombstone or before-rule before the change. Undo restores
   a three-change sequence on one key to its first state. Done removes every `_pass.t.*` item.
8. Endings: root exit ends the pass; the summary shows after the next unlock; the journal survives a kill.
9. Audit lines carry the pass id; the planted-value leak check passes with its control (tombstones never print).
10. In a full pass: add NEW, give it hosts, then `run NEW -- curl ...` and a gate start with NEW each show the panel.
11. An import of more keys than the budget left covers up to the budget; the rest ask.
12. Switching full passes off ends a running one and shows the summary.
13. Undo refuses an entry or tombstone carrying another pass id.
