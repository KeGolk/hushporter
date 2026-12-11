# Pass: one approval for a while (design, approved)

Source: the Claude Doc "Hushporter: one approval for a while (design)" (2026-12-08, hardening thread). Ivan's
decisions: scope includes vault changes, as a separate full pass (card, 2026-12-09 00:00 UTC); widening an existing
key still asks in a full pass (card, 00:07 UTC); pictures approved with three changes (00:10 UTC). Pictures: project
files `review/samples/pass/` (branch `samples-ui-audit` 96c5e6a, source `pass-sample` ee407e4). Build for the release
after 0.5.0-rc.4. Every diff gets a cloud read: this is the approval path.

## The two passes

| Pass | Covers | Limits |
| --- | --- | --- |
| Use pass | Key hand-over to programs already trusted, gate start, approval cards for reads; cards for writes and the SSH sign card when "also writes" is ticked on that pass | 15 min, 1 h (default) or 4 h; writes covered for the first hour at most; 500 requests and 50 writes |
| Full pass | Everything in a use pass, plus add, replace, forget and rule changes with no Touch ID for each | Off until switched on once in Preferences (Touch ID); given to the one program tree that asked, by kernel identity; 1 h at most; 20 vault changes; summary and undo at the end; "Local mode, outside Stand-in" |

Starting either needs one Touch ID in our panel (LocalAuthenticationEmbeddedUI, resting-finger arm as on a card).
An agent may ask (`hushporter pass 1h`, or a full pass request); the panel names the asking program chain and pid,
and the request is audited whether approved or not. The menu bar ("Start a pass") is the other way in.

## What asks today, and with a pass

| Panel | Today | Use pass | Full pass |
| --- | --- | --- | --- |
| Unlock | First key use after lock or sleep | Starting a pass unlocks | Same |
| Key to a program | No "Always", or the file changed | Covered for programs already trusted | A new or changed program still asks |
| Gate start | Each start | Covered | Covered |
| Approval card | Each held request | Reads covered; writes if ticked (first hour) | Same |
| SSH sign card | Each signature, or 10 min per program | Only with "also writes" (a signature can be a git push or a login, so it is not a read; step 2) | Covered |
| Add, replace, forget a key | Every time | Asks | Covered for the asking agent |
| Change a rule | Every time | Asks | Covered, except widening an existing key |
| Widen an existing key (new host, header, site or env binding) | Every time | Asks | **Still asks** (one panel: "Let AGENT send KEY to a new host?") |
| Show, copy, export, backup, restore, kit | Every time | Asks | Asks |
| New program trust, new remote grant, relay start | Every time | Asks | Asks |
| Turning off lock hours, updates or backups | Every time | Asks | Asks |
| Install, update, uninstall, vault move | Every time | Asks | Asks |
| Anything on an "always ask" key (use, rules, value, the mark) | Every time | Asks | Asks |
| Starting, extending or widening a pass; switching full passes on | n/a | Asks; a running pass is never extended | Same |

New keys with their first rules, replaced values, narrower rules, approval on or off, quotas and hours need no panel
in a full pass. Typing a new value still shows the entry panel (a person types it); moving one in from a file does not.

## Limits inside any pass

- Every key rule still applies (hosts, methods, paths, quotas, hours). A use pass never widens anything.
- Budget: 500 requests and 50 writes per use pass by default; 20 vault changes per full pass. When spent, panels return.
- A refused request is still refused; three refusals end the pass.
- Keys marked "always ask" are outside every pass.

## Endings

First of: time, budget, Mac lock, sleep, lid close, user switch, "End pass" (menu bar, `hushporter pass end`,
`hushporter lock`), three refusals, gate or app restart, a new build installed. A notification says when a pass
starts and ends, with the reason.

## Visible while it runs

- Menu bar mark with a badge holding a clock wedge for the time left: a circle for a use pass, a rounded square for a
  full pass. The menu text also says which ("Pass running: 41 min left, reads only, 4 keys" / "Full pass: Claude
  Code, 52 min left. Keys, adds, forgets, rules."), the budget used, and "End pass" first.
- Every request a pass lets through gets its normal receipt and an audit line carrying the pass id.
- The first write to each new host inside a pass shows a quiet notice, not a card.
- A 4 hour use pass with writes: the Touch ID label says "reads for 4 hours, writes for 1 hour"; the "first hour"
  line is neutral, not orange.

## Full pass end summary

Notification first, then a panel on click: "Full pass ended (REASON)", the span of time, every change (added,
changed rule with old and new, forgot, replaced), request and write counts. Forgotten keys and replaced values are
kept sealed until the summary is closed. Buttons: "Done" (main), "Undo" (quieter, one Touch ID: restores rules,
forgotten keys and replaced values as they were before the pass), "Open audit log". Undo cannot call back a request
already sent; the help text says so.

## How it is built safely

- The pass lives only in the menu bar app's memory (no process holds the unlock state: it is the keychain item
  `_session`, read by each process). Other processes ask the app over a socket in the state folder, one decision at a
  time, never cached. Both ends check the other by kernel audit token (`LOCAL_PEERTOKEN`): the peer's code hash must
  equal its own (the same installed build), not merely carry our certificate, because the state folder is
  agent-writable and anything that can use the local signing identity would pass a certificate check. No app, a
  failed check, a timeout or an unreadable answer: not covered, the panel shows.
- When a pass ends for any reason but a lock, the unlock window goes back to the end it had before the pass (or
  locks, if that time has passed). A 4 h pass leaves no 4 h unlock behind.
- Start requests: one start panel at a time; after a Deny or a timeout the same program chain is refused for 60 s,
  audited.
- Never a file, setting or env var
  (lesson 18: nothing an agent can write grants a pass).
- The gate still asks for every held request; the broker answers from the pass. The gate holds no pass.
- A pass ends on lock through the existing broker-only lock channel. No signal starts, ends or extends one (lesson 15).
- The full pass binds to the asking program tree by the kernel's view (audit token / pid chain checked as `run` does),
  never by a name the program gives.
- Panels shown from the run loop (`PanelHost.onMain`), never a main-queue block (lesson 20).
- Starting a pass is lowering protection: always Touch ID, no "never ask" setting (lesson 19).

## Tests, each failing first

1. A planted pass file or variable is ignored.
2. A pass ends on lock, sleep, time, budget, three refusals, restart and "End pass"; the next request shows a card.
3. Writes show a card in a reads-only pass, and after the first hour of a 4 hour pass with writes.
4. An "always ask" key shows a card inside any pass, and its rules and mark change only with Touch ID.
5. Use pass: rule changes, add, forget and show still ask. Full pass: add, replace, forget and rules are covered only
   for the asking tree; another program gets a panel; widening an existing key shows its panel; show still asks.
6. Summary lists every change; Undo restores rules, forgotten keys and replaced values.
7. Audit lines and receipts carry the pass id; the planted-value leak check passes with its control.

## Stand-in

The use pass goes into SPEC 8.2 as a named standing approval (only what policy allows, one gate session and one
consumer, "always ask" keys out, ends on lock, sleep, expiry, budget or three refusals, receipts carry the pass id;
reads up to 4 h, writes 1 h at most). New cases: a pass never covers an "always ask" key; a revoked pass stops the next
request. The full pass is a labelled local mode outside Stand-in conformance (SPEC G10: widening needs the verified
user); its start panel says "Local mode, outside Stand-in."

## Build order

1. Use pass for reads: state, start panel, menu bar and mark, endings, audit and receipt mark.
2. Also writes (first hour), budget, the "always ask" key rule.
3. Full pass: Preferences switch, grant to the asking tree, widening panel, summary with Done and Undo, sealed
   tombstones.
4. The card shortcut ("Start a 1 hour pass for AGENT (reads)"), only ever a use pass, never the default.
5. Help text, `hushporter agents guide`, docs/AGENTS.md, Serbian words.
