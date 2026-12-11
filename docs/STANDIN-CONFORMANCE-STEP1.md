# Stand-in conformance, step 1: GateCore against the suite (2026-10-28)

Suite: `protocol/conformance` from branch `claude/project-thread-rv5hls` at 510def5. IUT: GateCore at 4963aa7
behind the debug-only adapter `egress/Sources/standin-harness` (this branch). Run from `protocol/conformance`:

```bash
node run.mjs -- ../../egress/.build/debug/standin-harness --config '{config}'
```

Quote `{config}`: zsh in the Claude Code Bash tool turns a bare `{config}` into an empty word.

Result: 9 passed, 31 failed, DOES NOT CONFORM. Leak check: receipts and IUT output 12 files, 0 hits; agent views
FOUND (the two scrub gaps below); "positive control found". The adapter's release build refuses to run (exit 64), and
install.sh builds only `hushporter-gate`. egress `swift test` 77 of 77.

Passed: C9s, C9p, C9g, C21, C22, R4, R7, B1, C26.

A probe of all 16 reflected forms for two values (a plain one, one holding `/`, `+` and `=`) showed exactly which
forms leak, because C9 stops at its first failure: `half-unicode` and `half-percent`, for both values. The other 14
are scrubbed. The probe's own positive control is that it found those 4.

## GateCore gaps with no SPEC 12 row (security; fix needs a separate OK)

1. **Mixed escapes leak the value to the agent (C9).** A response that writes every second character as `\uXXXX`
   (`half-unicode`) or `%XX` (`half-percent`) passes the scrubber; the scrub forms cover a value written wholly in one
   escape, not one mixing literal and escaped characters. Fix shape: a decoded view for `\u` and percent escapes, like
   the HTML-entity view in 4963aa7, matched against raw values, replacing the original bytes.
2. **Long padded entities stream out (C27).** A value in 8-digit zero-padded entities is longer than the stream hold,
   so its first part reaches the agent before the match completes. The hold is two times the longest value in decoded
   text; it must also cover the encoded length of a decoded match, or cut when an entity run outgrows it.
3. **STI-* request headers reach the upstream (C1).** GateCore forwards unknown `STI-*` headers. Not a value, but the
   spec says drop them.
4. **A second site header is forwarded (C4d).** With two `Authorization` headers, one holding a placeholder, GateCore
   swaps one and sends both (200). The spec refuses.

## GateCore gaps with a SPEC 12 row (planned migration work)

- Refusals: every refusal is a status plus free text, with no `STI-Refusal` code or problem body. This alone fails
  C2, C3, C4, C5, C6, C6e, C7, C23, and hides whatever those cases check after the first refusal.
- Handles: `hp_NAME_<24>`, no `sti1_` with a check (C14), no handle TTL or `handle_exp` (C19), no rotation route.
- Sites: no query-parameter sites (C4q).
- Grant chain plus DPoP: no `STI-Grant` chains, narrowing, depth, revocation, shared budgets or `rqh`, and the proof
  and grant headers are forwarded upstream (C10, C10d, C10m, C17, C18, R8).
- Receipts: the gate log is not chained, there is no receipt key, head or export (C12, C13 `receipt_jwk`).
- Discovery: the relay has no grant-gated manifest (C24) and takes a placeholder without a grant (R10).
- Approval: a notify command plus an approve link, not the card protocol. No device-signed approvals (C16), no
  agent on the card (C20), one card at a time and refunds (C25), and `approval: writes` (approve only writes) has no
  GateCore equivalent (C11).
- 401 responses get no `STI-Notice` (C9r).

## Adapter only

- C8: the hours and expiry checks need the `clock` test route. GateCore's `decide` takes `now`, but the server always
  passes `Date()`. A debug-only clock hook in Server would let the adapter serve the route; no logic change.
- The `rotate`, `receipts-head` and `export` routes answer 501 on purpose: each needs the GateCore features above.

## Suite or spec doubts

- None that change a verdict. One note for SPEC 11.1: say that `{config}` must reach the program as one argument
  (quote it in shells that expand braces).

## What changed on this branch

- `egress/Sources/standin-harness/main.swift` (new, debug-only adapter) and its target in `egress/Package.swift`.
- `egress/Sources/GateCore/Server.swift`, debug only: `{host}` in `testUpstream` becomes the bound host, and the G4
  forward check expects the test upstream's path prefix. Release builds are unchanged (`#if DEBUG`).
