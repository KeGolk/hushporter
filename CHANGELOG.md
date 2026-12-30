# Changelog

Every security-relevant change, in plain words. Newest first. Versions are the helper's (`hushporter --version`);
the mod's version in `.claude-plugin/plugin.json` moves with it.

## 1.0.3 (2026-12-30)

Security release. Vault format, stand-in handles and the Stand-in wire format are unchanged. Takes Stand-in 1.0.3.

Security:
- macOS: an agent could start the gate program itself with `hushporter run --stdin` and tell it which key goes to which
  host, so a key could go to a host that your rules do not name. It needed an open vault, and the gate once allowed with
  "Always allow" or a running use pass. `run` now refuses the gate programs, under any file name. `hushporter gate` and
  `hushporter pg`, which take the hosts from your rules, start them as before.
- macOS: the panel and the log of `hushporter run --stdin` did not show the text that goes to the program. They do now, with the
  names of the keys in it and never a value.
- macOS: `hushporter add --from-file` and `--stdin` with `--host` gave a key one more host, and the panel did not say so. It shows
  where the key may go afterwards, and that it replaces a value when it does.
- macOS: `hushporter api policy` took the path of a tool from a file the agent can edit. It now refuses a tools file that was
  changed outside Hushporter, and the check for overlapping paths reads a path without its `?` and `#`, as the gate does.
- macOS: `hushporter rule NAME pg-temp-role ROLE` changed one temporary database role into another without asking. Only the first
  one, which narrows, is still free. Another one needs Touch ID.
- macOS: a rule you changed while a panel of `hushporter run` was open could be undone when that run ended. The rules are now read
  again after the panel, and a run whose key was narrowed meanwhile is refused.
- macOS: the gate asked servers for packed answers. How small an answer packs depends on what stands in it, so someone who
  could choose text beside a value could learn from the sizes. It asks for unpacked ones now, as on Linux and Windows.
- The gate answered a request with any `Host` and any `Origin`. A web page could use DNS rebinding to send requests with
  the keys the gate serves, within their rules; it could not read a value. The gate now answers only at its own address
  and port, and refuses another `Origin`, `null` and a cross-site `Sec-Fetch-Site` with a plain 403. A relay is not
  affected: it asks for its token.
- A yes that came after the agent had hung up still sent the request. While a card is open the gate now watches the
  connection, and `hushporter-mcp` drops a call that may be waiting for a yes when the client cancels it or closes the
  server's input. Nothing is sent then.
- A read the user allowed for a while could go out later with other headers. It now counts only for the same headers.
- Tokens the masking did not know: GitHub's new `ghs_` tokens (about 520 characters), Cloudflare's 2026 keys and
  tokens, Google's `AQ.` keys, Supabase's `sb_secret_` keys, Stripe's organisation keys, Docker's `oat` tokens and
  GitLab's newer service tokens. They are masked in the gate's answers and in the output of commands, and the key
  recognition knows them.
- macOS: what the masking did could tell part of a value. An answer or a text with more than 1 MiB of zero bytes behind
  it was cut when 8 characters in a row of a value stood in it, and only then, so someone who could choose the text and
  read the result could find a value piece by piece. Long runs of zero bytes are now held as a count and go out whole.
  More than 1 MiB of written-out zeros (`%00`, `&#0;`) is always cut, whatever the text is.
- macOS: `hushporter run` held a line back when it could be the start of a value, so the moment a line appeared told the
  same thing. What waits is now decided by the kind of characters and the clock, never by a match. An unfinished last
  word, or a line that ends in a word of 16 characters or more, can appear only with the output after it.
- macOS: in a response header, text shaped like the start of a token right before a value took the value's first
  characters into its mark and left the rest readable. Values are now masked before token shapes there too, as in bodies.
- macOS: a long token from an API that held, by chance, the start of another kind of token was masked in pieces, and part of it
  could stay readable. It is one token now, masked whole.
- macOS: a value written in escapes (`%41`, `\u0041`, `&#x41;`) stayed readable when an unfinished escape stood right before
  it, such as `%4`, and so did some values that hold `%`, `&` or `\` themselves. A value, its hex and its base64 are now
  read whole from their own first character, whatever stands before them.
- macOS: when one key's value stood inside another's, the mark of the inner one left the rest of the outer one readable.
  When two values shared characters, the rest of the second stayed readable. All of it is masked now.
- macOS: the time that masking takes told whether the first characters of a guess were right. For a password made of words the
  difference is now close to the noise. For a random key it can still tell that eight characters are right at once
  (docs/THREAT-MODEL.md).
- macOS: a value in JSON that was written into JSON again, with only the inner one escaping `/`, is masked too.
- A new private key in a file could come through whole when an API sent the file as base64 in lines, as GitHub's file API does:
  on macOS in about one of nine test files. It depended on where the line ends fell. This was about keys that are not in your vault yet.
- The base64 or hex of a value in lines came through when its line ends were escaped more than once (JSON inside JSON, also
  percent-encoded). A value of several lines came through that way too, and in the output of `hushporter run` also when it was printed
  with Windows line ends (CR LF). Line ends are now read at any depth, and a value counts with both kinds.
- A value with a quote, a backslash or a slash in it, such as a Google service account file, came through when an answer held it in
  JSON three or more deep. That is read at any depth now too, and so is a value that a program breaks into lines of its own.
- Linux and Windows: a value that holds an `&` or a `%` as well as a quote or a line end came through, all but its first characters,
  when the start of an escape stood right before it and it was in JSON inside JSON whose backslashes were escaped too. It is
  masked now.
- Linux and Windows: a value written in escapes with a capital letter (`\X41`, `\U0041`) came through whole. It is masked now.
- Linux and Windows: a short value that holds escapes itself (`%6e&#65;`) came through when an answer gave it back with some of them
  undone, in JSON. It is masked now.
- macOS: a value shown with `\0` between its characters, as some programs show UTF-16, was not found. Such an answer is cut now.
- A value with a letter outside plain English (`é`, `š`, `€`, an emoji) was not found when a program or an API had read it in an
  older character set (`Ã©` for `é`) or written it in one (Latin-1, Windows-1252), in any form: plain, `\u00c3`, percent, base64
  or hex. An HTML page that wrote the letter by its name (`&eacute;`) showed the rest of the value too, and so did an emoji written
  as two escapes (`\ud83d\ude00`) in a longer mix. All of these are masked now. Keys made of plain letters, digits and signs were
  not affected.
- macOS: a value spread over a long run of zero bytes stops the answer now, as on Linux and Windows. Before, it was masked and the
  rest went on.
- A private key at the very end of a text is now masked while the vault is locked, too. One cut off before its END line
  is marked as well.
- A value the agent typed itself into a request's method, host or path stood in the gate's log, in the text of a
  refusal, and in what `scope suggest` showed. It is taken out before the line is written. Limits: this covers the values
  of keys the gate serves and known token shapes, and lines written by older versions are not cleaned.
- macOS: `hushporter run` wrote the command line to its own log (`~/.local/state/hushporter/audit.jsonl`) as typed, so a
  token the agent typed as an argument stood there. Known token shapes, and the values of the keys the run uses, are now
  masked before the line is written. Limits: a value of another form that the run does not use stays, and lines already
  in the log are not cleaned.
- macOS: the gate handed the reason an agent gives to your notification command without masking it. If you set one (for
  a phone notification, for example) and an agent typed a value or a token into its reason, that text could leave your
  Mac with the notification. The reason is now masked first. Without a notification command nothing was sent.
- macOS: the same reason was cut to 200 characters before it was masked for the gate's log, so a value across the cut
  left its start there. It is now masked first, then cut.
- 6to4, Teredo and other special address ranges count as private, so a bound host that points there is refused.
- A handle prefix that ends in a letter or a digit, or a format with one right next to `{value}`, hid the handle from the
  gate. The handle then went to the API unswapped (a handle, not a value). Neither is accepted now.
- macOS: a `DPoP` header went on to the API, and a read that was allowed for a while did not count a change in it. It is
  meant for the gate and no longer goes further, as on Linux and Windows.
- `http_request` left out an argument of a wrong type and sent the request without it. It now refuses it.
- Masking a long text that is held back no longer takes more and more time per byte.

Fixed:
- A token that could not be minted no longer uses up the key's quota.
- macOS: a value with `é` or another Western European letter, and no letter beyond those, went into a request header in Latin-1.
  It goes as UTF-8 now, as every other value did. A header in an API's answer that is not UTF-8 comes back unchanged.
- S3's other services (`s3-outposts`, `s3-object-lambda`, `s3express`) are signed as S3 is.
- Linux and Windows: the gate starts with a policy that an older version sealed, although Stand-in 1.0.3 reads policies
  more strictly. Where a rule can't be read in the new way it names the key and what to change.

What can stop working:
- macOS, Linux and Windows: a client that asks the gate at another name than `127.0.0.1`, `localhost` or `[::1]` with
  the gate's port (a container, a name in `/etc/hosts`), or that sends an `Origin` of its own. It gets a plain 403.
- A key whose handle prefix does not end in `-` or `_`, or whose format has a letter or a digit right next to `{value}`,
  stops the gate at the start. The message names the key and the command that sets it right (macOS), or the steps for a
  new policy (Linux and Windows). Hushporter sets neither by itself.
- `http_request`: an unknown argument, one of a wrong type, an `STI-*` header and a port in the URL (`:443` too) are
  refused.
- A script that pipes an `http_request` into `hushporter-mcp` and closes the input at once gets no answer when the key
  asks for approval. Keep the input open until the answer is there.
- A client that changes a header on every try is asked again for a read that was allowed for a while. Trace headers and
  retry counters don't count.
- An API that asks for a `DPoP` proof can't be used through the gate on macOS any more; on Linux and Windows it never could.
- An approver program that answers at once is waited for 100 ms with `--intercept`.
- A client that compares the whole `type` of a refusal: it now starts with `tag:ivanm.dev,2026-03:stand-in:refusal:`
  (before: `tag:ivanm.dev,2026:stand-in:refusal:`), as in Stand-in 1.0.3. The code at its end is the same.
- The mod refuses a helper older than 1.0.3.

Slower: masking an answer in JSON takes longer than in 1.0.2. On macOS about 1.7 times as long with random keys (1 MB with one key:
55 ms, before 37), about 2.3 times with 20 keys and 5 passwords made of words, and about four times with 30 such passwords (5 MiB
a second in a test on a busy Mac). Plain text takes about 5 ms more for each MB. On Linux and Windows JSON takes about four times as long,
40 ms more for each MB (Stand-in's measurement). Faster on macOS: a file as GitHub sends it, 1 MB in pieces, takes 0.4 s; it took 4.

Known: the Stand-in test harness passes 71 of the 80 conformance cases. C49, C53, C54, C55, C56 and R10 need remote grants
or Stand-in's own relay, and one row each in C57 and C60 asks a route that only the harness has; the installed gate has
none of these. C59 is about how strictly a program reads Stand-in's config file, which the installed gate does not read.
See docs/THREAT-MODEL.md.

## 1.0.2 (2026-12-22)

Security release. Vault format, stand-in handles and the Stand-in wire format are unchanged. Takes Stand-in 1.0.2.

Security:
- `run` with a listed `psql`, `mysql`, `mariadb`, `sqlite3`, `git`, `gh` or `aws` read its arguments as whole visible
  characters. A sign with a combining mark after it (a backquote, `=`, `(`, `://`) or a carriage return with a line
  feed was therefore missed, so a client command or an option that these rules refuse could run a program, or reach
  another server, with the key. The rules now read what the program reads, byte by byte. `agents hook` reads shell
  commands and export files the same way, so an export with Windows line ends is known as one.
- The Postgres gate's SQL check now splits text as PostgreSQL's own lexer does. It missed a comment that ends at a
  carriage return, a quoted name or a string with no space before it, dollar quotes after a number, code given to `DO`
  as a string and escapes in it. Generated texts are compared with a real server (`scripts/sqlfuzzcheck`).
- The same check could be made to run for minutes by a long text, or to end the gate by many open dollar quotes. Both
  it and the gate's method override check now take time in step with the size of the text.
- The gate refuses a request target with a character outside ASCII (`path-not-plain`): `?` or `/` with a combining
  mark after it hid a query or a path from the key's rules. Percent-encode such a character, as clients already do.
- The gate finds a method override as Stand-in 1.0.2 does: `_HttpMethod`, `$httpMethod`, `$httpHeaders`,
  `x-tunneled-method` and the override headers' names as fields; a name with a NUL in it, encoded twice, after `;`,
  or with a backslash in a multipart name; a body sent as JSON that does not parse or nests deeper than 64 levels.
  `scripts/overridecmp` checks that the gate refuses everything the Go swap point refuses.
- A custodian revocation list adds to the links already revoked; 1.0.1 replaced them, so a later list that did not
  name an earlier link let it work again. A custodian statement with a claim or a device member it cannot have is
  refused, and a new device list ends the reads a removed device had approved for later.
- An approver's answer counts only as one JSON object that says `allow` or `deny`; anything else is no answer.
  `remember` and `uses` count only as whole numbers. A request refused after its approval (the key expired, the hours
  ended, the handle changed while the card was open) keeps that approval in its receipt.

Changed behaviour:
- The mod refuses a helper older than 1.0.2.
- A form or query field that only contains `_method` (`payment_method`, `a_method`) is no longer refused as an
  override.
- The macOS release programs are signed with a Developer ID and notarized; README and MAINTENANCE say so.

Known: the Stand-in test harness fails conformance case C49 (a restart forgets custodian statements and used approvals).
It does not reach the installed gate; see docs/THREAT-MODEL.md.

## 1.0.1 (2026-12-18)

Security release. Vault format, stand-in handles and the Stand-in wire format are unchanged.

Security:
- The gate gives legacy `sigv4` grants the same approval, hold, quota, rate and hours checks as every other grant,
  needs exactly one handle and one `Authorization`, refuses repeated `x-amz-*` headers and presigned queries, and
  computes the body hash itself instead of signing one the client chose.
- The gate's scrub catches a value written as base64 (any alignment, URL-safe, unpadded, line-wrapped), hex,
  JSON-escaped or percent-encoded, in buffered and streamed answers.
- Paths with `;`, `\`, `//`, `.`/`..` segments or encoded separators are refused where a grant denies paths, and a
  second `Content-Type`, `Content-Length` or `Authorization` header is refused. Request heads have a size limit.
- The Postgres gate verifies its upstream against the system trust roots only, needs TLS 1.2 or later, and finishes
  SCRAM before it accepts the server. MD5 and cleartext passwords are refused unless the grant sets
  `tls: require`, and then only after TLS is up. A server that says the login worked without any authentication is
  refused. The relay cuts a session when the server echoes the value back (errors, notices, settings, rows), refuses
  `COPY ... PROGRAM`, `pg_read_file`, `pg_read_binary_file`, `lo_import` and `lo_export`, and closes every live
  session when the vault locks.
- The gate, the token minter and the Postgres gate connect to the address they checked and never look the name up
  again, so a name that changes its answer cannot move a request to another host.
- The intercept authority's private key is never written to disk, and its leaf certificates are signed with SHA-256
  (1.0.0 used SHA-1, which macOS refuses).
- `hushporter run`: a child's `PATH` holds the program's real directory and the system directories, plus the fixed
  interpreter homes (`/opt/homebrew/bin`, `/usr/local/bin`) when the program is a script that names one. Listed
  programs refuse more escapes: `gh -q` clusters, short `aws` option prefixes, and git proxy, CA and protocol
  settings. Git uses the system CA bundle. `curl` is https only, and flags that write unscrubbed output ask first.
  psql and mysql take one host and one port, refuse a connection string or URI that names a network host and every
  mysql form that turns TLS off, and psql `-o` and `-L` are refused; psql runs the `-f` file it checked.
- Bitwarden passthrough always needs Touch ID. The browser socket only answers this build's own processes. Filling a
  login needs the page's exact origin and port, skips hidden fields, and fills a one-time code only into a field
  marked `autocomplete="one-time-code"`.
- Filling a login also needs a click or keypress by the person in that form within the last 30 seconds, and is
  refused when the browser is under automation or a debugger is attached to the tab or browser. The native host only
  runs under a Chrome started without remote debugging or a foreign extension, pairs with the extension on first
  fill, and never takes over a socket another live host is using.
- A use pass covers only the program it was started for (its process line by pid, start time and path), the SSH
  agent proxy included.
- `install.sh` answers sudo only from a root-owned, signed copy, and stops if a staged file changes while the sudo
  panel waits. Moving the vault to a new build is two-phase: the old build keeps every item until the new one has
  confirmed it holds them.
- A pending MCP pin is sealed with a keychain key and checked again at approval; JSON-RPC batches are refused.
- Full-pass approval treats more changes as widening (automatic mode, approvals off, temporary Postgres roles, rate,
  quota, hours, new hosts, listed subcommands). The item store refuses a rolled-back or tampered manifest.
- The GitHub App JWT is built from structured claims, and PKCS#8 keys are accepted.
- The Claude Code hook checks quoted and split words, zsh multi-redirects and the Grep tool for exported values,
  and asks the helper again after a failed version check.
- Linux and Windows: real egress uses the system trust roots only; the sync signing key is derived from the
  unlocked vault and never written to `sync.json`; sync pins the peers it trusts and refuses an older revision;
  `http://` sync targets are refused; bundles and the vault are only opened after process hardening succeeds.
- Linux and Windows sync pull merges instead of replacing: changes that widen nothing apply after one yes, and a
  widening rule, a new key that would not ask, or a deletion each need their own yes. `sync.json` is sealed with a
  key from the unlocked vault, so edited pins, revisions or targets are refused, and a blob at an already accepted
  revision opens only if it is the same blob.
- Windows: the process DACL leaves the owner no way to rewrite it; the vault key also needs a device secret held by
  DPAPI, so a copied vault does not open under another account; approvals need a random code typed back (through
  Gpg4win pinentry or CredUI) instead of a message box; `doctor` reports what hardening really did.
- Windows: Hushporter no longer stops with a crash when it hardens its process before opening the vault. 1.0.0
  looked `WerSetFlags` up in `wer.dll` instead of `kernel32.dll`, so unlock, `doctor` and the gate failed there.
- `hushporter run` holds back a value written as base64 or hex and wrapped across lines until it is whole, and
  releases a quiet partial line after 250 ms when it cannot start one. Finished lines still go out at once.
- `hushporter-mcp` uses the gate port only when it is served by the installed, root-owned gate, offers an api tool
  only for a file Hushporter vouches for (`hushporter api verify`), and stops the whole process group of a
  cancelled call.
- `hushporter integrations import` parses the file only inside the sandboxed import helper.
- The Claude Code hook accepts the import exception only for the installed helper path, and when the helper's
  version check fails it withholds tool results instead of passing them.
- A value shown in the window is kept in locked memory and zeroed when it is hidden, after 30 seconds, on lock,
  sleep and quit; typed text in a value field shows for 30 seconds at most. Core dumps are off.
- Licences: HPLIC2 tokens carry a key id and a domain-separated signature, a revocation list ships in the binary,
  and a per-Mac watermark refuses an older token and a clock turned back. HPLIC1 licences still work. Linux and
  Windows verify HPLIC2 the same way (one shared test token checks both). A licence is never passed in argv.
- Codex CLI, Cursor and Gemini CLI get Hushporter's command and file checks through their own hooks
  (`hushporter agents connect`); Codex and Gemini tool output comes back scrubbed. `agents status` and `doctor`
  name the installed agents Hushporter does not guard.
- Takes Stand-in 1.0.1 under `protocol/`.

Changed behaviour:
- `hushporter sync` on Linux and Windows: a 1.0.0 `sync.json` is upgraded on the first unlock after you confirm it;
  its key and pins are dropped (target, device id and revision are kept). Then run `hushporter sync trust KEY` for
  each peer. Push still sends a signed, encrypted revision and no vault items.
- Windows: a 1.0.0 vault is bound to this account's DPAPI secret on its first unlock. Approvals ask you to type
  back a short code.
- `hushporter-cloud://` sync targets are refused until Hushporter 2.0.
- `hushporter mcp` on Linux and Windows now stops with a message that points to `standin --mcp`; the 1.0.0 adapter
  sent requests to a path the gate does not serve.
- The Chrome extension asks for two more permissions (`debugger`, to see an attached debugger, and `storage`, for its
  pairing token); Chrome shows them when the extension reloads. The first fill after updating pairs the extension.
- The hook may refuse a command that only names a protected path such as `~/.ssh`. Reword the command, or run it
  yourself.
- The gate passes response header names as the server wrote them, adds `User-Agent: hushporter-gate` when a request
  has none, and opens a new connection for each request.
- API files imported with 1.0.0 are not offered to MCP until you run `hushporter api import` for them again, so
  Hushporter can vouch for their contents.
- `hushporter agents connect` adds the Codex, Cursor and Gemini hooks only when the installed helper answers them:
  install 1.0.1 first, then connect.
- `hushporter doctor` lists the agents and exits 1 when an installed agent is not guarded.
- Streamed answers through the gate can arrive a little later, because the scrub holds back enough bytes to see an
  encoded value whole.
- The Claude Code mod refuses the helper's own commands while the installed helper is older than 1.0.1, and says
  to run `./install.sh`. The mod and the helper are installed together, so this only shows on a half-finished update.

## 1.0.0 (2026-12-11)

Security:
- Conformance with Stand-in 1.0.0 across both the Swift gate (`hushporter-gate` / `hushporter-mcp` / `hushporter run`) and the cross-platform Go gate (`cross/`), with zero leaked values under positive controls.
- Cross-platform process and prompt hardening on Linux (`PR_SET_DUMPABLE`, `RLIMIT_CORE=0`, root-owned `pinentry`), Windows (`SetProcessMitigationPolicy`, DACL process hardening, CredUI / `MessageBoxW` / Gpg4win prompts, Administrator-owned binary checks), and macOS (`PT_DENY_ATTACH`, `RLIMIT_CORE=0`).
- Zero-knowledge encrypted portable vault bundles (`HPVAULT1`, PBKDF2-HMAC-SHA256 600,000 rounds + AES-256-GCM) and encrypted delta sync (`HPSYNC1`), plus `--rules-only` policy export that never includes secret values.
- Ecosystem secret wiring writes `sti1_` / `hp_` stand-ins and loopback gate URLs only, keeping raw secret values out of agent configs, `.env` files, and shell rc files.

New:
- Cross-platform CLI and gate (`cross/cmd/hushporter`) for Linux and Windows (amd64 & arm64): Argon2id + AES-256-GCM vault, Stand-in 1.0 swap point, MCP stdio server, `hushporter run`, `install-linux.sh` + systemd user unit, and `install.ps1` + Task Scheduler XML.
- Open-source ecosystem integrations across 22 tools (SOPS, `dotenvx`, direnv, `git-crypt`/`transcrypt`, OpenBao, Infisical, Bitwarden Secrets Manager `bws`, KeePassXC XML, Kubernetes Secrets, SealedSecrets, External Secrets, Age, 1Password, Doppler, Pass, Aegis, 2FAS, Bruno, Insomnia, gitleaks, TruffleHog, OpenTofu/Terraform) plus drop-in JSON connector manifests (`integrations list|wire|env-standin|import`).
- Portable cross-platform export/import (`hushporter export|import --bundle FILE [--cxf] [--rules-only]`) with full Swift <-> Go wire interoperability.
- Cross-device encrypted sync (`hushporter sync init|status|push|pull`) over `file://`, `git://`, `https://`, and `hushporter-cloud://` transports.
- Offline Ed25519 commercial licensing (`hushporter license status|activate|deactivate`, `HPLIC1`, `$0` Community / Pro / Team) with Core vault/gate/stand-in/ecosystem features free forever under `FSL-1.1-ALv2`.

Licence:
- Core repository released publicly under the Functional Source License `FSL-1.1-ALv2` (converts each release to `Apache-2.0` after two years). Protocol files under `protocol/` remain `Apache-2.0`.

## 0.5.0-rc.5 (candidate, not installed)

Security:
- `kill` works on `hushporter run` and `hushporter gate` again. In optimised builds the signal sources were released
  right after set-up while SIG_IGN stayed, so SIGTERM, SIGHUP and SIGINT were swallowed for the whole run. Every
  installed release so far was affected (found stopping the installed rc.3 gate). `scripts/termcheck` now runs every
  case on an optimised build too, with bounded waits, so a wrapper that swallows SIGTERM fails the check.
- A key name must start with a letter. The vault's own items (`_policy`, `_audit`, `_store_root`, `_pass` and others)
  share the keychain service with the keys, so `add _policy`, `forget _audit` or `run _store_root` reached them
  behind at most one panel, and `rule _x ask` behind none.
- A GitHub App token's `expires_at` is read as RFC 3339 only. macOS 27's `ISO8601DateFormatter` accepted a one-digit
  hour (Stand-in C40).
- Always ask, at the gate (Stand-in 4cfb863, SPEC 8.2, C47): a grant marked `always_ask` with no approval is refused
  when the gate starts. Each approval card for such a key requires a fresh answer and rejects passes. Hushporter sends the mark to
  the gate only for a key the gate itself asks for, so a key that asks only through `run` keeps starting. In the app,
  `hushporter rule NAME always-ask on` is refused (exit 64) on a key that never asks, and so is a later change that
  would leave a marked key never asking.

New:
- Use pass: one Touch ID covers an agent's reads for 15 minutes, 1 or 4 hours (`hushporter pass`, or Start Pass in
  the menu), and its writes for the first hour if the box is ticked (it starts unticked). Bound to the first gate
  session and consumer it covers; a budget of 500 requests and 50 writes; it ends on lock, sleep, expiry, the
  agent's gate closing or the third refusal. Keys marked always ask are never covered. Receipts carry the pass id.
- Full pass (`hushporter pass full`, only with "Allow full passes" on): 15 to 60 minutes in which one agent's own
  process tree may add, forget, change rules and import without a panel, up to 20 changes. Every change is journaled
  with a sealed copy of what it replaced. Widening an existing key still asks. The end summary offers Undo behind
  Touch ID to restore vault state. Requests already sent stay in effect.
- A read card offers "Start a 1 hour pass for AGENT (reads)" under Deny. The click approves nothing: the pass still
  starts only through its own panel and Touch ID.
- Notifications: pass started, pass ended with the reason and counts, and a quiet "first write to HOST" once per
  pass and host. Names, hosts and counts only.
- An "Always asks" capsule beside a marked key in the Keys list, in English and Serbian.
- `ProFeatures`: the hook for paid features, empty. Nothing is moved behind it.

Checked:
- `scripts/bench` and `docs/BENCHMARKS.md`: the rc.4 baseline (gate latency, throughput, a 10 minute soak, start
  times, wakeups, handover, scrubber) with ceilings that a planted regression trips.
- Stand-in suite of 4cfb863: HTTP 60/60, MCP 8/8, CLI 10/10.

Not in the Mac build: `cross/`, a Linux gate and vault on the Stand-in Go package (master password, pinentry
approvals), and Stand-in takes a592406, 72b4f4e and 8d9864e for the Go reference.

## 0.5.0-rc.4 (installed on the Mac, 2026-12-09)

Security:
- The gate's approval card works again. In 0.5.0-rc.1 to rc.3, Touch ID in the card never started: the card was
  shown from inside a main-queue block, so nothing queued on the main thread ran while it was up (the arm, the
  fingerprint glyph, the answer). It failed closed: no request was approved, every card timed out with 403
  `approval-timeout`. Cards are now shown from the run loop (`PanelHost.onMain`). The SSH sign card had the same
  fault and the same fix. `scripts/panelcheck` drives the real card listener and presenter with a posted card, with
  a control that puts the old scheduling back and must show no Touch ID.
- A card closed before Touch ID arms (a quick Deny) starts nothing afterwards; macOS would otherwise show its own
  Touch ID sheet with no card.
- Every approval card answer writes an audit line, the timed-out and denied ones included: the key's name, the
  agent, the method and the site. Never the path, the body or a value.
- Stand-in C38 and C40 (SPEC 5.2): an `oauth_jwt_bearer` assertion now carries `sub` (the client unless the policy
  names one) and a fresh `jti`, and lives five minutes instead of an hour. A minted site may name the assertion's
  `audience` (an https issuer identifier) and `subject`; both are refused on every other mint kind. The app cannot
  set them from a rule yet (ROADMAP S73).

Visible:
- The card says "Touch ID starts in a moment." during its short arm delay. If Touch ID has not started a few
  seconds in, it says what to do: click the panel, or that Touch ID did not start and the password still works.
  "Lift your finger, then touch again." stays for a finger that was already on the sensor.

Checked:
- `scripts/bench`: 1 MB of plain English with shapes on, about 11 ms; a ceiling of 50 ms catches a return to trying
  every shape at every letter (the Go reference gate's 140 ms case).

## 0.5.0-rc.3 (installed on the Mac, 2026-12-08)

Security:
- Our own path comes from the kernel, never argv[0]. argv[0] is chosen by whoever starts the binary, so
  `exec -a /tmp/x/hushporter /usr/local/libexec/hushporter/hushporter ...` made the installed binary start a planted
  program as the sudo password helper (it would have been handed the Mac password), as the menu bar app's and the Get
  Started card's children and as the import helper. A release build now accepts only
  `/usr/local/libexec/hushporter/hushporter` and otherwise refuses with one line. Every sudo we start gets a bare
  environment (PATH, HOME, USER, SUDO_ASKPASS), not the caller's.
- One gate per state folder, by a file lock the gate holds for its life, not by port. A second `hushporter gate` is
  refused before any Touch ID, naming the running gate's port and key names; an unusable lock file is refused too.
  `scripts/onegatecheck`.
- Stand-in C32 (SPEC 7.5): a credential shape written with escapes inside it (`ghp_`, `%67hp_`, `%2567`,
  `&#103;`, `&#x67;`) is withheld like a plain one, at every chunk size. Escaped text with no shape goes out whole,
  and the decoder is linear (1 MB of escaped text took 548 s before, under 1 s now). Bench ceilings in
  `scripts/bench`. Tailscale keys (`tskey-`) are the 42nd shape.
- `restore` refuses another vault's backup. A backup is this vault's only when its sealed header carries this vault's
  ID and one of its writer keys (up to 8 kept across passphrase changes); `--from-another-vault` lets one in, and then
  only keys and logins come over unless whole mode is asked for. The card says what a restore writes, rule by rule.

New:
- Get Started: a six-step card in the menu bar app (check Touch ID, add your keys, connect your agents, watch a
  protected call, back up your vault, choose when it locks), with a local count of the first call. A first install
  opens it once.
- Import: a table of format readers (three password manager exports and a generic CSV whose column mapping is shown
  before anything is stored), and a catalog of other apps' export formats with a made-up fixture for each.
- Recovery kit and scheduled backups: `hushporter backup`, `restore`, `incident` and `recovery`; a recovery code, a
  sealed backup format, a schedule with pruning, a restore drill, and Backups and kit screens. A sealed backup holds no
  value, passphrase or kit code in any form (tested).
- Update check: an opt-in signed feed (Ed25519, pinned keys, 90-day cap). It is off by default and inert until a feed
  key and address are set.
- Trust pack: an SBOM (`docs/sbom.cdx.json`), SHA256SUMS for the built files, DCO, security.txt and a privacy page;
  local-ci checks each of them.

## 0.5.0-rc.2 (installed on the Mac, 2026-12-01)

Security:
- The vault move to a new build: the new build starts suspended and gets the items only if the code the kernel loaded
  is the code whose hash the Touch ID panel showed, signed with this build's certificate. install.sh stages the build
  in a folder any program running as you can write, so a file swapped while the panel waited received every vault
  item; it is now killed before its first instruction and the items stay. install.sh prints the commit and the code
  hash the panel must show. This guards moves sent by this build onward; the install that brings it still runs the
  old check, so compare the printed hash with the panel once. `scripts/handovercheck` (in local-ci).
- Stand-in 16.15 in the gate itself (the suite and the Go reference had them, the gate did not: HTTP 53/59, MCP 6/8,
  and the suite's leak check found a reflected value in what the agent sees). Header values are read as bytes (C44);
  Expect, Trailer and the headers Connection names are dropped before the decision (C45); a response in a coding the
  gate does not decode (br, zstd, a list, two headers, an unknown name) comes back empty with `STI-Notice:
  body-withheld`, and the gate asks only for gzip and deflate (C46); the decoded view reads every ASCII named entity
  (C9); a deny path covers a format suffix and a segment with white space around it (C35); a header that rewrites the
  path upstream is refused (C6). HTTP 59/59, MCP 8/8, leak checks 0 hits.
- The command rules (#34 to #49): gh and aws refuse an option before the command, git flags after `--`, `--`
  anywhere and `aws configure` after a global option.
- Lock reaches a running gate. It held its keys and served through Lock, sleep and the end of the unlock window.
  `hushporter gate` now tells it the vault's state on a pipe only it can write (a signal, which any program can send,
  never unlocks it): while locked every key request is refused with the new code `locked` (423); after the unlock the
  same gate serves again. If its broker goes away, the gate stops. `scripts/gatelockcheck`.
- A locked screen, or a sleep since the unlock, ends the unlock window for every program, whether or not the menu bar
  app runs. The menu bar app is restarted if it crashes.
- Approval cards: Touch ID arms 1 s after a card shows (2.5 s for a write right after an approval for the same
  agent), and a match within 300 ms of arming asks for a fresh touch, so a finger resting on the sensor no longer
  approves a card (live check, 2026-11-11).
- The audit log's store line says how a key came in (cli add, pasted, from a file, window, import, restore,
  generated) and, for the CLI, which program ran it.

Fixes:
- The menu bar app no longer reads the whole audit log every 3 s on the main thread (12 ms a read at 1.3 MB): it
  refreshes when the log is written, when the menu or window opens, and once a minute, reading only the last lines.
- `hushporter gate`: an approval card no longer brings back the empty key-approval panel from the gate's start. Touch
  ID refocused the first panel the process had made instead of the one on screen. `scripts/panelcheck`.

## 0.5.0-rc.1 (local candidate, 2026-11-21)

- Local candidate for maintainer release-workflow checks; superseded before the 1.0.0 public release.

## 0.4.62 (2026-11-17)

Security:
- The mod's command guard treats the rclone config as a plain-text secrets file. It holds cloud tokens (for Google
  Drive an OAuth refresh token and a client secret). A command that names `rclone.conf` under a folder, or its folder
  `.config/rclone`, is refused unless it only checks the file's mode or presence (`chmod`, `chown`, `ls`, `stat`,
  `test`, `mkdir`) or is rclone reading its own config (`--config`, `RCLONE_CONFIG=`); `rclone cat` or `rclone copy` of
  the file is refused like `cat`. The name counts quoted, in any case, inside `sh -c`, after a `cd` and in a word the
  hook cannot read. A glob, a `cd` or the session's folder that reaches the file without naming it is refused by the
  files the command resolves to. Read, Grep, Glob, Edit and Write of the file or its folder are refused.
- rclone commands that print the config or a token are refused: `rclone config` alone and every `config` subcommand
  but `redacted`, `file`, `paths`, `providers`, `touch`, `userinfo`, `disconnect`, `delete` and `encryption` (so
  `show`, `dump`, `edit`, `password` and `string`), `rclone reveal`, `rclone authorize`, `rclone rc` with `config/dump`
  or `config/get`, and `--dump` with `auth`, `bodies`, `requests`, `responses` or `curl`. `config create`, `update`,
  `reconnect` and `unset` print the remote they write, so they run only with their own stdout sent to `/dev/null`.
  `--help` still prints help. A backslash at a line's end now joins the lines before any command rule is judged.
  `register.test.ts`, with nine mutants in `scripts/mutation`.

Fixes:
- `hushporter run` and `gate`: a touch (or the Mac password) on the approval panel for a key set to ask every time now
  approves that one use. The panel has no "Always allow" box for such a key and answered "ok", which the broker read
  as Cancel, so every ask-every-time key printed "you declined KEYS for PROGRAM" since 0.3 (first reported
  2026-10-29; Ninewave's crew roll, 2026-11-11). Keys in automatic mode were not affected. `RunAnswerTests`.

## 0.4.61 (2026-11-11)

Security:
- Approval cards at the gate (Stand-in item 8, suite C10m, C11, C16, C20, C25). A request that its key or any link of
  its grant marks for approval (`each`, or `writes` for anything but a read; the strictest wins, in any order) is held
  and charged nothing until a person approves it, so a denied or timed-out request spends no quota. The card names
  the agent (`grant:SUB:JTI`), the key, the method, the whole target with its query, the body by hash and length, and
  the agent's reason from `STI-Reason`, cleaned of hidden characters; its digest is what is approved. One card per
  agent and key waits at a time; a second request meanwhile is refused at once. A write is approved once; a read can
  be remembered for that exact request, at most 20 uses and an hour. Once the gate has device keys, only a fresh
  approval signed by a registered device for this gate and digest counts, each one once; a device list from the
  custodian replaces the keys. Receipts record the approved digest and the signed approval.
- `hushporter gate` shows each card on the Mac: the gate posts it to a listener in the `hushporter gate` process,
  loopback only, behind a random token that reaches the gate on stdin only, compared in constant time. The listener
  rebuilds the digest from the card's fields and shows nothing when they differ; cards come one at a time, each in
  its own panel with Touch ID, and one not answered in 110 s is denied. With a phone notification command set, that
  stays the way approvals are asked.
- `hushporter run`: a value a program writes in a form the scrub has to decode to find (NULs between its characters,
  HTML entities) now stops that output stream, with "[output withheld: a secret was still readable in it after
  scrubbing]" on standard error, instead of being marked and passed on (Stand-in 7.8 step 9, suite X1). Plain and
  fixed forms are still marked.
- MCP `http_request` with a SigV4 key signs the request with the key's handle, as the gate expects, instead of
  sending the handle as a Bearer header the gate refused (Stand-in 5.2, suite M7). The gate's manifest names a SigV4
  key's region and service, never its access key id.
- `hushporter-mcp` ends when the program that started it exits, even if another process still holds its input, so a
  crashed client leaves no server running behind it.
- The card's Touch ID box says what a touch approves ("approve 5 reads"); the agent's words go through the same
  cleaning as every other label, and the card says how many hidden characters were removed. Banners and the password
  panel's field label are cleaned the same way.
- The eye in a key's edit field no longer puts what you typed in the accessibility tree. In 0.4.60 it swapped the
  secure field for a plain one, whose value any app with Accessibility permission could read (measured with the new
  `hushporter a11y-dump`, P23). Typing now always goes into a secure field; with the eye on, the text is drawn over it
  as a label hidden from accessibility. `scripts/a11ycheck` (in local CI) plants a test value in each value field
  and fails if any attribute shows it, with positive controls.

## 0.4.60 (2026-11-10)

Security:
- Remote consumers (Stand-in 7.4 step 4): a request with `STI-Grant` is checked for its grant chain, revocation and
  DPoP proof before any key is looked at, and refused `consumer-proof` otherwise; a remote request with no handle is
  `out-of-grant`; every link of the chain must allow the key, origin, method and path; a relay answers nothing without a
  grant. Children spend from their parent's budget, so a self-derived child cannot reset a quota.
- Receipts (Stand-in 9): the gate keeps `~/.local/state/hushporter/gate/receipts.jsonl`, one line per decision,
  refusals included, never a value (values a request carried are scrubbed out of it). Each line is numbered and
  chained to the one before by HMAC-SHA-256 under a receipt key held in the vault. The forward line is written before
  the key leaves; if it cannot be written, nothing is sent (503 `audit-failed`). A relay waits for each line to reach
  the disk (F_FULLFSYNC). The head (line count and last link) is kept in the keychain, outside the log, and the gate
  does not start on a log that was edited, reordered or cut below it. After a response the scrub had to deal with, a
  notice line says what it found (`value-reflected`, `credential-withheld`, `body-withheld`). The manifest carries
  `receipt_jwk`, which checks signed exports of receipt lines.

- Credentials an upstream hands out (Stand-in 7.5): the gate now cuts the 41 shapes Stand-in lists (GitLab, Google
  OAuth, Slack, Shopify, SendGrid, Sentry, Vault and others) wherever they stand, each as `[credential]`. A private key
  header in a response withholds the body or cuts the stream. Response headers that would hand the agent a credential
  of its own (Set-Cookie, Authorization, any name with token, secret, session, passw or api key) are dropped, with
  `STI-Notice: credential-withheld`. Command output keeps its named marks.

- A request that asks to upgrade the connection (WebSocket, h2c) is refused with 400 `bad-request` and never goes
  out; before, the upgrade headers were dropped and the request went out as plain HTTP.
- A key's `deny_paths` (paths it is never used on, in any spelling an upstream reads the same way) and
  `withhold_fields` (JSON string values its responses never show, cut as `[credential]`, streamed or not).
- SigV4 sites (Stand-in 5.2): the agent signs with its handle as the access key id, and the gate drops that signature
  and signs again with the real key. A SigV4 key's handle in any other header is refused, so its secret access key
  can never be sent as a bearer token.
- Basic sites for git: git logs in with the handle as its password, and the gate sends the value instead. A handle
  inside a Basic login is found in any header; Proxy-Authorization is never sent on.
- Minted sites: one mint at a time, a mint receipt line before each token request, strict token answers (2xx, at
  most 64 KiB, valid UTF-8 JSON, a printable token), a 15 s limit, and a policy checked at start.

Changed:
- The body checks (encoding, charset, method override) now run on every request that carries a key, not only for
  keys with a method scope, operations or approval. A compressed body is refused, except one clean gzip member on a
  Basic site (git).

Added:
- `hushporter receipts reset`: after Touch ID, starts a new receipt log, keeping the old one under a dated name. The
  gate names it when its log no longer verifies; it is also how quotas are renewed.

Fixed:
- Touch ID panels showed no fingerprint until you switched apps and back: after a touch that was not recognised the
  panel restarted Touch ID before its fingerprint view existed, so macOS's own sheet took the focus; and an answered
  panel kept listening and started a second check on the next panel, which macOS cancelled with the first. Each
  check now waits for its view, an answered panel stops, and the panel asks for focus again when macOS turns the
  first request down. Checked live on 2026-10-29: the fingerprint showed without a click, and coming back to a panel
  takes one click.

Changed:
- A key's quota counts across gate restarts: it is rebuilt from the forward lines of the receipt log, so stopping and
  starting the gate no longer gives a quota back. Rate windows and grant budgets still start fresh.
- A refused request spends no limit: per_minute and quota are counted only for a request that passes them all (a
  request refused by its quota used to count toward per_minute).

## 0.4.59 (2026-10-29)

Security:
- The gate refuses a request body over 16 MiB (`max_body`) from its Content-Length, before reading any of it, with
  413 `too-large`; a body of exactly 16 MiB is taken (the limit counted the request head too).
- A response body the scrub cuts before any of it went out is withheld: the status and scrubbed headers arrive with
  `STI-Notice: body-withheld` and an empty body, so the agent knows it got nothing rather than an empty answer.
- A 401 or 403 to a request that carried a key says which key: `STI-Notice: key-rejected NAME` (both notices share
  one header, in Stand-in's order).
- A key's hosts entry with a port (api.example.com:8443) is refused with "ports are not supported; the gate sends
  only to 443" wherever hosts are read: `hushporter rule NAME hosts`, a run, `hushporter gate` and the gate itself.
  Before, the port was dropped and the key went to the bare host on 443, another origin than the one named. install.sh
  warns about any such key; it never fails the install over one.
- MCP: a gate refusal is now a tool error (isError) carrying its problem object; a URL with a fragment is refused.
- A body over max_body gets its 413 even while the client is still sending it: the gate reads and drops the rest for
  up to 2 s before closing, instead of closing at once and resetting the connection before the answer is read.
- Agent CLIs never get a key: Claude Code (its file is named only by its version, 2.1.309, which passed the check),
  codex, gemini, aider, cursor-agent, opencode, goose, amp, crush and qwen are code runners, and so is any program named
  only by a version. A new binding to Claude Code is refused with the way to give it its Anthropic key through the gate
  (`hushporter claude`). For this release only, a key already bound to Claude Code keeps running, with a warning on
  every run, so an unattended caller can move first; the next release refuses it.
- Every program that gets a key has its environment built (SPEC 7.8), not only the six listed ones: HOME, USER,
  LOGNAME, LANG, LC_*, TERM, TMPDIR, TZ, PATH set by Hushporter, and what the key's `env-allow` names. EDITOR, PAGER,
  BROWSER and the rest no longer reach a bound program; a tool that needs a variable of its own gets it through
  `hushporter rule NAME env-allow VAR`. Keyed git also gets `http.sslVerify=true`.
- Listed programs, from the protocol review's real-program tests: every MySQL and MariaDB client name is listed
  (`mariadb` gets mysql's rules; `mysqldump`, `mariadb-dump`, `mysqladmin` and the rest get no key); mysql -e SQL is
  refused when it holds a line break, a backslash or a client command word anywhere (a client command could follow a
  comment line: `/* x */system`); psql `\c`/`\connect` (it logs in elsewhere with the same password); aws long
  options by any prefix the CLI accepts (`--prof` is `--profile`).

Added:
- `hushporter claude [ARGS...]`: Claude Code with its Anthropic key behind the gate. It starts only the Claude Code
  Anthropic signed, with the gate's placeholder and base URL; the value goes in x-api-key at the gate. The gate's
  peers may name a program by its signature (`signed:TEAMID:IDENTIFIER`), which survives updates.
- A key may let request bodies quote handles (`hushporter rule NAME body-handles pass`, Stand-in C41): for an agent
  whose request body is its transcript, a handle there is forwarded as it is, never swapped, and counted in the gate's
  log. Off by default; headers and the URL are judged as before.
- `hushporter list --hosts`: each key's name and hosts, never a value.
- Query sites (Stand-in 5.2): `hushporter rule NAME query PARAM` sends a key as one query parameter (Google's `key=`).
  The agent's handle must be that parameter's whole value, once; the gate puts the percent-encoded value there and
  changes no other byte. The handle anywhere else in the URL, a second parameter of that name, or a query key's handle
  in a header is refused. MCP's http_request adds the parameter itself.
- MCP results carry structuredContent next to the same text (Stand-in 7.3): list_keys gives the key objects,
  http_request status, headers and body.
- The gate serves its Stand-in manifest at `/.well-known/stand-in` to local agents: each key's name, handle, hosts,
  header shape, rules and base URL, and `max_body`. Never a value. A relay does not give its manifest away.

## 0.4.58 (2026-10-29)

Security:
- Listed programs (psql, mysql, sqlite3, git, gh, aws) could still run a program of the agent's choice with the key
  in its environment (found by the protocol review, 2026-10-29; 18 reproduced on this Mac, all stopped now):
  - Their environment is built from a short list (HOME, USER, LANG, LC_*, TERM, TMPDIR, PATH set by us, a few
    harmless names per program, and what the key's rule allows), not the caller's minus a denylist. GIT_EDITOR,
    GIT_EXTERNAL_DIFF, GIT_PROXY_COMMAND and BROWSER each ran a program with the key.
  - Arguments are read the way each program reads them: psql's `-c'\! cmd'`, `--command=`, abbreviated long options,
    clustered short options, `-o|cmd`, `-fFILE`, `--file=`, and the same for mysql's `-e` and `--execute=`. psql
    also refuses `\e`, `\getenv` and backquotes in a meta-command; mysql refuses `--plugin-dir`, `--default-auth`,
    `--login-path`, `--init-command`, edit, tee and connect.
  - sqlite3 runs with `-safe`; abbreviated dot commands (`.sh`, `.sys`, `.outp`, `.imp`), `edit()`,
    `load_extension()`, `-nonce` and any option not on its list are refused.
  - git gets a key only for push, fetch, ls-remote and clone: every other command can run a filter, textconv or
    merge driver from the repository's config, and `.git/info/attributes` names one whatever `GIT_ATTR_SOURCE` says.
    git:// is never used (core.gitProxy ran a command), a clone gets no template and no attributes from the cloned
    tree, and gpg.ssh/x509 programs are off. A keyed git carries an HTTPS token, so it never starts ssh (which reads
    ~/.ssh/config, whose ProxyCommand runs a program): ssh://, git@host: and ext:: remotes are refused, and
    protocol.ssh.allow is never for a remote name that points at ssh.
  - gh reads no config.yml the agent wrote (`GH_CONFIG_DIR=/var/empty`), its browser and editor are `/usr/bin/false`,
    its own git runs get git's settings, and `--hostname`, a `--jq` that reads the environment, `auth` and
    `codespace` are refused. aws reads no config, credentials or alias file, and refuses `--profile`,
    `--endpoint-url`, `--ca-bundle` and `--no-verify-ssl`.
  - While this was checked, one probe ran `gh browse -R cli/cli` before gh's browser was forced off, so it may have
    opened github.com/cli/cli in the default browser of the Mac it ran on. Nothing else left the Mac.

## 0.4.57 (2026-10-29)

Security:
- A keychain read refused to this build no longer reads as an empty vault: the window and `hushporter status` say
  "this build cannot read the vault; run ./install.sh again", and no save can write an empty set of rules over the
  real ones while that is so.
- `kill` (SIGTERM or SIGHUP) stops a wrapped program for sure: a program that ignores it is killed 5 s later and the
  wrapper exits 143; one that arrives while an approval panel waits cancels it, is written down, and starts nothing.
  The gate stops accepting on SIGTERM and exits 143.

Fixes:
- An approval panel leaves the screen as soon as it is answered. `hushporter gate` kept the answered panel on screen,
  frozen, for as long as the gate ran.

## 0.4.56 (2026-10-29)

Security:
- The gate's peer check (S28) no longer refuses an allowed client at random when a child that inherited its
  connection exits during the check, and it scans again whole when a holder fails, so a holder that hands the
  connection to another process and closes it cannot let that process through.

Changed:
- Gate handles are Stand-in handles, `sti1_NAME_` plus 24 random characters and a 6-character check; a key name a
  handle cannot hold (lowercase, a leading `_`) keeps the `hp_NAME_` form. Secret scanners can skip `sti1_` matches
  whose check holds. Handles can expire (`handle_exp`) and be rotated; both stop the old handle at once.

## 0.4.55 (2026-10-29)

Security:
- The mod's export guard reads relative paths: `cat ./x.csv`, `head x.csv`, `cat blob.dat | xxd`, a `cd` before the
  read, a redirect, `$HOME`, `~user` and globs. In 0.4.54 only paths starting with `/` or `~/` had their first 4 KB
  checked, so an export under a neutral name could be printed by a relative path.
- Every TLS connection Hushporter makes (the gate's upstream, token minting, connect, the status check) trusts only
  the roots macOS ships. A root that a trust setting added (in the login keychain, for example) could have read a
  key on its way upstream. A local mkcert-style root no longer works through the gate.
- The HIBP key is sent with no proxy, no cookies and no redirect: a redirect used to carry `hibp-api-key` to whatever
  host it named.
- install.sh installs zxcvbn's licence next to zxcvbn.js.

## 0.4.54 (2026-10-29)

Security:
- The gate refuses with Stand-in codes and problem bodies (`STI-Refusal`, RFC 9457, Retry-After on 429). Closing the
  gaps the codes exposed: double-encoded and percent-encoded dot segments, a fragment or empty query, a host with a
  port, TRACE, CONNECT, a body on GET or HEAD, two handles anywhere in a request, `X-Method`, an override in a body
  that is not UTF-8 or is UTF-16 ASCII, and multipart field names that decode to `_method` (RFC 2231 forms). Hours
  are two digits each and may name an IANA zone; a bad one stops the gate.
- psql, mysql, sqlite3, git, gh and aws get a key only for the subcommands its rule lists, and never with an
  option, a meta-command or a config file that runs another program (git hooks, `-c`, psql `\!`, sqlite3 `.shell`...).

Added:
- `hushporter uninstall [--dry-run] [--delete-vault]`: removes what Hushporter installed and, only when asked with
  Touch ID, the vault.
- Import from password managers in four panels (`hushporter import`).

## 0.4.53 (2026-10-29)

Security:
- Keys can live in Hushporter's own encrypted item store (P1): a key per item, item and field names bound into the
  encryption, a signed manifest with a counter so a deleted or rolled-back item shows. `hushporter store status`.
- The scrubber reads text the way a reader would before it decides a value is not there: HTML entities padded with
  any number of zeros, `\u`, `\x` and percent escapes, plain backslash escapes, a second round of any of them, and
  characters spread apart by NUL bytes. Each of these let a value through before. An entity padded with 32 or more
  zeros, or eight characters of a value released after a 1 MiB hold, now cuts the stream.
- The gate drops `Range` and `If-Range` from requests that carry a key, so a reflecting upstream cannot return the key
  a few bytes per response.
- The gate refuses a method override it cannot read (a compressed body, a non-UTF-8 charset, a field name PHP turns
  into `_method`) on a key with method or approval rules.
- A key's policy is closed world: an unknown field (a typo such as `aproval`) or a zero quota or rate stops the gate
  instead of being ignored.
- `STI-*` request headers never reach the upstream, and a second `Authorization` (or the key's own header) next to
  the placeholder is refused rather than forwarded.
- A response header whose name holds a key, in any letter case, is dropped.
- The gate's allowed-program check judges every process holding a connection: one that is not allowed refuses it
  (a connection passed to another process was judged by whichever one the scan found first).
- The mod refuses a helper below the minimum safe version (0.4.52) and says to update, instead of using an old one.
- The mod refuses screen capture from Bash, and commands that touch a password manager export.

Fixes:
- `hushporter help`, `hushporter help COMMAND` and `COMMAND --help`. An unknown command word now gets an error and the
  list of commands; it used to fall through to the password prompt. `backup --help` took `--help` for a file name.
- The login fill extension starts one native host and answers on the connection the request came from (two hosts
  started, and an answer could go to the one no request came from).

## 0.4.52

Security (hardening review, 2026-10-28):
- H1: moving the vault to a new build asks with Touch ID before any item is read or deleted.
- H2: login fill talks only to the native host Chrome started, and the page checks its own address before filling.
- H3: the approval link goes to the notify command on stdin, never in its arguments (any process can read those).
- H4: curl gets a key automatically only when every URL is on a bound host and no option reroutes the request.
- H5: Bitwarden's `bw` runs with a minimal environment and only as the files you approved the first time.
- M1: the scrubber never splits a key-shaped token at a chunk cut.
- M2: interception's inner TLS port serves only the gate's own splice.
- M3: a longer unlock window needs Touch ID; a shorter one does not.
- M4: more programs that run whatever they are given never receive a key.
- M5: a program starts suspended and runs only if the kernel loaded the bytes that were checked.
- M6: while the vault is locked, key shapes are still removed from tool results.
- G1 to G6: gate scope and approval hardening; HTML entity, `\u` JSON and UTF-16 forms of every key are scrubbed.
- L1 to L9: DPoP binds the path and the relay token; a relay needs a key; placeholders are uniform; MCP requests go
  only to port 443; decoy hashes live in the keychain; private IPv4 addresses inside IPv6 forms are refused; a short
  or guessable value gets a warning; a backup's key-derivation rounds are checked before use.

Speed: one-scan scrubber, shared gate connections, cached program fingerprints, one helper call per tool result.
