# Hushporter: agent threat model and cloud design evaluation (draft, 2026-10-24)

Goal, in the maintainer's words: "allowing ai agents to have safe, reliable access to api keys, secrets, tokens, passwords,
etc without exposing them, or giving them and their cloud sessions, servers the actual values".

Today's Hushporter (0.3) gives a key to ONE local program (`run NAME -- program`), scrubs its output, and refuses
shells. That protects the transcript. It does not protect against the program itself being steered, and it does
nothing for an agent that runs somewhere else.

## Assets

| Asset | Where it lives today |
| --- | --- |
| API keys and tokens | Keychain items readable only by the signed binary |
| Mac password, Bitwarden master | Same, plus the askpass panel |
| The right to SPEND a key (call the API) | Anyone who can make the broker run an allowed program |

The last row is the one people forget: an attacker rarely needs the value if they can use it.

## Adversaries

1. **Injected agent.** A README, issue, web page, PDF or MCP tool result tells the agent to send keys somewhere.
   The agent is fully cooperative with the attacker and can run any command the session allows.
2. **Careless agent.** Prints a key while debugging, commits `.env`, pastes a token into a config file or a log.
3. **Code running as the user.** A malicious npm/pip dependency, a compromised MCP server, a post-install script.
4. **Vendor and cloud storage.** Transcripts on the agent vendor's servers; cloud VMs; CI runners; their logs.
5. **Network observer.** Anyone between the program and the API.

## Exfiltration channels and the block for each

| # | Channel | 0.3 today | Block in the target design |
| --- | --- | --- | --- |
| 1 | Read the store (`cat .env`, `security -w`, keychain dump) | Blocked: keychain ACL, mod guards | Same |
| 2 | Print the value through the program (`printenv`, debug flags) | Scrubbed: plain, base64, hex, URL forms | Program never receives the value (proxy) |
| 3 | Encode beyond the scrub (reverse, split, XOR, one char per call, write to a file then encode it with another tool) | NOT blocked: scrub is pattern based | Program never receives the value (proxy) |
| 4 | Read the child's environment while it runs (`ps eww`, `KERN_PROCARGS2`, same uid) | Documented limit; `--stdin` where supported. On-Mac test pending | Program never receives the value; the proxy is hardened runtime and reads keys from a pipe |
| 5 | Steer the allowed program: `HTTPS_PROXY`, `*_BASE_URL`, `GH_HOST`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `NODE_OPTIONS`, `DYLD_INSERT_LIBRARIES`, its config file | NOT blocked: broker passes the agent's environment through | Proxy: value is attached only to requests to the bound host, after the proxy's own TLS check. Broker spec: strip a deny-list of env vars (spec to vault-health) |
| 6 | Send the value to an allowed host that reflects it (gist body, echo endpoint, issue comment) | NOT blocked | Swap only in the bound header, never in body, URL or query; scrub the value from responses |
| 7 | Spend without stealing (call the API for the attacker) | Per-program rule, curl host list | Per-placeholder rule: host, method, path prefix, rate, expiry; first use of a new rule asks |
| 8 | Transcript at the vendor | Scrub plus guards | Agent only ever holds placeholders, which are worthless outside the proxy |
| 9 | Cloud session or server holds the value | No answer today | Placeholder in the cloud, swap at a relay the user controls; or a short-lived scoped credential |
| 10 | Approval fatigue or a spoofed panel | Touch ID panel with full command | Same, plus phone approval that shows host, method, path and placeholder name |
| 11 | Placeholder theft | n/a | A placeholder only works at its own proxy, from its own session, for its own host, until it expires |

Residuals after SPEC-1 (vault-health, 2026-10-24, 26/26 unit tests, lands after extraction):
- `PATH` keeps the folder the program was found in (needed: npm tools such as wrangler run `#!/usr/bin/env node`
  from `node_modules`). When that folder is user-writable (`/opt/homebrew/bin`), a planted sibling (`git`, `node`)
  can still receive the key. Fix path: proxy mode, where the program never holds the key.
- Bindings are by real path, not content hash: an in-place rewrite of `/opt/homebrew/bin/gh` keeps its binding.
  Fix path: record the code-signing identity or cdhash at bind time and refuse on change (ROADMAP, new MUST M7).

Residuals after 1.0.3 (2026-12-30):
- The gate can tell a web page from a program only by what the browser sends (`Host`, `Origin`, `Sec-Fetch-Site`). A
  program on this Mac that runs as the user can send what it likes and use the keys the gate serves, within their rules.
- The cleaning of the gate's log and of refusals covers the values of keys the gate serves and known token shapes. A
  secret of another kind that an agent types into an address stays readable there. Lines and receipts from before 1.0.3
  are not cleaned.
- A request that has already gone out can't be called back: hanging up stops only what still waits for a yes.
- A key with a handle prefix or a format the gate can't use stops the whole gate. Leaving out only that key would also
  leave its value out of the masking of other keys' answers.
- The Stand-in test harness (debug builds only) does not hold the rules of Stand-in 1.0.3 for remote grants: a consumer
  name taken by another holder (C53), several cards for one root grant (C54), signed parts read in two ways (C55) and a
  second `STI-Grant` (C56). The installed gate takes no remote grants, so none of them reaches it.

Residuals after 1.0.2 (2026-12-22):
- The Stand-in test harness forgets revoked links, the custodian's device list and used approvals and proofs when it
  restarts (Stand-in conformance case C49). The installed Mac gate takes no custodian statements, so this does not
  reach it; the harness exists only in debug builds.

Residuals after 1.0.1 (2026-12-15):
- A listed psql run can still write the server's answers to a file from inside its checked SQL (`\o FILE`,
  `\g FILE`, `\copy ... to FILE`), past the output scrub. The key is not in reach there: psql holds the password
  only in its environment, and every way to read it into SQL (`\getenv`, a backquote, `\setenv`) is refused. The
  run's own `-o` and `-L` are refused, and the `-f` file psql runs is the one that was checked (read once, given
  on standard input).
- Real egress on Windows trusts the Local Machine ROOT store only. A root Windows would fetch on first use and has
  not yet put in that store is refused as untrusted: the call fails closed, it is not sent.
- A filled field can be read by the page's own scripts on its exact origin, as with every password manager.
  Hushporter narrows when: after Touch ID, only into the form the person clicked or typed in within 30 seconds
  (trusted events only), in the top frame of the exact HTTPS origin, never under automation or with a debugger seen
  in Chrome's target list at fill time. A debugger attached after that check is not seen.
- The extension's pairing token is in its storage inside the Chrome profile; a program running as the same user can
  read it, but to use it would also need a copy of the extension with Hushporter's id running in a real Chrome data
  folder. The panel names the Chrome data folder, not the profile: the native host is not told which profile asked.
- A program running as the same user can change the source tree before `install.sh` builds it; the installer
  cannot tell that from the person's own edit. A crash inside the vault move's last copy or delete can leave items
  split between the old and the new build (each in one of them); staged copies under `hushporter.handover-stage` are
  cleared by the next move.
- A use pass covers a program the covered one starts later, under the same process line, by design.
- The Postgres gate's SQL guard is narrow: it refuses the named server-side programs and file functions, and the
  fast-path call entirely, but not SQL built at run time (`EXECUTE`, `format()`), a session switched to a client
  encoding other than UTF-8, `COPY ... TO/FROM 'path'` or other administrator functions. Give the bound role no
  superuser or file rights; that is the real control.
- The relay's server-side scrub finds the forms the scrubber knows (the value, its encodings, stand-in and marked
  forms); a server that transforms the value some other way is not caught.
- A name is resolved before approval and that address is used after it: a rebind during approval cannot move the
  request, but what you approve is the name, not the address.
- 1.0.0 left `hushporter-ca-*/ca.key` folders in `$TMPDIR`; an intercept gate removes any older than two days when it
  starts. Remove them by hand if you never start one.
- Linux and Windows sync: a process of the same user can delete the seal on `sync.json` and so bring up the
  "upgrade sync settings" question again. Saying yes resets trust to this device only; it cannot add a peer.
- Windows process DACL: the parent that started Hushporter keeps the handle it was given, and an administrator or a
  holder of SeDebugPrivilege passes any DACL. Start the gate from a launcher you trust.
- Windows DPAPI binds the vault to the account, not to Hushporter: a roaming profile or a domain backup key can open
  it on another machine of the same user. The master password (Argon2id) is still needed.
- Windows typed-code approval: CredUI uses the secure desktop only with the EnableSecureCredentialPrompting policy
  on; without it, UI Automation from the same user could read the code. Turn that policy on. Windows Hello is not
  used yet.
- Memory: a value shown in the window sits in locked pages that are zeroed when it is hidden, but every Swift
  `String` it passes through (the keychain read, the text drawn on screen, the copy for pasting) is copied and freed
  by the runtime, which never zeroes. A memory dump of the running app can still find recent values. Core dumps
  are off.
- Other agents: Codex CLI, Cursor and Gemini CLI are guarded through their own pre-tool hooks, which each agent
  documents as a guardrail, not a boundary. Codex and Gemini let a call through when a hook errors or times out
  (the Cursor entries fail closed), Codex runs a new hook only after the user trusts it in `/hooks`, and Cursor
  output is not scrubbed (Cursor has no output rewrite). Not ported from the Claude mod: glob, `cd` and variable
  resolution of the files a command reaches, and the helper version check. Claude Desktop, VS Code, Windsurf and
  Zed have no hook: give them keys only through the MCP tools.
  Codex CLI and Cursor were run live with the hooks on 2026-12-15 (a planted export was refused, a printed token
  came back as its shape). Gemini CLI could not log in from this Mac, so its adapter is checked against the
  documented hook payloads only.
- MCP: `hushporter-mcp` checks that the gate port is served by the installed gate before it fetches the manifest,
  but a process of the same user could take the port between the check and the fetch. The manifest's free-text
  notes reach the model as text.
- `hushporter run` scrub: the end of what a program printed waits when it could be a value, or an encoding of one, on its way:
  an unfinished last word, and a line that is or ends in one long word, until more comes or the program ends. Only the
  kind of characters decides, never a match with a value, since the moment text appears can be seen. So half a value
  before a pause stays hidden. What the timing still tells is which of three kinds the run's values are: letters, digits
  and `+/=_-.` only, no white space, or anything.
- Two cases can still show part of a value when the program pauses in the middle of it for 2 seconds or more: a value with
  line breaks of its own shows the lines finished so far, and an encoding wrapped at under 16 characters a line shows
  fewer than 16 of its characters. The output stops when the encoding is whole.
- Line ends written as escapes are read at any depth of JSON in JSON (SPEC 7.5). What is not read: percent-encoding or HTML
  escaping three times or more around such text, other control characters than line ends and tabs in more than two rounds of
  escapes, and thousands of empty lines in a row between the lines of a value's base64 in an answer that comes in pieces.
  Nor is a character of the value written as `\u` and a number, in JSON three deep: Go writes `&`, `<` and `>` that way, .NET quotes
  and `+` too, Python letters past ASCII. The same goes for a value that ends in the start of an escape (`%4`), with a character after it
  that completes the escape, where the backslashes are written as entities.
- For a value that holds backslashes, a guess that has everything but those (and a letter `n`, `r`, `t` or a `0` right after one)
  is answered like the whole value.
- A key with a line end in it can't be used in a header: each request with it fails, and nothing is sent. A tab in a key is sent
  as it is. SPEC 5.2 asks the gate to refuse to start in both cases. On macOS it starts, because one such key would otherwise
  stop all the others.
- A mark says that a guess was right. Anyone who can have text masked (`hushporter scrub --stdin` while the vault is
  unlocked, a tool result, a gate answer) can test whole guesses, 100000 in under a second. A random key can't be guessed
  that way. A short password made of words, kept in the vault, can be found that way while the vault is unlocked.
- On macOS, the time that masking takes can tell that the first eight characters of a guess are right, for a key that looks random:
  10 to 15 ms more for 1 MiB full of such guesses in escapes, and nothing about the characters after them. Eight characters of
  a random key are too many to try. A password made of words could be found in two parts that way, so a value under 20
  characters, or one that looks like words, is looked at 32 characters at once: what was left in a test was 0.2 to 0.6 ms on 20 to
  50, close to the noise. A longer password that changes between capitals, small letters, digits and signs all the
  time counts as random.
- Two encodings are not read: quoted-printable (`=2D`) and octal (`\055`). A value that a program or an API writes that way
  goes out.
- A value with a letter past ASCII is found in UTF-8, UTF-16, Latin-1 and Windows-1252, and where its UTF-8 was read as one of
  the last two. It is not found in another character set (Windows-1250, Windows-1251), after two wrong readings in a row, with the
  letter as a name that only HTML 5 has (`&ccaron;`, `&dstrok;`), or with `?` or U+FFFD where the letter was.
  The rest of the value is readable then. A value made of ASCII characters has none of these spellings.
- Linux and Windows verify HPLIC2 licences and the revocation list, but keep no watermark yet: an older token, or a
  clock turned back, is not refused there.

Rows 3, 4, 5 and 6 are why output scrubbing alone can never be the answer: once a program the agent controls holds
the value, the agent can get it out. Scrubbing stays as a second layer, not the guarantee.

## Designs for cloud and remote agents

| Design | Agent ever holds the value? | Coverage | Cost to build | Verdict |
| --- | --- | --- | --- | --- |
| A. Placeholder plus swapping proxy, base-URL mode (`OPENAI_BASE_URL=http://127.0.0.1:PORT/openai`) | Never | HTTP APIs whose SDK takes a base URL (most) | Small: no TLS interception | **Build first** |
| B. Same proxy, interception mode (`HTTPS_PROXY` plus a local CA) | Never | Any HTTP client that trusts the CA | Medium: CA per tool, pinning breaks | Second, opt-in |
| C. Relay reachable from the cloud (A or B behind the existing Cloudflare tunnel with Access service auth, or a container next to the server) | Never; the cloud holds a revocable relay credential | Cloud agents, CI, servers | Small once A exists | **Build with A** |
| D. Signing relay (SigV4, GitHub App JWT, OAuth refresh) | Never | APIs where a header swap is not enough | Medium per scheme | Later, per demand |
| E. Short-lived scoped credentials minted per task (GitHub App installation token, AWS STS with session policy, Cloudflare token with TTL) | Yes, but scoped and minutes long | Places a relay cannot reach | Medium per provider | Third: complements A, not instead |
| F. MCP server with "use" tools (`http_request`, `run`, `list`), no `get` | Never | Any MCP client: Claude, Codex, Cursor, Desktop | Small: reuses A's core | **Build with A** |
| G. Per-request approval on the phone (push, passkey to approve) | Never | Out-of-policy or high-risk calls | Medium | Second, for new rules and spends |

Placeholder format: `hp_` + key name + random part, unique per session (`hp_OPENAI_7Kq...`). It is not a secret: it
can appear in transcripts, logs and cloud sessions. It only means something to the proxy that issued it.

## What the proxy must do (acceptance tests)

1. Swap only in the header named by the rule, only for the bound host over TLS the proxy itself verified.
2. Refuse a placeholder seen anywhere else (body, URL, query, another header, another host) and log it.
3. Scrub the real value from responses before the agent sees them.
4. Read keys from the broker over a pipe, never from env or argv; hardened runtime so no debugger attach.
5. Bind to loopback (or a unix socket); in relay mode require the relay credential on every request.
6. Leak check with a planted value: zero hits across transcripts, proxy logs, a network capture of the
   agent-to-proxy leg, and the agent's environment; positive control finds the value in the proxy-to-API leg
   inside TLS only (checked with a local test server, not a real API).
