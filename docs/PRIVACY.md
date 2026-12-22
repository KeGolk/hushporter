# Privacy

What Hushporter sends over the network, and what it keeps on your Mac. Every statement here was read out of the code
at the commit named at the bottom; the list of places to check is in [How this was checked](#how-this-was-checked).
If something is not listed, we did not find it, and we do not claim more than that.

## The short version

- Hushporter has no account, no server of its own and no telemetry. It sends nothing to the maintainer or to any
  analytics or crash-report service. We searched the code for such calls and found none. The one optional call of
  that kind is the update check, which is off unless you turn it on (see Updates).
- Your keys, passwords and rules are never uploaded anywhere by Hushporter. A key value leaves your Mac in one case:
  when an agent's request goes through the gate or `hushporter check NAME`, and the value is sent to that key's own
  host over TLS, in the header its rule names.
- Everything else Hushporter sends is a lookup you can switch off or never trigger (below).

## What goes over the network

| What | To where | What is sent | When |
| --- | --- | --- | --- |
| A key used through the gate or the MCP server | The host the key's rule names, port 443, over TLS checked against the macOS system roots | The agent's request (method, path, headers, body) with the real value placed in the header the rule names | Each time an agent makes a request that the rule allows. The agent sees only a placeholder. |
| `hushporter check NAME` | The first host of that key's rule | One GET request carrying the key | Only when you run it, after Touch ID |
| Token minting (OAuth refresh, client credentials, GitHub App) | The token URL stored in that key's rule | The refresh token, client secret or a signed app JWT, as that provider's protocol asks | Only for keys set up for minting, when a token is needed |
| `hushporter connect github` | `github.com` (device code and token endpoints) | The OAuth client id you gave, the scope, and the device code | Only when you run it |
| Password health check, public lists | `api.2fa.directory`, `raw.githubusercontent.com` (two lists), `haveibeenpwned.com` (breach list) | A plain GET for each list. The request names no account and no password. | Each list at most once a week, when a health check runs |
| Password health check, Pwned Passwords | `api.pwnedpasswords.com` | The first 5 hex characters of the SHA-1 of each login password, padded. The rest of the hash and the password stay on your Mac. | Each health check that has logins to test |
| Password health check, breached accounts | `haveibeenpwned.com` | Your account email address in the URL and your own HIBP API key in a header | Only if you stored an HIBP key under the name `HIBP_API_KEY` |
| Cloudflare operations window | `api.cloudflare.com` | The calls that feature makes, with the Cloudflare token you stored | Only when you use that feature |
| Postgres gate | The database host and port in the key's rule | The database login, completed by the gate, then the session | Only when you start a Postgres gate |
| `hushporter claude` | `api.anthropic.com`, through the gate | Claude Code's own requests, with your Anthropic key placed by the gate | Only when you start Claude Code that way |
| Relay mode (`hushporter gate --relay`) | Listens on all interfaces, port you choose | Nothing leaves on its own. Clients that hold a relay token can send it requests. | Only when you start the gate with `--relay` |

The requests Hushporter makes itself (the health check, token minting, `check NAME`, `connect`, the Cloudflare
window) ignore any system proxy and trust only the macOS system roots. The gate does the same for forwards. A request
that carries a key or a token is not allowed to follow a redirect, so the value cannot be handed on to a second host;
the gate returns a redirect to the agent instead of following it. The health check sends the user agent
`hushporter-health-check`, and each server you contact sees your IP address, as with any web request.

### Health check: when it runs

The health check runs when you open the Hushporter window with the vault unlocked, at most once a day, unless the
password source is set to "keychain only" or you turn off "check on open" in Preferences. `hushporter check` runs it by
hand. Without a Bitwarden session the logins are skipped, but the public lists are still fetched.

### Opened in your browser

A few buttons open a page in your default browser: a provider's device-code page, a site's change-password page,
a 2FA guide. They are opened only when you click, and Hushporter sends nothing to those sites itself.

### Software you already run

Hushporter starts the Bitwarden CLI (`bw`) to read items you point it at. `bw` talks to your Bitwarden server (or
bitwarden.com) by its own rules; Hushporter makes no connection to Bitwarden. The browser extension fills a login on
the page you are on, in your browser, after Touch ID. Programs you give a key to (`hushporter run`) make their own
connections.

### Updates

The update check is off by default and asks for Touch ID to turn on or off (`hushporter update on|off`). It runs only
when you type `hushporter update check`. This build has no feed key and no feed address, so even when turned on it
makes no request. Once a build carries them, the check makes one GET of one signed file over https, with a fixed
User-Agent (`hushporter-update-check`), a fixed `Accept-Language: en`, no cookies and no query string: the server
learns the address and the time, not your version, your system or your language. It downloads and installs nothing;
updating stays `./install.sh`. It stores the last accepted feed's date and version numbers in
`~/Library/Application Support/Hushporter/update-state.json`. The format and the exact request are in
`docs/UPDATE-FEED.md`.

### What stays on the Mac

These listen only on your Mac, and send nothing out:

- The gate and the approval cards listen on `127.0.0.1` (unless you pass `--relay`).
- An approval card shows the reason as the agent typed it, not masked. It goes to the approver that is set, which is
  Hushporter's own panel on this machine. A notification command you set gets the reason masked (since 1.0.3) and may
  send it on.
- The MCP server talks to the gate on `127.0.0.1` and to the helper over a pipe.
- The ssh-agent and the browser-fill host use unix sockets in `~/.local/state/hushporter`.
- The password-export parser runs in a macOS sandbox that allows no network and no file access.
- The Claude Code mod and the browser extension make no network calls of their own.

## What is stored on your Mac

Names, never values, unless stated.

| Place | What it holds |
| --- | --- |
| Login keychain, service `hushporter` | Each key's value, the policy (rules per key: hosts, programs, limits), the item store's root key and counter, the receipt key, and other internal items whose names start with an underscore. Only the signed Hushporter build can read them without a prompt. |
| `~/Library/Application Support/Hushporter/store` | The encrypted item store. Its root key is in the keychain. A plain manifest says how many items it holds and their sizes, not what they are. |
| `~/Library/Application Support/Hushporter/Import.noindex` | Holds a password-manager export for the short time an import takes. Mode 0700, kept out of Spotlight and backups; the import deletes the file when it is done. |
| `~/.local/state/hushporter/audit.jsonl` | One line per event: time, event kind (run, store, unlock, check, rule and so on), key name, program, the command line of the program a key was given to (first 400 characters), outcome and reason. Since 1.0.3 known token shapes are masked in the program, the command line and the reason before a line is written, and so are the values of the keys a run uses once it has them. A secret of another form that someone types into a command stays in the line, and lines written by older versions are not cleaned. Chained by hash so a removed line shows. |
| `~/.local/state/hushporter/gate/` | The running gate's state: `manifest.json` (port, key names, placeholders), `audit.log` (method, host, path, key name, status, reason; placeholders masked), `receipts.jsonl` (one value-free decision line per request, chained by HMAC) and the head of that chain. A throwaway CA appears here only in interception mode and is deleted with the gate. |
| `~/.local/state/hushporter/health.json` | Health report: login names, usernames, domains and finding names. No passwords, mode 0600. |
| `~/.local/state/hushporter/data/` | The public lists from the health check, as downloaded. |
| `~/.local/state/hushporter/accounts/` | Your own notes: pasted breach lists per email, and the change-password checklist. |
| `~/.local/state/hushporter/` (other) | Small files: `team.json`, `honey.json`, `fingerprints.json`, `apis/` (imported API descriptions), `mcp-pending/`, `app.pid`. |
| `/usr/local/libexec/hushporter/` | The installed programs, the mod, the browser extension, `zxcvbn.js` and, after the next install, `SHA256SUMS`. Root-owned. |
| `~/Library/LaunchAgents/hushporter.app.plist` | The login item that starts the menu bar app. |

Hushporter never writes a key value or a password into receipts, audit lines or the health report itself; the limits for
text that someone types are in the rows above. If you find one in any of them,
that is a security bug: report it as [SECURITY.md](../SECURITY.md) says. Remove the state folder at any time; the
vault itself is in the keychain, not in that folder.

## How this was checked

On commit `8e646e3` plus the trust-pack changes, by searching `native/`, `egress/`, `mcp/`, `hooks/`, `plugins/` and
`browser/` for `URLSession`, `URLRequest`, `NWConnection`, `NWListener`, `socket(`, `connect(`, `bind(`, `listen(`,
`fetch`, `http://` and `https://`, and for telemetry, analytics and update words. Test-only code (`#if DEBUG`, test
folders) is left out. Network paths and where they are:

| Path | Where in the code |
| --- | --- |
| Health check fetch, no proxy, no cookies | `native/Sources/VaultCore/Fetch.swift:9-22` |
| The five public lists | `native/Sources/hushporter/Check.swift:15-19`, weekly rule `Check.swift:103` |
| HIBP breached accounts, key and email | `native/Sources/hushporter/Check.swift:124` |
| Update check (opt-in, off by default) | `native/Sources/VaultCore/UpdateFeed.swift:254` |
| Pwned Passwords, 5-character prefix, padded | `native/Sources/hushporter/Check.swift:146-154` |
| When the check runs (window open, once a day, `checkOnOpen`) | `native/Sources/hushporter/App.swift:137-144`, `native/Sources/hushporter/Status.swift:70`, `native/Sources/VaultCore/Policy.swift:50,67` |
| Gate forward to `https://<bound host>` | `egress/Sources/GateCore/Server.swift:398-404`, session `Server.swift:580-589`, redirects not followed `Server.swift:538` |
| Port 443 only, for the MCP route | `mcp/Sources/MCPCore/MCP.swift:231` |
| Token minting | `egress/Sources/GateCore/Server.swift:137-146`, `egress/Sources/GateCore/Mint.swift:63-64` |
| `check NAME` probe | `native/Sources/hushporter/main.swift:206-249` |
| GitHub device flow | `native/Sources/hushporter/ConnectCommand.swift:45-65`, `native/Sources/VaultCore/DeviceFlow.swift:15-16` |
| Postgres upstream | `egress/Sources/GateCore/PostgresGate.swift:222` |
| `hushporter claude` through the gate | `native/Sources/hushporter/ClaudeLauncher.swift:28,60` |
| Gate listen address, loopback unless relay | `egress/Sources/GateCore/Server.swift:111-120`, `native/Sources/hushporter/Broker.swift:227,246` |
| Local only: approval listener | `native/Sources/VaultCore/ApproverListener.swift:37` |
| Local only: gate probes | `native/Sources/VaultCore/GateProbe.swift:13`, `native/Sources/hushporter/ReceiptReset.swift:46`, `egress/Sources/hushporter-gate/main.swift:111` |
| Local only: MCP to gate | `mcp/Sources/MCPCore/MCP.swift:201,238`, `mcp/Sources/hushporter-mcp/StandinAdapter.swift:64` |
| Local only: unix sockets | `native/Sources/hushporter/SSHAgentCommand.swift:28-29`, `native/Sources/hushporter/BrowserCommand.swift:86-87` |
| Sandbox with no network | `native/Sources/hushporter-import-helper/main.swift:28` |
| No network in the mod, the extension, the executor plugin | `hooks/register.tsx` (no fetch), `browser/chrome/background.js:76` (native messaging only), `plugins/executor/src/index.ts:39` (loopback URL) |
| Bitwarden CLI found and trusted by file | `native/Sources/hushporter/Sources.swift:30-49` |

What this check cannot prove: what programs you start with `hushporter run` do on their own, what the services above
do with what they receive (read their policies), and what a later version adds. The privacy page is rechecked with each
release, and the "when" and "what is sent" columns are the places to look first if a release changes a network path.
