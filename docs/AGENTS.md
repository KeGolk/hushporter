# Using Hushporter from an agent

Two ways in, both value-free for the agent:

- **MCP server** `hushporter-mcp`: tools `list_keys`, `http_request` (through the gate), `request_key` (opens the masked
  key-entry panel) and `run_with_keys` (through the broker). No tool returns a value. Works in any MCP client.
- **Base-URL mode**: the agent's SDK or CLI talks to `http://127.0.0.1:8899/<host>/...` with a placeholder as its
  key. Works for anything with a base-URL setting (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, most SDKs).

Both need the gate running with the keys you choose:

```bash
hushporter gate OPENAI GITHUB_TOKEN
```

The first start asks for Touch ID. Hosts, header shape and scopes come from each key's rule (`hushporter rule NAME
hosts api.openai.com`), never from the command line. The gate writes, with no values in either file:

- `~/.local/state/hushporter/gate/env`: `export OPENAI_API_KEY=hp_OPENAI_…` and `export OPENAI_BASE_URL=…`
- `~/.local/state/hushporter/gate/manifest.json`: names, placeholders, hosts, for the MCP server

Status (2026-10-24): `./install.sh` installs `hushporter-gate` and, from the next install on, `hushporter-mcp` to
`/usr/local/libexec/hushporter/`. Installs before that one have no `hushporter-mcp`; run `./install.sh` again.

Codex CLI is also bundled with the ChatGPT app at `/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex`.

## Asking for a pass

Ask from the agent that needs access. For example, `hushporter pass 15m` requests a 15-minute pass. The other
durations are `1h` and `4h`. The user approves the start in the menu bar app. A use pass covers GET and HEAD cards
and keys for already approved programs. The user can also allow writes in the start panel for at most the first hour. The budgets are 500 requests in all and up to 50 writes. Key rules
still apply. `hushporter pass status` shows use and `hushporter pass end` ends the pass early.

With Allow full passes enabled, `hushporter pass full 30m` asks for a 30-minute full pass. The other durations
are `15m` and `1h`. One approval covers up to 20 eligible vault changes by that agent’s process tree. Widening an
existing key still needs a separate approval. The end summary offers Undo for vault changes. Requests already sent
stay in effect.

## MCP over standard input and output

A client using revision 2026-07-28 can call `server/discover` or go straight to
`tools/list` and `tools/call`. Each request puts its protocol version and client
capabilities in `params._meta`. Discovery returns the supported versions, the
server identity and its tools capability. A client receiving error `-32022`
can choose one of the versions in `error.data.supported`. Clients using
2025-06-18 can still start with `initialize`.
[Protocol version negotiation](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)

## Claude Code (terminal and desktop app)

```bash
claude mcp add --scope user hushporter -- /usr/local/libexec/hushporter/hushporter-mcp
```

Then in a session: "use list_keys, then call the GitHub API for my user". For base-URL mode in the Bash tool,
`source ~/.local/state/hushporter/gate/env` first.

Claude Code also has its own sandbox masking (`credentials.envVars` with `"mode": "mask"`). That needs the real
value in Claude's environment first; Hushporter keeps it out of every environment, so prefer the gate. A bridge
that feeds `mask` from the vault is ROADMAP S5.

### Claude Code's own Anthropic key (`hushporter claude`)

Claude Code runs any command it is given, so it never gets the Anthropic key itself. Set it up once, then start it
through the launcher (the same arguments as `claude`):

```bash
hushporter rule ANTHROPIC_API_KEY hosts api.anthropic.com
hushporter rule ANTHROPIC_API_KEY header x-api-key
hushporter rule ANTHROPIC_API_KEY format '{value}'
hushporter rule ANTHROPIC_API_KEY body-handles pass
hushporter gate ANTHROPIC_API_KEY
hushporter claude -p "..."
```

`hushporter claude` starts the `claude` on PATH only if it is Claude Code as Anthropic signed it, with
ANTHROPIC_BASE_URL at the gate and the gate's placeholder in ANTHROPIC_API_KEY; the gate puts the value in x-api-key.
`body-handles pass` is needed because Claude Code's request body is its transcript: when a command prints its
environment, the placeholder is in every later request, and the gate passes it there as it is, never swapped. To let
only Claude Code use the gate, add it to the gate's peers by its signature, which survives updates (its file is named
by its version): `signed:Q6L2SF6YDW:com.anthropic.claude-code`.

What the peer check means here (E0, by design): a peer matches a process or any of its ancestors, so every command
Claude Code runs (its Bash tool, an agent's curl, an MCP server it starts) can use the key through the gate, within the
key's hosts, paths and limits. None of them can read the value. A process with no allowed program above it is refused.

## Codex CLI

`~/.codex/config.toml`:

```toml
[mcp_servers.hushporter]
command = "/usr/local/libexec/hushporter/hushporter-mcp"
```

## Cursor

`~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

```json
{ "mcpServers": { "hushporter": { "command": "/usr/local/libexec/hushporter/hushporter-mcp" } } }
```

The desktop app and the `cursor-agent` CLI both read this file. Headless `cursor-agent -p` needs `--force` to call
MCP tools; without it every tool call is rejected at approval.

## Claude Desktop

`~/Library/Application Support/Claude/claude_desktop_config.json`, under `mcpServers`: the same entry as Cursor.

## VS Code (Copilot agent mode)

`~/Library/Application Support/Code/User/mcp.json`:

```json
{ "servers": { "hushporter": { "type": "stdio", "command": "/usr/local/libexec/hushporter/hushporter-mcp" } } }
```

## Placeholders, SDK checks and secret scanners (N1)

A placeholder is a Stand-in handle: `sti1_NAME_` plus 24 random characters and a 6-character check (a key name with
lowercase letters or a leading `_` keeps the older `hp_NAME_` plus 24). Some SDKs refuse a key that lacks its
provider's prefix; give the placeholder one with `hushporter rule NAME placeholder-prefix sk-proj-` (up to 16 letters,
digits, `-` or `_`). The gate still finds the `sti1_NAME_...` part. A placeholder is not a secret, so tell your scanner to skip it, for
gitleaks in `.gitleaks.toml`:

```toml
[allowlist]
regexes = ['''sti1_[A-Z][A-Z0-9_]{0,63}_[A-Za-z0-9]{30}''', '''hp_[A-Za-z0-9_]+?_[A-Za-z0-9]{24}''']
```

## Any MCP client: smoke test

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | /usr/local/libexec/hushporter/hushporter-mcp
```

Expect two JSON lines, the second listing exactly `list_keys`, `http_request`, `request_key`, `run_with_keys`.

A call with a key that asks for approval needs its client to stay: when the input closes before the answer, the call is
dropped and nothing is sent.

## Cloud sessions and servers (relay, ROADMAP S1)

A cloud agent holds only placeholders and a relay token; the real value stays on the Mac.

1. Make a relay token (32+ random characters) and keep it in the vault: `hushporter add GATE_RELAY_TOKEN`.
2. `hushporter gate --relay OPENAI` listens on all interfaces and requires `X-Hushporter-Relay: <token>` on every
   request (the gate refuses a non-loopback listen without a token file).
3. Publish the port through your own tunnel (for example a Cloudflare Tunnel route with an Access policy that
   accepts a service token), never as an open port.
4. In the cloud environment set `OPENAI_BASE_URL=https://<your relay host>/api.openai.com/v1`,
   `OPENAI_API_KEY=<placeholder from the env file>`, and send the relay header (most SDKs take default headers).

What the cloud can do with what it holds: call the bound hosts, within the key's scopes, until you stop the gate
or rotate the relay token. It can never read the value. A grant can require approval for writes or for each request
within its scope. A request outside the grant is refused.

## Interception mode (ROADMAP S4)

For clients with no base-URL setting. Start the gate with `--intercept` (loopback only), then in the agent's shell:

```bash
export HTTPS_PROXY=http://127.0.0.1:8899 NODE_EXTRA_CA_CERTS=~/.local/state/hushporter/gate/ca.pem SSL_CERT_FILE=~/.local/state/hushporter/gate/ca.pem REQUESTS_CA_BUNDLE=~/.local/state/hushporter/gate/ca.pem
```

The CA is created at every gate start, lives only as long as the gate, and is never added to the keychain.
CONNECT is refused for any host not bound to a key. Clients that pin certificates will not work in this mode.

## Grant reference (what a key's policy can say)

| Field | Meaning |
| --- | --- |
| `hosts` | Hosts the value may go to; required. Normalised; anything else is refused |
| `header`, `format` | Where the placeholder goes and the header shape, default `Authorization: Bearer {value}` |
| `methods`, `pathPrefixes`, `perMinute`, `expiresAt` | Request scopes (S3). `perMinute` counts requests that went out; a refused one spends nothing |
| `quota` | Requests the key may send in all. Counted from the gate's receipt log, so a restart does not reset it |
| `env`, `baseEnv`, `basePath` | Names written to the env file for the agent |
| `signer: "sigv4"`, `accessKeyId` | AWS: the SDK signs with a placeholder secret, the gate re-signs (S8) |
| `processor: "oauth_refresh"`, `tokenURL`, `clientId` | The value is a refresh token; the gate mints access tokens (S7) |
| `processor: "github_app"`, `tokenURL`, `clientId` (app id), `mintBody` | The value is the App's PEM key; the gate mints 1 h installation tokens scoped by `mintBody` (S6) |
| `approve`, `approveWrites` | Require approval for every request or for writes only. GET and HEAD are reads |
| `alwaysAsk` | The approval card requires a fresh answer each time. The gate rejects this flag on a grant without approval. Use `hushporter rule NAME always-ask on` for a key configured to ask |

The notify command (`hushporter rule gate notify EXE`, Touch ID to set) runs as `EXE SUMMARY` and reads the approval
link as one line on its stdin. The link is never in its argv or environment, because any process can read a
command line with `ps`, and opening the link with a POST approves the request. A minimal one:

```sh
#!/bin/sh
read -r url
osascript -e 'on run a' -e 'display notification (item 1 of a) with title "Hushporter approval"' -e 'end run' "$1"
# To your phone, the link in the request body (stdin), never on a command line. Not the clipboard: agents read it.
printf '%s' "$url" | curl -s --data-binary @- "https://ntfy.sh/$(cat ~/.config/hushporter-ntfy-topic)" >/dev/null
```

Before 0.4.52 the link came as a second argument; a notify script written for that must read stdin now.
