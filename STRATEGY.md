---
name: Hushporter
last_updated: 2026-12-11
---

# Hushporter Strategy

## Target problem

AI agents need real API keys, tokens and passwords to do real work, but anything an agent can read, an injected
prompt can send away, and anything it prints lands in transcripts, logs and vendor clouds. Every vendor now solves
a slice for its own agent (Claude Code's sandbox `mask` and cloud "network secrets", Docker Sandboxes, Infisical
Agent Vault, Bitwarden Agent Access), so the value ends up copied into several vendors' stores and the user has no
single place that decides, approves and records every use.

## Our approach

Your keys live in one place, your Mac, behind Touch ID, and never leave it: every agent (local, cloud, CI, any
vendor) gets a placeholder or a scoped, short-lived credential, and the real value is attached only at a swap
point you own, for a bound host, with an audit line and, when policy says so, your approval. Hushporter is the
vendor-neutral custodian; vendor features are clients of it, not replacements.

## Who it's for

**Primary:** The solo builder who runs several agents on a Mac - They're hiring Hushporter to let Claude Code,
Codex, Cursor and their cloud sessions use real keys all day without ever pasting one, and to know exactly which
agent used which key, where.

**Secondary:** The small team lead - They're hiring Hushporter to let agents in the cloud and CI call APIs through
a relay the team controls, so no vendor and no VM ever stores the team's keys.

## Key metrics

- **Values exposed** - planted-value leak check across transcripts, logs, network captures and env: must stay 0
  on every release (gate in MAINTENANCE.md).
- **Paste-free days** - share of agent sessions that used a key without the user typing or pasting it; from the
  local audit log, never sent anywhere.
- **Time to first protected call** - minutes from install to an agent's first API call through a placeholder;
  measured in the onboarding test.
- **Agents covered** - number of agent hosts with a tested setup doc and smoke test (Claude Code local and cloud,
  Codex, Cursor, generic MCP, CI).

## Tracks

### Local custody

The Touch ID vault, broker, askpass for sudo/ssh/git, policy and health reports; already built through 0.3.

_Why it serves the approach:_ the single place the value lives must be the hardest thing on the Mac to read.

### Swap points

The egress proxy (placeholders swapped into the bound header for the bound host, fail closed), and the relay
that lets cloud sessions and servers reach it.

_Why it serves the approach:_ this is how an agent uses a key without the program, the VM or the vendor holding it.

### Agent surfaces

MCP server with use-only tools, per-agent setup docs, the Claude Code mod, and bridges into vendor features
(feeding Claude's sandbox `mask` from the vault).

_Why it serves the approach:_ vendor neutrality only matters if every agent the user runs is wired in.

### Logins and passwords

Our own login store in the vault, built so a hostile server or store cannot weaken it, then the Mac: AutoFill in
Safari, Chrome and native apps, passkeys, and credential exchange with other managers (ROADMAP P track, picked
2026-10-28). Bitwarden becomes an import and optional sync, not the place logins live.

_Why it serves the approach:_ agents now sign in to websites, and the login store they reach through must meet the
same bar as the key vault. Leaning on Bitwarden's CLI means handing our master password to a program whose npm
build was trojaned on 2026-04-22.

### Trust and upkeep

Leak-check gate, disclosure SLA, compatibility tests on every macOS and Claude Code update, signed releases.

_Why it serves the approach:_ a custodian nobody can audit is just another place to leak from.

## Not working on

- A cloud-hosted plaintext vault run by us. Secrets are always encrypted on your own devices (`HPVAULT1`/`HPSYNC1` stay end-to-end encrypted).
- Windows and Linux native Swift GUI apps (Linux and Windows ship the Go gate, hardened prompts, ecosystem connectors, portable bundles, sync, and MCP/CLI runtime in `1.0.0`).

## Marketing

**One-liner:** Your agents use your keys. They never hold them.

**Key message:** One Touch ID vault on your Mac for every agent you run, local or cloud. Agents get placeholders;
the real key is attached only for the host you allowed, logged, and approved when you want to approve.
