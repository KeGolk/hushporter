# Hushporter for Linux and Windows

Status: Version 1.0.3 released (security release; 1.0.2 on 2026-12-22, 1.0.1 on 2026-12-18; first public release 1.0.0 on 2026-12-11) for Linux (`amd64`/`arm64`), Windows (`amd64`/`arm64`), and cross-testing on macOS. The Mac keeps its Swift gate (`native/` + `egress/` + `mcp/`).

The gate on these systems is the Stand-in Go swap point (`../protocol/impl-go`, package `swappoint`), wrapped by `cross/cmd/hushporter` with OS hardening, native prompt adapters, 22 open-source ecosystem connectors, `HPVAULT1` portable bundles, `HPSYNC1` cross-device sync, and `HPLIC1` offline licensing.

## What is here

- `vault/`: one file, `$XDG_DATA_HOME/hushporter/vault` (mode 0600), that holds the policy, every value and the
  receipt key, sealed with AES-256-GCM under a key Argon2id derives from the master password (t=3, 256 MiB, 4
  lanes; the costs and the format are bound into the seal). The master password was Ivan's choice (2026-12-09); a
  FIDO2 key can be added later. The agent can read the file, so the password needs at least 12 characters and a
  guess costs a quarter of a gigabyte of memory. It cannot change the policy: that is inside the seal.
- `pinentry/`: every secret and every yes is typed in GnuPG's pinentry (GNOME, Qt, GTK or terminal), started from
  a fixed path only root can change, with a cleared environment. `HUSHPORTER_PINENTRY` may name another, held to
  the same rule.
- `harden/`: the gate makes itself not dumpable and turns core files off before the vault opens, so other
  processes of the same user cannot ptrace it or read `/proc/PID/mem`.
- `gate/`: `Init` (confirm the policy, set the password, type each value) and `Unlock` plus `ServeVault`; also
  `Start` for a policy file only root can change. Underneath, the Stand-in swap point reaches real APIs over TLS
  checked against root-owned system roots, refuses to start while trust, proxy or TLS variables are set, and syncs
  every receipt before its request leaves (Stand-in SPEC 7.7 and 9).
- Approvals (Stand-in section 8): a key whose policy says `"approval": "each"` or `"writes"` gets a card per request,
  shown in pinentry with the key, method, host, path and the agent's stated reason. The gate's own approver listens
  on loopback at a random path; a policy that names another approver is refused.
- `cmd/hushporter/`: cross-platform unified CLI (`init`, `serve|gate`, `mcp`, `run`, `status`, `list`, `doctor`, `integrations`, `export`, `import`, `sync`, `license`, `version`).
- `install-linux.sh` + `packaging/hushporter-gate.service`: Linux installer and systemd user unit.
- `install.ps1` + `packaging/hushporter-gate.xml`: Windows PowerShell installer and Task Scheduler definition (`CredUIPromptForCredentialsW` / `MessageBoxW` / Gpg4win prompts + ACL process hardening).

Known limits: on X11 any program of the session can read keystrokes, pinentry's included (Wayland does not allow
it). There is no Touch ID here: a per-request approval is a pinentry yes or no.

## Phases

| Phase | What | State |
| --- | --- | --- |
| 0 | Go core ready: package API, real egress with checked TLS, policy with no secrets, synced receipts | done (Stand-in 1.0.0) |
| 1 | Linux: Argon2id vault, pinentry, `PR_SET_DUMPABLE` hardening, systemd user unit, per-request approvals | shipped in 1.0.0 |
| 2 | Windows: DPAPI/CredUI/Gpg4win prompts, DACL & mitigation hardening, `install.ps1`, Task Scheduler XML | shipped in 1.0.0 |
| 3 | Ecosystem & Sync: 22 OSS connectors, `HPVAULT1` portable bundles, `HPSYNC1` cross-device sync, `HPLIC1` licensing | shipped in 1.0.0 |

## Commands

```
(cd cross && go vet ./... && go test ./...)
```

Needs Go 1.26 or newer (`toolchain go1.27.5` in `go.mod`, the 8 December 2026 security release; `golang.org/x/crypto` v0.59.0 for Argon2id, the only
module outside the standard library). The tests that need a root-owned file (the policy, a fake pinentry, the end
to end run of the command) need root on Linux; elsewhere they skip.
