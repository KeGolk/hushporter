# Troubleshooting

Start with `hushporter status` and `hushporter --version`. Neither prints a value.

## No panel appears

- **The command said "refused: … is not sudo, ssh or git".** Hushporter shows a password panel only to the real sudo,
  ssh and git programs, judged by the kernel's path for the process. Something else asked, or a shell called the
  helper directly. To use a key with another program, run it through `hushporter run NAME -- program`.
- **"unknown command WORD".** A word that is not a command, typed directly, gets this and the list of commands
  (before this change it fell through to the password prompt and was refused). `hushporter help` lists them.
- **Nothing at all, and the command waits.** The panel may be on another Space or display: panels have no Dock icon,
  so switch Spaces to find it. A panel closes by itself after about five minutes and the command then fails as
  cancelled (exit 77).
- **The mod says the helper is below the minimum safe version.** Run `./install.sh` from the Hushporter folder. Until
  then the mod refuses Hushporter commands on purpose.
- **In the Claude desktop app only.** Run `/hushporter` to check the mod is on; `/hushporter on` turns it back on.

## The gate will not start: "the receipt log ... does not verify"

The gate keeps a receipt for every request in `~/.local/state/hushporter/gate/receipts.jsonl`, chained under a key in
the vault, and keeps the log's head in the keychain. When a line was changed, removed or cut (by hand, by a sync tool
or a disk fault), the gate does not start: each key's quota is counted from that log, and cutting lines would give
quota back. `hushporter receipts reset` asks with Touch ID, moves the old log aside under a dated name (it is never
deleted) and lets the next gate start a new one; every key's quota starts over. The same command renews quotas on a
log that is whole. It refuses while a gate is running: stop it first.

## macOS asks for your keychain password, or whether an app may use "hushporter"

The vault opens without a prompt only for the build it was moved to. A prompt means some other program, or a build
that was not installed with `./install.sh`, is asking.

- If you did not just run a Hushporter command yourself, click **Deny**. Never click Always Allow for anything but
  Hushporter's own panel.
- If it appeared right after you built Hushporter yourself, you ran a build without the handover. Run `./install.sh`:
  it moves the vault to the new build.

## After a macOS update

Updates keep the vault, the signing identity and the install. If panels stop appearing or the keychain starts
asking:

1. `hushporter --version` works and `hushporter status` reports the vault: the install is fine; restart the Claude app.
2. `codesign -v /usr/local/libexec/hushporter/hushporter` fails, or Touch ID panels no longer open: run `./install.sh`,
   which signs and installs again and moves the vault.
3. `hushporter audit verify` checks that the use log was not changed while you were away.

## A program says its key is wrong

`hushporter check NAME` asks the key's host whether it still accepts the key (one Touch ID, no value shown). If the
key was rotated, store the new one with `hushporter add NAME`.

## Login fill does nothing

Chrome needs the extension and its native host: `hushporter browser install`, then reload the extension. The fill
only happens on the site the login is for, over HTTPS, in the tab in front.
