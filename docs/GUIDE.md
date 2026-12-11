# Hushporter user guide

Hushporter lets Claude (and other agents) use your passwords and API keys without seeing them. Keys live in your login
keychain, bound to the signed Hushporter program. When an agent needs one, a Hushporter panel shows you what is asking
and for what; you approve with Touch ID, and the key goes straight to the program that needs it.

`hushporter help` lists every command; `hushporter help COMMAND` (or `hushporter COMMAND --help`) shows one.

From a checkout, read the manual with `man ./share/man/man1/hushporter.1`.
For zsh, put the checkout’s `share/completions` directory on `fpath` before
running `compinit`. For fish, source `share/completions/hushporter.fish` from
the checkout. Both complete command names from a static list. Pressing Tab
does not start Hushporter.

## Install and update

```bash
git clone https://github.com/KeGolk/hushporter.git && cd hushporter && ./install.sh
```

`install.sh` builds and signs the programs, asks for your Mac password once, and installs them root-owned in
`/usr/local/libexec/hushporter`. On an update it first moves your vault to the new build: a panel asks
"Move your vault to a new Hushporter build?" each time. Always update with `./install.sh`, never by copying a build:
the vault opens only for the build it was moved to.

Then add the Claude Code mod from the same folder. The mod checks the installed program's version at every session:
if it is older than the oldest safe one, it refuses Hushporter commands and the session note says to run
`./install.sh`.

## Your first key

```bash
hushporter add GITHUB_TOKEN
```

Paste the value into the panel, not into the chat. A key pasted into a Claude prompt is cut out before the model sees
it. Then, in Claude, ask it to use the key by name: it runs `hushporter run GITHUB_TOKEN -- gh api user`, you touch the
sensor once, and the output comes back with any key in it replaced by `[secret GITHUB_TOKEN]`.

Say where a key may go: `hushporter rule GITHUB_TOKEN hosts api.github.com`.

## Ways an agent uses a key

| Way | For | Start with |
| --- | --- | --- |
| `run` | A command-line program | `hushporter run NAME -- program args` |
| The gate | Any SDK or MCP client that takes a base URL | `hushporter gate NAME...` (see docs/AGENTS.md) |
| MCP server | Claude Desktop, Codex, Cursor, VS Code | docs/AGENTS.md |
| Postgres | psql and drivers | `hushporter rule NAME postgres HOST USER`, then `hushporter pg NAME` |
| SSH | Signing with keys that never leave the vault | `hushporter ssh-agent` |
| Browser login | A site an agent must log into | `hushporter rule NAME login https://SITE USER`, then `hushporter fill NAME` |

### JWT bearer minting

For an OAuth JWT bearer key, use `hushporter rule NAME mint oauth_jwt_bearer TOKEN_URL CLIENT_ID [SCOPE] [--audience HTTPS_ISSUER] [--subject SUBJECT]`. Use the issuer identifier exactly as the provider gives it, including any trailing slash. Enter only public claim identifiers here. The signing key stays in the vault.

Without these flags the assertion uses the token URL as its audience and the client ID as its subject. You can set either flag separately. Running the rule again replaces its mint settings, including any previously set claims. As in earlier versions, a single word after the client ID is the positional scope. Each claim flag takes a separate value.

## Locking

The vault unlocks for the hours you choose (`hushporter hours N`, up to 24) and locks when your Mac locks or sleeps.
`hushporter lock` locks it now. While it is locked, Claude still has key shapes removed from tool output, but nothing
can use a key until you unlock.

## Safety nets

- `hushporter scan --install-hook` in a repository stops a commit or push that holds a vault value.
- `hushporter scan --agents` finds vault values in agent transcripts and stores.
- `hushporter honeytoken plant env FILE` plants a decoy; anything that touches it is stopped and you are told.
- `hushporter doctor agents` reports agent settings that weaken secret protection.
- `hushporter audit verify` checks that the log of every key use is intact.

## Backups

Run `hushporter recovery setup` on the Mac that holds your vault. Choose a recovery passphrase and save the kit code.
Keep the passphrase and the kit code separately, somewhere you can reach if you lose this Mac. Together they open a
current backup. The backup includes keys, rules and all 15 vault item types, with their fields, history, tags and
attachments.

To make a single encrypted copy, run `hushporter backup "$HOME/vault.hpbackup"` and approve the file destination
with Touch ID. Hushporter seals the file to your existing kit. You choose the passphrase during kit setup.

For regular backups, choose one or two folders during setup or add an existing folder with
`hushporter backup add-place DIR`. Run `hushporter backup` to back up to those folders now and
`hushporter backup status` to check the result. Keep a copy you can access from another Mac.

### Check a backup

Run `hushporter backup drill` in Terminal. Enter the recovery passphrase and kit code. The drill opens the newest
managed backup in each reachable configured folder and compares its contents, including items and attachment bytes,
with the current vault. A successful drill means the file opened. The summary can also report changes since the
backup. Hushporter records the result and leaves your keys and items in place.

### Move to a new Mac

1. Copy the encrypted file to the new Mac and install Hushporter. On a fresh installation, restore before setting up
   a new recovery kit.
2. For a current kit-based backup, run `hushporter restore FILE --dry-run` in Terminal. Enter the passphrase and
   kit code from the original Mac and read the proposed changes.
3. Run `hushporter restore FILE` to apply them. Review the approval card and confirm with Touch ID. A fresh, empty vault
   defaults to a whole-vault restore. A populated vault using the same kit defaults to adding missing entries. If the
   destination has a different kit, the command stops and explains the separate choice.
4. Choose backup folders on the new Mac. Reconnect your agents with `hushporter agents connect` if you use them.

```mermaid
flowchart TD
    accTitle: Moving a current Hushporter backup to a new Mac
    accDescr: The old Mac seals a file to its recovery kit. On the new Mac, the file, original passphrase and kit code open a preview. Touch ID approves the restore.
    old["Old Mac with recovery kit"] --> file["Encrypted backup file"]
    file --> preview["Preview on the new Mac"]
    credentials["Original passphrase and kit code"] --> preview
    preview --> approval["Review the restore and approve with Touch ID"]
    approval --> restored["Keys, rules, vault items and attachments"]
```

Older passphrase-only backups contain keys and policy. Their restore uses the original passphrase and copies valid
keys and their matching rules. The recovery-kit steps above apply to current backups.

## Uninstall

If you connected MCP clients with Hushporter, run `hushporter agents connect --undo` to remove those connections.
Run `hushporter uninstall --dry-run` to list what Hushporter finds on this Mac. Run `hushporter uninstall` to
review the list and approve removal with Touch ID. Removing the installed programs can also require your Mac password.

The default keeps Hushporter's keychain entries. To see what explicit vault deletion would include, run
`hushporter uninstall --dry-run --delete-vault`. The `--delete-vault` option on an actual uninstall also removes
the keychain entries, including the key needed to open the encrypted item store. Verify a backup and keep both
recovery credentials before choosing it.

See also [Troubleshooting](TROUBLESHOOTING.md) and the [FAQ](FAQ.md).
