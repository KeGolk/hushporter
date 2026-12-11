# FAQ

**Does Claude ever see my key?** No. Claude uses keys by name. The value goes from your keychain to the program that
needs it, through Hushporter's own process. If that program prints it, Claude gets `[secret NAME]` instead, and the
encodings a careless API might reflect it in (base64, hex, JSON, HTML entities, percent escapes and mixtures of them)
are removed too.

**Where are my keys?** In your login keychain, as items only the signed Hushporter build can read without asking.
Nothing is written to a plain file.

**What can Claude do with a key it cannot see?** Whatever the key's rule allows: the hosts it may go to, the methods
and paths, a rate and a quota, the hours of the day. Calls outside the rule are refused, or held for your approval.

**Does it work with cloud sessions and servers?** Yes, through the relay: the cloud side holds only a placeholder and
a relay token, and the real key never leaves your Mac. See docs/AGENTS.md.

**What does Hushporter not protect against?** A program you give a key to has it in its environment while it runs.
A script running as you can delete vault items, though not read them. Software running as root can do anything. The
full list is in docs/THREAT-MODEL.md.

**Can I use my Bitwarden vault?** Yes: a key can read a Bitwarden item (`hushporter rule NAME bitwarden ITEM`). The
first use asks you to trust the `bw` program, so a swapped `bw` is refused.

**How do I move to a new Mac?** Set up the recovery kit on the old Mac and make an encrypted copy with
`hushporter backup FILE`. Copy the file to the new Mac and have the original recovery passphrase and kit code available.
On a fresh installation, preview the current backup with `hushporter restore FILE --dry-run` before creating
another kit. Run `hushporter restore FILE` and review the Touch ID card to apply the restore.
[Backup and migration steps](GUIDE.md#move-to-a-new-mac)

**What is in a backup?** Current backups include keys, rules and all 15 vault item types, including notes, cards,
logins and documents. Item fields, history, tags and attachments are included. To check the latest managed copy
in each available backup folder, run `hushporter backup drill` in Terminal with your passphrase and kit code.
[Checking a backup](GUIDE.md#check-a-backup)

**How do I remove Hushporter?** Run `hushporter uninstall --dry-run` to see what would be removed on your Mac.
The default `hushporter uninstall` asks for Touch ID and keeps your keychain entries. The `--delete-vault`
option includes those entries in removal. [Uninstall and its options](GUIDE.md#uninstall)

**I found a security problem.** See SECURITY.md.
