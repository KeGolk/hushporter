# Security policy

Hushporter holds other people's passwords and keys. A security report comes before every other piece of work.

## Report a vulnerability

Never open a public issue, pull request or discussion for a security problem, and never paste a real password, key
or token anywhere. Use a made-up value; a planted random value is the best proof of concept.

- **On GitHub:** open the repository's **Security** tab and choose **Report a vulnerability**
  ([direct link](https://github.com/KeGolk/hushporter/security/advisories/new)). The report is a private advisory
  that only the maintainer and you can see.
- **By email:** security@ivanm.dev. Use it while the repository is private (GitHub offers private reporting on public
  repositories only) or whenever GitHub is not an option. Send a summary first; the details follow over a channel you
  both agree on.
- **Include:** the macOS version, `hushporter --version`, the agent and its version if one is involved, the steps,
  what you expected and what happened. Say whether a value, a placeholder or an approval was exposed, and where it
  ended up (a transcript, a log, a file, the network).

## What happens next

| Step | Promise |
| --- | --- |
| First answer | Within 7 days, usually within 72 hours |
| Triage and severity (CVSS 4.0) | Within 7 days |
| Fix released, critical or high (a value disclosed, an approval bypassed) | Within 14 days |
| Fix released, medium or low | Within 60 days |
| Advisory and CVE | With the fix, or 90 days after the report, whichever comes first |

Every fix comes with a test that failed on the old code, and a planted-value leak check when it touches how values
are handled. A fix for a security bug in the helper also raises the minimum version the mod accepts, so an older
helper is refused rather than used quietly. You are credited in the advisory unless you ask not to be. There is no
bounty budget today.

## In scope

- A stored value, or a usable placeholder, reaching an agent, a transcript, a log, argv, disk, another user, or the
  network anywhere but the key's bound host. That includes an encoding the scrubber misses.
- A panel that shows a command, program, host or request other than the real one, or an approval granted without
  the person's Touch ID or Mac password.
- A program other than the real sudo, ssh or git getting a password panel.
- A rule widened without Touch ID, or a key used outside its rule (programs, hosts, methods, paths, hours, quota).
- Code run inside an installed Hushporter program, or the program, mod or browser extension replaced without an
  administrator prompt.
- The mod letting through a command that prints a stored secret or reads a password export.
- An import file escaping the sandboxed parser, or a store change (a deleted, swapped or rolled-back item) that goes
  unnoticed.

## Out of scope

- A secret a person types into the chat themselves.
- Malware already running as root, or physical access to an unlocked Mac.
- The limits stated in the [README](README.md#security-model): a process running as you can delete vault items (not
  read them), a key given to a program sits in that program's environment while it runs, and a person can answer
  macOS's own keychain prompt with Allow.

## Supported versions

Only the latest release gets fixes. Update with `./install.sh` on a Mac, or with the newest archive on Linux and Windows.

## How Hushporter is kept safe

The threat model is in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), the release gate and response process in
[MAINTENANCE.md](MAINTENANCE.md), and every security-relevant change in the [changelog](CHANGELOG.md).
