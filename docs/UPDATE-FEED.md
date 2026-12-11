# Update feed (M16)

An opt-in check that tells you whether a newer Hushporter exists, or whether the one you run is below the minimum
safe version. It reads one small signed file. It never downloads or installs anything: updating stays
`./install.sh` from the Hushporter folder.

## State of this build

Inert. The binary has no feed key and no feed address (`UpdateFeed.pinnedFeedKeysBase64` and
`UpdateFeed.feedURLString` in `native/Sources/VaultCore/UpdateFeed.swift` are empty), and the setting is off. With
no key the check says "No feed key set" and makes no request. Ivan supplies the key and the address (see the last
section).

## What the check does

`hushporter update check`, only when the setting is on. `hushporter update on` and `hushporter update off` both ask
for Touch ID: turning it off silences the minimum-safe signal, so an agent cannot do that quietly either.

- One GET of the feed address. https only, no query string, no cookies, no cache, no proxy, system trust only, no
  redirects (a redirect counts as a failure), body read up to 64 KB, 15 s idle and 30 s in all.
- The exact request, as recorded on a loopback listener by `theRequestCarriesOnlyFixedHeaders`:

  ```
  GET /PATH HTTP/1.1
  Host: HOST
  Cache-Control: no-cache
  Accept: application/json
  User-Agent: hushporter-update-check
  Accept-Language: en
  Accept-Encoding: gzip, deflate
  Connection: keep-alive
  ```

  User-Agent, Accept and Accept-Language are fixed by Hushporter, so the request names no program version, system
  version or locale. Cache-Control, Accept-Encoding and Connection are URLSession's.
- It sends no key, no vault data, no version and no identifier. The server learns what any GET shows: the address and
  the time. The installed version is compared locally.
- The answer is one of: up to date, update available (version and notes address), below the minimum safe version,
  or refused (with the reason). Exit code 0, 0, 3 and 2.

## Format

The feed file is a JSON envelope:

```json
{ "payload": "BASE64 of the payload bytes", "signature": "BASE64 of 64 bytes" }
```

The signature is Ed25519 over the ASCII prefix `hushporter-update-feed-v1` plus a newline, followed by the exact
payload bytes (before base64). Signing the bytes means nothing is canonicalised; the prefix keeps a signature made for
another purpose from being valid here. Each public key is 32 raw bytes, base64. Up to three are compiled into the
binary (`pinnedFeedKeysBase64`), and a feed is valid when any one of them verifies it, so a lost or leaked key can be
retired by signing with the spare and shipping a build without the old key.

The payload is UTF-8 JSON:

```json
{
  "format": 1,
  "issuedAt": "2026-12-08T10:00:00Z",
  "expiresAt": "2027-01-08T10:00:00Z",
  "latest": "0.6.0",
  "minimumSafe": "0.5.1",
  "artifacts": [ { "name": "hushporter-0.6.0.zip", "sha256": "64 lowercase hex characters" } ],
  "notesURL": "https://example.org/hushporter/0.6.0"
}
```

Rules on the payload: `format` is 1; dates are ISO 8601 and `expiresAt` is after `issuedAt` by at most 90 days (expiry
is the only defence against a frozen feed, so the verifier caps it); versions are 1 to 4 dotted parts of 1 to 9 ASCII
digits each; an optional pre-release follows a hyphen (`0.5.0-rc.2`, which sorts below `0.5.0`); `minimumSafe` is not above `latest`;
at most 32 artifacts, each a plain file name and a SHA-256; `notesURL` is a plain https address with no query,
credentials or fragment. The artifact list is carried and validated for the installer to use; the check itself does
not download them.

## What is refused

| Case | Result |
| --- | --- |
| Wrong key, tampered byte, signature for another purpose | refused: signature |
| Not JSON, wrong envelope, wrong format number, bad field | refused: malformed |
| Body over 64 KB | refused: oversized |
| `expiresAt` in the past | refused: expired |
| `expiresAt` more than 90 days after `issuedAt` | refused: malformed |
| `issuedAt` more than a day ahead of this clock | refused: dated in the future |
| `issuedAt` older than the last accepted feed | refused: stale (replay of an old feed), unless the next row applies |
| `latest` below the installed version | up to date; a lower version is never offered |
| HTTP error, redirect | refused: could not be fetched (the status number only) |
| Network error, timeout | refused: could not be fetched ("the connection failed or timed out", a fixed phrase) |
| Installed version below `minimumSafe` | below the minimum safe version (the kill-switch signal), even when the feed is stale |

The last accepted feed is remembered in `~/Library/Application Support/Hushporter/update-state.json`: issued-at,
latest and minimum safe version, nothing else. It is saved only after a feed is accepted, never from a stale one. Any
program of the user can write that file, so only its issued-at is read, and only to decide staleness: a minimum safe
version that a signed, unexpired feed states is true however old the feed is (minimum safe only goes up), so it is
reported before the stale check. A saved issued-at more than a day ahead of the clock is ignored.

## Kill switch

The mod's own check (`MIN_SAFE_HELPER` in `hooks/register.tsx`) is a constant released with the mod and is not read
from the feed. The feed's `minimumSafe` is exposed by `update check` (exit code 3) and kept in the state file. Having
the mod read it is a later step and is not wired.

## What Ivan does later

1. Key ceremony: on a machine he trusts, make two Ed25519 key pairs, a current one and a spare. Keep both private
   halves offline (not in the keychain this tool uses, not in the repo), the spare apart from the current one and never
   used until the current one is lost or leaked. Paste both public halves as base64 into
   `UpdateFeed.pinnedFeedKeysBase64`.
2. Decide where the feed is hosted and set `UpdateFeed.feedURLString` (https, no query).
3. Sign and publish a feed file per release in the format above (a small signing script is not written; it needs the
   private key, so it belongs to the ceremony). Pick `expiresAt` far enough ahead to survive a missed release, at most
   90 days after `issuedAt`, so re-sign at least every 90 days; raise `issuedAt` on every new feed.
4. Release a build with the key and address, then turn the setting on with `hushporter update on`.

Losing or leaking the current key: sign with the spare, ship a build that pins the spare plus a new spare, and stop
using the old key. Losing both private keys means shipping a new build with new keys; the check cannot rotate keys by
itself.
