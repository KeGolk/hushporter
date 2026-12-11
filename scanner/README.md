# Scanner catalog and fixture corpus

Data for the S72 scanner's Find core (spec: `/mnt/project-files/plans/scanner-spec.md` in the project library). This
folder holds no value of any kind: fixtures are templates, filled with fake values at run time.

| Path | What |
| --- | --- |
| `catalog/sources.json` | The places the scanner reads (spec section 4): paths relative to `~`, parser, secret fields, cleanup recipe. `phase` is build order only; the default scan is everything (Ivan, 2026-11-10). `pathVerified` stays false until a path is checked on a real Mac with a names-only check |
| `catalog/providers.json` | One entry per `Shapes.table` kind, in the same order: provider, suggested vault name, default hosts, variants by prefix (Anthropic and OpenAI share `api key`; Stripe test keys), `liveCheck` (the first host has a `KeyProbe.paths` row), and a generator for fake values |
| `catalog/rules.json` | Name rule, literal rule, name layer thresholds, examples, references, walk limits |
| `fixtures/templates/*.tmpl` | 48 files, each a fake version of one place (`.zshrc`, `.aws/credentials`, a project `.env`, `.zsh_history`...) |
| `fixtures/expected.json` | Per template: where it goes under a throwaway HOME, and every finding the scanner must report, by token id. It must report nothing else |
| `native/Sources/VaultCore/Find/FindCatalogData.swift` | The three JSON files as Swift raw strings, so the data is inside the signed binary. Regenerate after any catalog edit; `scripts/scannercheck` fails when it is stale |
| `tools/check.py` | The checks below |
| `tools/scanref.py` | A small reference detector in Python that the corpus is checked against. The Swift Find core is the product; when they disagree on a fixture, the fixture says which is wrong |
| `tools/gen_swift.py` | Writes or checks `FindCatalogData.swift` in VaultCore |

## Run

```
scripts/scannercheck                                   # everything below, exit 1 on any failure
python3 -I scanner/tools/check.py --dump               # what the reference finds per fixture (names, kinds, token ids)
python3 -I scanner/tools/check.py --fill /tmp/fakehome # a filled fake HOME (0700) and /tmp/fakehome.values.json (0600)
python3 -I scanner/tools/gen_swift.py [--out PATH]     # regenerate the Swift file
```

`check.py` checks:

1. Parity with the Swift source: `Shapes.table` kinds and order, `AgentDoctor.secretName` and `literal` lists,
   `KeyShape.minLength`, `Gate.pattern` (Stand-in handles), `KeyProbe.paths` against every `liveCheck`.
2. Catalog sanity: unique ids and paths, known recipes and kinds, every suggested name is a `KeyName`, hosts are hosts.
3. Generators: 20 fake values per shape and variant match their own regex and are found as that kind; the near
   misses (one character short, one wrong prefix character) match no shape; each example matches its shape, so the
   example rule is what stops it.
4. The corpus: every template filled three times with new values; the findings equal `expected.json`; each finding's
   byte range, decoded (base64, docker `user:pass`, percent, JSON and TOML escapes, zsh metafied bytes), gives back
   its value; no negative token (ids starting with `n`) is found.
5. Repo clean: no file in `scanner/` holds any shape (a stand-in for gitleaks in the cloud).

## Template tokens

`{{ID:GENERATOR}}` or `{{ID:GENERATOR|ENCODING}}`. Ids starting with `n` are negatives.

| Generator | Makes |
| --- | --- |
| `shape:KIND` or `shape:KIND@PREFIX` | A value of that `Shapes` kind (variant by prefix) |
| `near-short:KIND`, `near-prefix:KIND` | One character short of the shape's minimum; one prefix character changed |
| `example:KIND` | What docs write: `sk-proj-your_key_here_xxx`, `AKIA` and sixteen `X` |
| `random:N`, `password:N`, `password-esc:N`, `password-utf8:N` | Alphanumeric; with symbols; also `"` and `\`; ending in `ć` (exercises zsh metafy) |
| `aws-secret`, `uuid`, `low-entropy:N` | AWS secret shape; a UUID; `aaaa...` |
| `pem:pkcs8\|rsa\|ec\|openssh\|openssh-enc\|encrypted-pkcs8` | A PEM block; `openssh` is a real `openssh-key-v1` structure whose cipher is `none` or `aes256-ctr` |
| `handle:NAME`, `prefixed-handle:PREFIX+NAME` | A Stand-in handle with a correct check, alone or after an N1 prefix |

Encodings: `b64`, `docker-auth` (base64 of `fixture-user:VALUE`), `pct`, `json`, `toml`. `fileEncoding: zsh-meta` in
`expected.json` metafies the whole filled file the way zsh writes history.

## Rules the reference follows (for the Find core to match)

- Confidence `structured` when a source's secret field holds it (sources.json `secretFields`); `shape` when a shape is
  found outside one; `name` when only the name rule and the name layer pass. Name findings are unticked.
- Name layer: a name whose last part ends in PASSWORD, PASSWD or PASS needs at least 8 characters (passwords are
  short); any other secret name needs 20 characters and 3.5 bits of entropy per character.
- `notSecretValues` (booleans, digits, URLs without userinfo, paths, a UUID under an `_ID` name) apply to the name layer
  only. A structured field is a secret whatever its value looks like.
- Statuses: `new` (offered), `testKey` (`sk_test_`, listed, not offered), `protected` (an encrypted private key),
  `shortLived` (a Google OAuth access token).
- The suggested name is the variable name when the field is structured or the name is secret-like, with the parent key
  in front when the name alone is generic (`stripe.secret_key` becomes `STRIPE_SECRET_KEY`); otherwise the provider's.
  AWS profiles other than `default` get `_PROFILE`; git credentials, netrc and docker auths without a provider get the host.
- `[verify]`: zsh treats bytes 0x83 to 0xA2 and NUL as meta (`scanref.metafy`); check against a real `.zsh_history`.

## The Swift Find core (native/Sources/VaultCore/Find)

`FindParsers` (byte ranges, never copies of values), `FindRules`, `FindDetect` (the finder), `SecretFinding` (the model:
path, byte range, line, kind, name, provider, confidence, status and a keyed fingerprint), `FindWalker` (the walk and the
scan), `FindCore` (the sandboxed helper's `.find` request), `FindReport` (what `hushporter find` prints). The corpus runs
through it in `FindCorpusTests` (74 of 74), through the helper, and through the command, each with a leak check.

Where it goes past or away from the Python reference (the reference stays as it is; both pass the corpus):

- A quoted value followed by a comment (`KEY="abc" # note`) gives `abc`, not the quotes and the comment.
- A private-key file is a finding only when a private key block is in it, so `id_ed25519.pub` is not one.
- A `.git/config` is read as INI (a remote URL can hold a password); other files in `.git` are not read.
- Lines over 64 KB are left to nobody: the line parsers skip them and the shape layer blanks them first.
- The private key pattern is found in one pass over the BEGIN and END lines, because the regex is lazy and a file of BEGIN lines
  with no END took minutes. A test keeps the two equal.
- Shell history, `.zsh_history` included, is read by the home walk (they are plain files in `~`), not by `--quick`.
- Agent transcripts (`agent-stores` paths) are not walked: they are F2's, with their own meaning.
- The fingerprint is the first 16 bytes of the HMAC (32 hex); the command shows the first 8. A guessable value (under 16
  characters, the zxcvbn half of `KeyShape.guessable` is the caller's) gets none, so it is never grouped or compared.
