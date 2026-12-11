# Import format catalog and fixture corpus

Data for the widened importer (P21, import spec sections 13 to 21; the spec lives at
`/mnt/project-files/specs/import-spec.md` in the project library). This folder holds no value of any kind: fixtures
are templates, filled with made-up values at run time.

| Path | What |
| --- | --- |
| `catalog/formats.json` | Every source the importer knows or plans: app, family, tier (who it helps most), route (direct, cli, file, qr, keychain), status (built, planned, cannot), the sniff rule, the parser and, for CSV apps, the column map. Facts still to confirm on a Mac are listed under `verify` |
| `fixtures/templates/*.tmpl` | 60 templates, each a made-up version of one export or one CLI output. Line one is a `#! fixture` marker, so no committed file starts with an export header (the mod's export guard would refuse an agent that reads it) |
| `fixtures/expected.json` | Per fixture: the file name to write, the pack step (ZIP, Google Authenticator transfer, magic bytes), what sniffing must return, and the items the parser must give, by token |
| `tools/importref.py` | A small reference sniffer and parser in Python. The Swift parsers in `native/Sources/VaultCore/Import` are the product; when they disagree on a fixture, the fixture says which is wrong |
| `tools/check.py` | The checks below |

## Run

```
scripts/importformatcheck                                # everything, exit 1 on any failure
python3 -I importer/tools/check.py --dump                 # per fixture: sniff result, item kinds and counts
python3 -I importer/tools/check.py --fill /tmp/hp-import  # filled files (0700 folder) and /tmp/hp-import.values.json (0600)
```

`check.py` checks:

1. Catalog sanity: unique ids, known families, routes and statuses, every parser exists, every fixture is listed
   under its format and every template is used.
2. Parity with the Swift reader table (`Readers/ImportReader.swift`): each `ImportFormat` case has a catalog entry
   marked built; each reader in `ImportReaders.all` names a built catalog row by `catalogID` with the same format case;
   no reader is left out of the table; every built row has a reader (a browser read in place and the encrypted
   Bitwarden export excepted); each literal CSV signature in a reader is one of the catalog's headers.
3. The corpus: each fixture filled three times with new values; sniffing gives exactly the expected format (or
   nothing, for formats reached by route or by the user's choice); the parsed items equal `expected.json` in any
   order; the count of items left out matches. Mismatch messages show token names, never values.
4. Repo clean: no file here holds a key shape (the scanner's shape table), and no file name or fixture path matches
   the mod's export-name guard (`EXPORT_NAME` in `hooks/register.tsx`, read from there), so the Mac can stage, move
   and fill the corpus.

It also prints reports for the Mac thread, which are information, not failures: exports that the reader table (modelled
in Python; `ImportCorpusTests` is the real check) would read as the wrong format, CSV exports the mod's agent guard does
not refuse yet, and whether `ImportCatalogData.swift` still matches `formats.json`.

`ImportCatalogData.swift`, the catalog compiled into VaultCore, is generated:

```
python3 -I importer/tools/check.py --swift-catalog > native/Sources/VaultCore/Import/ImportCatalogData.swift
```

## Template tokens

`{{ID:GENERATOR}}` makes a value, `{{ID}}` repeats it, `|ENCODING` encodes either. In `expected.json`, `$ID` stands
for the value.

| Generator | Makes |
| --- | --- |
| `user`, `email`, `host`, `word`, `note` | `fixture-amber123`, `fixture.amber123@example.test`, `amber123.example.test`, `Amber123`, a one-line note |
| `base32:N` | A one-time code secret |
| `card`, `digits:N`, `hex:N`, `iban` | A Luhn-valid test card number on the 400000 test range, digits, hex, a test IBAN |
| `shape:KIND@PREFIX`, `password:N`, `password-esc:N`, `password-utf8:N`, `random:N`, `uuid`, `pem:...` | From the scanner's reference (`scanner/tools/scanref.py`) |

Encodings: `b64`, `json`, `xml`, `csv` (quoted, quotes doubled), `pct`, `lower`, `spaced` (base32 in groups of four, lower case).

## Adding a source

1. Add the entry to `catalog/formats.json`. A CSV app usually needs only a `detect` header and a `map`.
2. Write a template from the app's documented format, with made-up values only. Never copy a real export, even
   your own: a real export is a plaintext file of passwords and must not pass through an agent.
3. Add the fixture to `expected.json` and run `scripts/importformatcheck`.
4. The Swift parser must give the same items for the same filled file (`ImportCorpusTests`, spec section 19.2).
