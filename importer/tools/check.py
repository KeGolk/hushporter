#!/usr/bin/env python3 -I
"""Checks the import format catalog and fixture corpus. Run from anywhere: python3 -I importer/tools/check.py

  (no flag)      catalog sanity, parity with the Swift source, the corpus (each fixture filled three times, sniffed
                 and parsed by the reference), repo-clean; prints the two gap reports; exit 1 on any failure
  --fill DIR     write every filled fixture to DIR (mode 0700) and DIR.values.json (0600), for Swift tests on the Mac
  --swift-catalog  print ImportCatalogData.swift (the catalog compiled into VaultCore), generated from formats.json
  --dump         what the reference sniffs and parses per fixture: format ids, item types and counts, never values

Values are fakes made at run time and live only in memory, in DIR and in DIR.values.json.
"""
import json, os, re, sys
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importref as r

EXPECTED = json.load(open(os.path.join(r.ROOT, 'fixtures', 'expected.json'), encoding='utf-8'))
FIX = {e['id']: e for e in EXPECTED['fixtures']}
fails, notes = [], []


def fail(msg):
    fails.append(msg)


# ---------------------------------------------------------------- catalog

def catalog():
    ids = [f['id'] for f in r.CATALOG['formats']]
    for d in {i for i in ids if ids.count(i) > 1}:
        fail(f'catalog: id {d} used twice')
    fams = set(r.CATALOG['families'])
    for f in r.CATALOG['formats']:
        if f['family'] not in fams:
            fail(f'catalog: {f["id"]} has unknown family {f["family"]}')
        if f['status'] not in ('built', 'planned', 'cannot'):
            fail(f'catalog: {f["id"]} has unknown status {f["status"]}')
        if f['route'] not in ('direct', 'cli', 'file', 'qr', 'keychain'):
            fail(f'catalog: {f["id"]} has unknown route {f["route"]}')
        if f['status'] == 'cannot':
            continue
        p = f.get('parser')
        if p != 'swift-only' and p not in r.PARSERS:
            fail(f'catalog: {f["id"]} names parser {p}, which the reference does not have')
        for fx in f.get('fixtures', []):
            if fx not in FIX:
                fail(f'catalog: {f["id"]} lists fixture {fx}, which expected.json does not have')
            elif FIX[fx]['format'] != f['id']:
                fail(f'catalog: fixture {fx} belongs to {FIX[fx]["format"]}, not {f["id"]}')
        if p not in ('swift-only', None) and not f.get('fixtures') and f['id'] != 'dotenv':
            fail(f'catalog: {f["id"]} has a parser but no fixture')
        d = f.get('detect')
        if d and not any(k in d for k in ('byRoute', 'byChoice')):
            for rx in d.get('textContains', []) + ([d['textLine']] if 'textLine' in d else []) + ([d['zipEntry']] if 'zipEntry' in d else []):
                re.compile(rx)
    for fx in FIX.values():
        if fx['format'] not in r.FORMATS:
            fail(f'expected: fixture {fx["id"]} names unknown format {fx["format"]}')
        elif fx['id'] not in r.FORMATS[fx['format']].get('fixtures', []):
            fail(f'expected: fixture {fx["id"]} is not listed under its format in the catalog')
    tdir = os.path.join(r.ROOT, 'fixtures', 'templates')
    used = set()
    for fx in FIX.values():
        used |= set(fx.get('entries', {}).values()) | ({fx['template']} if fx.get('template') else set())
    for t in sorted(set(os.listdir(tdir)) - used):
        fail(f'templates: {t} is not used by any fixture')
    for t in sorted(used - set(os.listdir(tdir))):
        fail(f'templates: {t} is missing')


# ---------------------------------------------------------------- parity with the Swift source

def swift_text(path):
    return open(os.path.join(r.REPO, path), encoding='utf-8').read()


IMPORT_SRC = 'native/Sources/VaultCore/Import'
CATALOG_COPY = IMPORT_SRC + '/ImportCatalogData.swift'


def swift_cases(src):
    """The cases of `enum ImportFormat`, over as many `case` lines as it has."""
    lines = src[re.search(r'enum ImportFormat[^{]*\{', src).end():].split('\n')
    cases = []
    for ln in lines[1:]:
        t = ln.strip()
        if t.startswith('case '):
            cases += [c.strip() for c in t[5:].split(',')]
        elif t:
            break
    return cases


def swift_readers():
    """Every `struct X: ImportReader` under Import/: name, catalogID, format case, and its literal CSV signatures."""
    out = {}
    base = os.path.join(r.REPO, IMPORT_SRC)
    for dp, _, fs in os.walk(base):
        for fn in sorted(fs):
            if not fn.endswith('.swift'):
                continue
            src = open(os.path.join(dp, fn), encoding='utf-8').read()
            # Top-level declarations start in column 0; a reader's body runs to the next one.
            for chunk in re.split(r'\n(?=[A-Za-z@/])', src):
                m = re.match(r'(?:public |internal )?struct (\w+)\s*:\s*ImportReader\b', chunk)
                if not m:
                    continue
                cid = re.search(r'var catalogID: String \{\s*"([^"]+)"\s*\}', chunk)
                fmt = re.search(r'var format: ImportFormat \{\s*\.(\w+)\s*\}', chunk)
                sigs = re.findall(r'(?:let sig =|csvHeader\(head\) ==)\s*\[([^\]]*)\]', chunk)
                out[m.group(1)] = {'file': os.path.relpath(os.path.join(dp, fn), r.REPO),
                                   'id': cid and cid.group(1), 'format': fmt and fmt.group(1),
                                   'sigs': [re.findall(r'"([^"]+)"', x) for x in sigs]}
    return out


def parity():
    """The catalog and the Swift reader table are one registry (spec 15.1): each says the same thing about what is built."""
    cases = swift_cases(swift_text(IMPORT_SRC + '/ImportCore.swift'))
    table = re.search(r'static let all: \[any ImportReader\] = \[(.*?)\]', swift_text(IMPORT_SRC + '/Readers/ImportReader.swift'), re.S)
    if not table:
        fail('parity: no `ImportReaders.all` in Readers/ImportReader.swift')
        return
    registered = re.findall(r'(\w+)\(\)', table.group(1))
    readers = swift_readers()
    built = {f['swift']: f['id'] for f in r.CATALOG['formats'] if f.get('swift')}
    for c in cases:
        if c not in built:
            fail(f'parity: Swift ImportFormat.{c} has no catalog entry with "swift": "{c}"')
    for sw, fid in built.items():
        if sw not in cases:
            fail(f'parity: catalog {fid} says Swift case {sw}, which ImportFormat does not have')
        if r.FORMATS[fid]['status'] != 'built':
            fail(f'parity: {fid} is in Swift but the catalog says {r.FORMATS[fid]["status"]}')
    read_ids = set()
    for name in registered:
        rd = readers.get(name)
        if not rd or not rd['id'] or not rd['format']:
            fail(f'parity: reader {name} in ImportReaders.all has no struct with a literal catalogID and format')
            continue
        read_ids.add(rd['id'])
        f = r.FORMATS.get(rd['id'])
        if not f:
            fail(f'parity: reader {name} says catalogID {rd["id"]}, which the catalog does not have')
            continue
        if f['status'] != 'built':
            fail(f'parity: reader {name} reads {rd["id"]}, which the catalog says is {f["status"]}')
        if f.get('swift') != rd['format']:
            fail(f'parity: reader {name} is ImportFormat.{rd["format"]}, the catalog row {rd["id"]} says {f.get("swift")}')
        alts = [[c.lower() for c in alt] for alt in (f.get('detect') or {}).get('csvHeader', [])]
        for sig in rd['sigs']:
            if sig not in alts:
                fail(f'parity: reader {name} signature is not among the catalog headers of {rd["id"]}')
    for name, rd in readers.items():
        if name not in registered:
            fail(f'parity: reader {name} ({rd["file"]}) is not in ImportReaders.all')
    for f in r.CATALOG['formats']:
        if f['status'] != 'built' or f['id'] in read_ids:
            continue
        # Built without a file reader: a browser read in place, and the encrypted Bitwarden export the panel opens.
        if f['id'] not in ('chromium-direct', 'bitwarden-encrypted', 'dotenv'):
            fail(f'parity: catalog says {f["id"]} is built but no reader in ImportReaders.all names it')
    # The compiled-in copy of this catalog (ImportCatalog.swift reads it) is generated, never edited by hand.
    path = os.path.join(r.REPO, CATALOG_COPY)
    if os.path.exists(path):
        m = re.search(r'#"""\n(.*)\n"""#', open(path, encoding='utf-8').read(), re.S)
        try:
            same = m and json.loads(m.group(1)) == r.CATALOG
        except ValueError:
            same = False
        if not same:
            notes.append(f'catalog copy: {CATALOG_COPY} differs from importer/catalog/formats.json; regenerate it with '
                         f'python3 -I importer/tools/check.py --swift-catalog > {CATALOG_COPY}')


def swift_catalog():
    """ImportCatalogData.swift from formats.json, byte for byte what `--swift-catalog` prints."""
    text = open(os.path.join(r.ROOT, 'catalog', 'formats.json'), encoding='utf-8').read().rstrip('\n')
    if '"""#' in text:
        raise SystemExit('formats.json holds a raw-string terminator')
    return ('// GENERATED from importer/catalog/formats.json by `python3 -I importer/tools/check.py --swift-catalog` (import\n'
            '// spec 15.1). Regenerate, never edit by hand: the catalog is data, and `ImportCatalog` only reads it.\n'
            'enum ImportCatalogData {\n    static let json = #"""\n' + text + '\n"""#\n}\n')


# ---------------------------------------------------------------- the corpus

def resolve(v, values):
    if isinstance(v, str):
        return re.sub(r'\$([a-z][a-z0-9]*)', lambda m: values[m.group(1)] if m.group(1) in values else m.group(0), v)
    if isinstance(v, list):
        return [resolve(x, values) for x in v]
    if isinstance(v, dict):
        return {k: resolve(x, values) for k, x in v.items()}
    return v


def norm(it):
    out = {'type': it['type'], 'title': it['title'], 'urls': it.get('urls', []), 'fields': dict(it.get('fields', {})),
           'custom': it.get('custom', {}), 'tags': it.get('tags', [])}
    if out['fields'].get('otp'):
        out['fields']['otp'] = out['fields']['otp'].upper().replace(' ', '').rstrip('=')
    return out


def key(it):
    return (it['type'], it['title'], json.dumps(it['fields'], sort_keys=True))


def describe(it, values):
    """An item with every value replaced by the token that made it, so a mismatch message holds no value."""
    back = {v: '$' + k for k, v in values.items()}
    def mask(x):
        if isinstance(x, str):
            for v, tok in sorted(back.items(), key=lambda kv: -len(kv[0])):
                x = x.replace(v, tok)
            return x
        if isinstance(x, list):
            return [mask(y) for y in x]
        if isinstance(x, dict):
            return {k: mask(y) for k, y in x.items()}
        return x
    s = json.dumps(mask(it), ensure_ascii=False)
    return s if not r.SR.hits(s.encode()) else '(item withheld: it holds a key shape)'


def run_fixture(e, values=None):
    data, values = r.fill_entry(e)
    got_detect = r.detect(data)
    if got_detect != e['detect']:
        fail(f'corpus {e["id"]}: sniff gave {got_detect or "nothing"}, expected {e["detect"] or "nothing"}')
    if e['items'] is None:
        return data, values
    try:
        items, skipped = r.parse(e['format'], data, e.get('parseExtra'))
    except Exception as x:   # a parser crash is a corpus failure, reported by type only
        fail(f'corpus {e["id"]}: reference parser raised {type(x).__name__}')
        return data, values
    got = sorted((norm(i) for i in items), key=key)
    want = sorted((norm(resolve(i, values)) for i in e['items']), key=key)
    if got != want:
        missing = [describe(w, values) for w in want if w not in got]
        extra = [describe(g, values) for g in got if g not in want]
        fail(f'corpus {e["id"]}: items differ; expected but not given {missing}; given but not expected {extra}')
    n = sum(skipped.values())
    if n != e.get('skippedCount', 0):
        fail(f'corpus {e["id"]}: {n} left out and counted, expected {e.get("skippedCount", 0)} ({sorted(skipped)})')
    return data, values


def corpus():
    for e in EXPECTED['fixtures']:
        for _ in range(3):
            run_fixture(e)


def repo_clean():
    """No committed importer file holds a key shape (a stand-in for gitleaks here)."""
    for dp, _, fs in os.walk(r.ROOT):
        for fn in fs:
            p = os.path.join(dp, fn)
            if '__pycache__' in p:
                continue
            for kind, st, en in r.SR.hits(open(p, 'rb').read()):
                fail(f'repo-clean: {os.path.relpath(p, r.REPO)} holds a {kind} shape')
    # The mod refuses any command or path that matches its export-name pattern, so nothing here may carry one.
    guard = re.search(r'const EXPORT_NAME = /(.*)/(\w*)\n', swift_text('hooks/register.tsx'))
    if not guard:
        fail('repo-clean: no EXPORT_NAME pattern in hooks/register.tsx')
        return
    rx = re.compile(guard.group(1), re.I if 'i' in guard.group(2) else 0)
    names = [os.path.relpath(os.path.join(dp, fn), r.REPO) for dp, _, fs in os.walk(r.ROOT) for fn in fs
             if '__pycache__' not in dp]
    names += ['fixture path ' + e['path'] for e in EXPECTED['fixtures']]
    for n in names:
        if rx.search(n) or rx.search(' ' + os.path.basename(n.split(' ')[-1])):
            fail(f'repo-clean: {n} matches the mod export guard (EXPORT_NAME)')


# ---------------------------------------------------------------- gap reports (information for the Mac thread)

def _csv_head(data):
    try:
        return [h.strip().lower() for h in r.csv_records(data[:4096].split(b'\n', 1)[0] + b'\n')[0]]
    except Exception:
        return None


def _bitwarden_json(s):
    if not (s.startswith('{') and '"items"' in s) or re.search(r'"encrypted"\s*:\s*true', s) \
            or not re.search(r'"encrypted"\s*:\s*false', s):
        return False
    rest = s[s.index('"items"') + 7:].lstrip(' \t\r\n:')
    if not rest.startswith('['):
        return False
    rest = rest[1:].lstrip()
    if rest.startswith(']'):
        return True
    if not rest.startswith('{') or '"type"' not in rest:
        return False
    after = rest[rest.index('"type"') + 6:].lstrip(' \t\r\n:')
    return after[:1].isdigit()


def _onepassword_csv(h, name):
    s = set(h)
    if not s >= {'title', 'username', 'password'}:
        return False
    if 'website' in s:
        return True
    named = '1password' in (name or '').lower()
    return 'url' in s and (named or 'archived' in s or ('otpauth' in s and 'favorite' in s))


def swift_sniff(data, name=None):
    """ImportReaders.detect as the reader table has it, modelled in Python (first reader that says yes, in table order).
    A model of Swift code: ImportCorpusTests is the real check; this only lets the cloud see collisions early."""
    if data.startswith(b'PK\x03\x04'):
        return 'onepux' if 'export.data' in (r._zip_names(data) or []) else None
    s = data[:4096].decode('utf-8', 'replace').strip()
    if s.startswith('{') and '"vaults"' in s and not re.search(r'"encrypted"\s*:\s*true', s):
        return 'proton-pass-json'
    if _bitwarden_json(s):
        return 'bitwarden-json'
    h = _csv_head(data)
    if h is None:
        return None
    for f in ('apple-csv', 'chrome-csv'):
        sig = [c.lower() for c in r.FORMATS[f]['detect']['csvHeader'][0]]
        if h == sig or h == sig[:-1]:
            return f
    for f in ('firefox-csv', 'bitwarden-csv'):
        if h == [c.lower() for c in r.FORMATS[f]['detect']['csvHeader'][0]]:
            return f
    if _onepassword_csv(h, name):
        return 'onepassword-csv'
    if set(h) >= {'group', 'title', 'username', 'password', 'url', 'notes'}:
        return 'keepassxc-csv'
    return None


def gaps():
    wrong = []
    for e in EXPECTED['fixtures']:
        data, _ = r.fill_entry(e)
        today = swift_sniff(data, e['path'])
        want = e['detect'][0] if e['detect'] else None
        built = want and r.FORMATS[want]['status'] == 'built'
        if today and today != want:
            wrong.append(f'{e["id"]} sniffs as {today}')
        elif built and today != want and r.FORMATS[want].get('swift'):
            wrong.append(f'{e["id"]} is not recognised')
    if wrong:
        notes.append('swift-sniff (reader table, modelled): ' + '; '.join(wrong))
    guard = swift_text('hooks/register.tsx')
    block = re.search(r'const EXPORT_CSV_HEADERS = \[(.*?)\]', guard, re.S).group(1)
    refused = set(re.findall(r"'([^']+)'", block))
    missing = []
    for f in r.CATALOG['formats']:
        d = f.get('detect') or {}
        if f['family'] in ('password-manager', 'browser') and 'csvHeader' in d:
            if not any(','.join(c.lower() for c in alt) in refused for alt in d['csvHeader']):
                missing.append(f['id'])
        elif f['family'] in ('password-manager', 'browser') and 'csvHeaderAll' in d:
            missing.append(f['id'] + ' (needs a contains-all rule)')
    if missing:
        notes.append('mod guard (spec 18): CSV exports the agent guard does not refuse yet: ' + ', '.join(missing))


# ---------------------------------------------------------------- entry points

def write_fill(out):
    os.makedirs(out, mode=0o700, exist_ok=False)
    allv = {}
    for e in EXPECTED['fixtures']:
        data, values = r.fill_entry(e)
        fd = os.open(os.path.join(out, e['path']), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, data)
        os.close(fd)
        allv[e['id']] = values
    fd = os.open(out.rstrip('/') + '.values.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, json.dumps(allv).encode())
    os.close(fd)
    print(f'wrote {len(allv)} fixtures to {out} and their values to {out.rstrip("/")}.values.json')


def dump():
    for e in EXPECTED['fixtures']:
        data, _ = r.fill_entry(e)
        line = f'{e["id"]}: sniff {r.detect(data) or "-"}'
        if e['items'] is not None:
            items, skipped = r.parse(e['format'], data, e.get('parseExtra'))
            kinds = {}
            for i in items:
                kinds[i['type']] = kinds.get(i['type'], 0) + 1
            line += f', items {kinds}, left out {sum(skipped.values())}'
        print(line)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--fill':
        write_fill(sys.argv[2])
        return 0
    if len(sys.argv) == 2 and sys.argv[1] == '--swift-catalog':
        sys.stdout.write(swift_catalog())
        return 0
    if len(sys.argv) == 2 and sys.argv[1] == '--dump':
        dump()
        return 0
    catalog()
    parity()
    corpus()
    repo_clean()
    gaps()
    planned = sum(1 for f in r.CATALOG['formats'] if f['status'] == 'planned')
    built = sum(1 for f in r.CATALOG['formats'] if f['status'] == 'built')
    cannot = sum(1 for f in r.CATALOG['formats'] if f['status'] == 'cannot')
    print(f'catalog: {len(r.CATALOG["formats"])} sources ({built} built, {planned} planned, {cannot} cannot be read back); '
          f'corpus: {len(EXPECTED["fixtures"])} fixtures, each filled 3 times')
    for n in notes:
        print('note: ' + n)
    for f in fails:
        print('FAIL ' + f)
    print('IMPORTFORMATCHECK ' + ('PASS' if not fails else f'FAIL ({len(fails)})'))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
