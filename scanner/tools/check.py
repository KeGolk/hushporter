#!/usr/bin/env python3 -I
"""Checks the scanner catalog and fixture corpus. Run from anywhere: python3 -I scanner/tools/check.py

  (no flag)      parity with the Swift source, catalog sanity, corpus check, repo-clean check; exit 1 on any failure
  --fill DIR     write a filled fake HOME to DIR (mode 0700) and DIR.values.json (0600) for tests on the Mac
  --dump         print what the reference detector finds per fixture (names, kinds, token ids; never values)

Values are fakes made at run time and live only in memory, in DIR and in DIR.values.json.
"""
import json, os, re, stat, sys
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scanref as s

EXPECTED = json.load(open(os.path.join(s.ROOT, 'fixtures', 'expected.json'), encoding='utf-8'))
fails = []


def fail(msg):
    fails.append(msg)


def parity():
    d = s.doctor_lists()
    sn, lit = s.RULES['secretName'], s.RULES['literal']
    for a, b, what in [(d['words'], sn['words'], 'secretName words'), (d['excluded'], sn['excludedLastParts'], 'excluded last parts'),
                       (d['suffixes'], sn['suffixes'], 'suffixes'), (d['prefixes'], lit['notPrefixes'], 'literal prefixes'),
                       (d['contains'], lit['notContains'], 'literal contains')]:
        if a != b:
            fail(f'parity: {what} differ from Doctor.swift: {a} vs {b}')
    if d['minlen'] != s.RULES['minLength'] or s.keyshape_min() != s.RULES['minLength']:
        fail('parity: minLength differs from KeyShape.minLength or AgentDoctor.literal')
    if s.gate_pattern() != s.RULES['references']['standInHandle']:
        fail('parity: standInHandle differs from Gate.pattern')
    kinds = [k for k, _ in s.TABLE]
    pk = [p['kind'] for p in s.PROVIDERS['providers']]
    if kinds != pk:
        fail(f'parity: providers.json kinds are not Shapes.table kinds in order: missing {set(kinds) - set(pk)}, extra {set(pk) - set(kinds)}')
    probe = s.keyprobe_hosts()
    for p in s.PROVIDERS['providers']:
        for e in [p] + p.get('variants', []):
            want = bool(e['hosts']) and e['hosts'][0] in probe
            if e.get('liveCheck') != want:
                fail(f'parity: liveCheck for {e.get("prefix") or p["kind"]} should be {want} (KeyProbe.paths)')
    for h in s.PROVIDERS['nameHints']:
        if h.get('liveCheck') != (h['hosts'][0] in probe):
            fail(f'parity: liveCheck for name hint {h["word"]}')


def generators():
    rx = dict(s.COMPILED)
    for p in s.PROVIDERS['providers']:
        k = p['kind']
        for pre in [None] + [v['prefix'] for v in p.get('variants', [])]:
            for _ in range(20):
                v = s.shape_value(k, pre)
                if not rx[k].fullmatch(v.encode()):
                    fail(f'generator for {k} {pre or ""} makes a value its regex does not match')
                    break
                h = s.hits(('x ' + v + ' x').encode())
                if not h or h[0][0] != k:
                    fail(f'generator for {k} {pre or ""} is found as {[x[0] for x in h]}')
                    break
                if pre and s.variant(k, v)['prefix'] != pre:
                    fail(f'variant lookup for {pre} picks {s.variant(k, v)["prefix"]}')
                    break
        for f in ('near_short', 'near_prefix'):
            v = getattr(s, f)(k)
            if s.hits(v.encode()):
                fail(f'{f} for {k} still matches a shape')
        if not rx[k].search(s.example_value(k).encode()) and 'pem' not in p['generator']:
            fail(f'example for {k} does not match its shape, so it does not test the example rule')


def catalog():
    ids = [x['id'] for x in s.SOURCES['sources']]
    if len(ids) != len(set(ids)):
        fail('sources: duplicate ids')
    seen = {}
    for x in s.SOURCES['sources']:
        for p in x['paths']:
            if p in seen:
                fail(f'sources: {p} is in {seen[p]} and {x["id"]}')
            seen[p] = x['id']
        if x['recipe'] not in s.SOURCES['recipes']:
            fail(f'sources: {x["id"]} has unknown recipe {x["recipe"]}')
        if x['phase'] not in ('F1', 'F2', 'F3'):
            fail(f'sources: {x["id"]} phase')
        for k in ('pathVerified',):
            if not isinstance(x.get(k), bool):
                fail(f'sources: {x["id"]} {k} must be true or false')
        for f in x['secretFields']:
            if 'kind' in f and f['kind'] not in [p['kind'] for p in s.PROVIDERS['providers']] + [k['kind'] for k in s.PROVIDERS['fieldKinds']]:
                fail(f'sources: {x["id"]} field kind {f["kind"]} is unknown')
    for p in s.PROVIDERS['providers']:
        for e in [p] + p.get('variants', []):
            if not re.fullmatch(r'[A-Z_][A-Z0-9_]{0,63}', e['name']):
                fail(f'providers: {e["name"]} is not a KeyName')
            for h in e['hosts']:
                if not re.fullmatch(r'[a-z0-9.-]+\.[a-z]{2,}', h):
                    fail(f'providers: host {h}')


def fill_one(entry):
    with open(os.path.join(s.ROOT, 'fixtures', 'templates', entry['template']), encoding='utf-8') as f:
        data, values = s.fill(f.read())
    if entry.get('fileEncoding') == 'zsh-meta':
        data = s.metafy(data)
    return data, values


def match_token(finding, values):
    for tid, v in values.items():
        if finding['value'] == v:
            return tid
    return None


def corpus(dump=False):
    names = set()
    for entry in EXPECTED['files']:
        if entry['template'] in names:
            fail(f'expected: {entry["template"]} twice')
        names.add(entry['template'])
        for run in range(3):
            data, values = fill_one(entry)
            found = s.detect(entry['path'], data, entry.get('source'))
            got = []
            for f in found:
                tid = match_token(f, values)
                got.append(dict(token=tid, kind=f['kind'], provider=f['provider'], name=f['name'],
                                confidence=f['confidence'], status=f['status']))
                # the range, read from the file as written, decodes back to the value
                raw = data[f['start']:f['end']]
                if entry.get('fileEncoding') == 'zsh-meta':
                    raw = s.unmetafy(raw)[0]
                if f['value'].encode() not in (raw, *s_decodings(raw)):
                    fail(f'{entry["template"]}: range of {tid} does not hold its value')
            if dump and run == 0:
                print(f'== {entry["template"]} -> {entry["path"]}')
                for g in got:
                    print('  ', json.dumps(g))
            want = entry['findings']
            for g in got:
                if g['token'] is None:
                    fail(f'{entry["template"]}: finding {g["kind"]} {g["name"]} matches no token')
                elif g['token'].startswith('n'):
                    fail(f'{entry["template"]}: negative {g["token"]} was found as {g["kind"]}')
            if not dump:
                gs = sorted(got, key=lambda x: str(x['token']))
                ws = sorted(want, key=lambda x: x['token'])
                if gs != ws:
                    fail(f'{entry["template"]}: found {gs} but expected {ws}')
                    break
            positives = {t for t in values if not t.startswith('n')}
            missing = positives - {g['token'] for g in got}
            if missing:
                fail(f'{entry["template"]}: tokens {sorted(missing)} were not found')
                break


def s_decodings(raw):
    import base64, urllib.parse
    out = []
    try:
        d = base64.b64decode(raw, validate=True)
        out += [d, d.split(b':', 1)[-1]]
    except Exception:
        pass
    out.append(urllib.parse.unquote_to_bytes(raw))
    try:
        out.append(json.loads(b'"' + raw + b'"').encode())
    except Exception:
        pass
    out.append(raw.replace(b'\\"', b'"').replace(b'\\\\', b'\\'))
    return out


def repo_clean():
    """No committed scanner file holds a shape or a name-rule finding (a stand-in for gitleaks here)."""
    for dp, _, fs in os.walk(s.ROOT):
        for fn in fs:
            p = os.path.join(dp, fn)
            if '__pycache__' in p:
                continue
            b = open(p, 'rb').read()
            for kind, st, en in s.hits(b):
                ctx = b[st:en].decode('utf-8', 'replace')
                # the catalog quotes prefixes, never a value: a hit here is a real problem
                fail(f'repo-clean: {os.path.relpath(p, s.REPO)} holds a {kind} shape')


def write_fill(out):
    os.makedirs(out, mode=0o700, exist_ok=False)
    allv = {}
    for entry in EXPECTED['files']:
        data, values = fill_one(entry)
        dest = os.path.join(out, entry['path'])
        os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, data)
        os.close(fd)
        allv[entry['path']] = values
    fd = os.open(out.rstrip('/') + '.values.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, json.dumps(allv).encode())
    os.close(fd)
    print(f'filled {len(EXPECTED["files"])} files into {out}; fake values in {out.rstrip("/")}.values.json')


if __name__ == '__main__':
    if '--fill' in sys.argv:
        write_fill(sys.argv[sys.argv.index('--fill') + 1])
        sys.exit(0)
    dump = '--dump' in sys.argv
    parity(); catalog(); generators(); corpus(dump); repo_clean()
    for f in fails:
        print('FAIL', f)
    n = sum(len(e['findings']) for e in EXPECTED['files'])
    print(f'{"FAIL" if fails else "PASS"}: {len(s.TABLE)} shapes, {len(s.SOURCES["sources"])} sources, '
          f'{len(EXPECTED["files"])} fixtures, {n} expected findings, {len(fails)} failures')
    sys.exit(1 if fails else 0)
