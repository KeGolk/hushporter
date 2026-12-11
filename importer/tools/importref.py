"""Reference model of the widened importer (import spec sections 13 to 21), in Python, for checking the format
catalog and the fixture corpus in the cloud. It is not the product: the Swift parsers in
native/Sources/VaultCore/Import are. Where the two disagree on a fixture, one of them is wrong and the fixture says
which.

Nothing here holds a value. Fake values are made at run time by `fill`. Run with `python3 -I`.

Every parser returns a list of items in one neutral shape, so a fixture's expected result does not depend on the
Swift types:

    {"type": "login", "title": "...", "urls": [...], "fields": {purpose: value}, "custom": {label: value},
     "tags": [...]}

`purpose` names follow FieldPurpose in VaultItem.swift. One-time codes are compared as their base32 secret
(upper case, no padding, no spaces), whatever form the source wrote them in.
"""
import base64, csv, io, json, os, re, secrets as _rnd, string, sys, urllib.parse, zipfile
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)            # importer/
REPO = os.path.dirname(ROOT)            # repo root


def _load_scanref():
    """The scanner's reference: shapes for the repo-clean check and its value generators. Loaded by path (-I)."""
    import importlib.util
    p = os.path.join(REPO, 'scanner', 'tools', 'scanref.py')
    spec = importlib.util.spec_from_file_location('scanref', p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


SR = _load_scanref()
CATALOG = json.load(open(os.path.join(ROOT, 'catalog', 'formats.json'), encoding='utf-8'))
FORMATS = {f['id']: f for f in CATALOG['formats']}

# ---------------------------------------------------------------- fake values

B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
WORDS = ['amber', 'birch', 'cobalt', 'delta', 'ember', 'fjord', 'garnet', 'harbor', 'indigo', 'juniper', 'kestrel',
         'lumen', 'meadow', 'nimbus', 'onyx', 'pebble', 'quartz', 'raven', 'sable', 'tundra', 'umber', 'vale']


def _word():
    return _rnd.choice(WORDS) + str(_rnd.randbelow(900) + 100)


def _luhn(prefix, n):
    digits = [int(c) for c in prefix] + [_rnd.randbelow(10) for _ in range(n - len(prefix) - 1)]
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 0:
            d *= 2
            d = d - 9 if d > 9 else d
        total += d
    return ''.join(map(str, digits)) + str((10 - total % 10) % 10)


def generate(gen):
    kind, _, arg = gen.partition(':')
    if kind == 'user':
        return 'fixture-' + _word()
    if kind == 'email':
        return 'fixture.' + _word() + '@example.test'
    if kind == 'host':
        return _word() + '.example.test'
    if kind == 'word':
        return _word().capitalize()
    if kind == 'base32':
        return ''.join(_rnd.choice(B32) for _ in range(int(arg)))
    if kind == 'card':
        return _luhn('400000', 16)
    if kind == 'digits':
        return ''.join(str(_rnd.randbelow(10)) for _ in range(int(arg)))
    if kind == 'hex':
        return os.urandom(int(arg) // 2 + 1).hex()[:int(arg)]
    if kind == 'iban':
        return 'XX00TEST' + ''.join(str(_rnd.randbelow(10)) for _ in range(16))
    if kind == 'note':
        return 'Fixture note ' + _word() + ' line one'
    # shape:KIND, password:N, random:N, pem:..., uuid and the rest come from the scanner's reference
    return SR.generate(gen)


def encode(value, enc):
    if not enc:
        return value
    if enc == 'b64':
        return base64.b64encode(value.encode()).decode()
    if enc == 'json':
        return json.dumps(value, ensure_ascii=False)[1:-1]
    if enc == 'jsonstr':      # a JSON document inside a JSON string (AWS SecretString)
        return json.dumps(value, ensure_ascii=False)[1:-1]
    if enc == 'xml':
        return value.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')
    if enc == 'csv':
        return '"' + value.replace('"', '""') + '"'
    if enc == 'pct':
        return urllib.parse.quote(value, safe='')
    if enc == 'lower':
        return value.lower()
    if enc == 'spaced':       # a base32 secret written in groups of four, as some apps show it
        return ' '.join(value[i:i + 4].lower() for i in range(0, len(value), 4))
    raise ValueError('unknown encoding ' + enc)


# {{id:generator}} defines a value, {{id}} reuses it, |enc encodes either.
TOKEN = re.compile(r'\{\{([a-z][a-z0-9]*)(?::([^}|]+))?(?:\|([a-z0-9-]+))?\}\}')


def fill_text(template, values):
    def sub(m):
        tid, gen, enc = m.group(1), m.group(2), m.group(3)
        if gen:
            if tid in values:
                raise ValueError('token id defined twice: ' + tid)
            values[tid] = generate(gen)
        elif tid not in values:
            raise ValueError('token used before it is defined: ' + tid)
        return encode(values[tid], enc)
    return TOKEN.sub(sub, template)


def template(name):
    """A template's text without its first line, which is a `#! fixture` marker. The marker keeps a template from
    starting with an export's header, so the mod's export guard (register.tsx) never refuses an agent that reads
    the corpus; only the filled files, made at run time, look like real exports."""
    with open(os.path.join(ROOT, 'fixtures', 'templates', name), encoding='utf-8') as f:
        text = f.read()
    first, _, rest = text.partition('\n')
    if not first.startswith('#! fixture'):
        raise ValueError(name + ': first line must be a #! fixture marker')
    return rest


# ---------------------------------------------------------------- packing (ZIP, Google Authenticator transfer)

def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _pb_field(num, wire, payload):
    key = _varint(num << 3 | wire)
    if wire == 0:
        return key + _varint(payload)
    return key + _varint(len(payload)) + payload


ALGO = {'SHA1': 1, 'SHA256': 2, 'SHA512': 3, 'MD5': 4}
DIGITS = {6: 1, 8: 2}


def gauth_pack(spec):
    """Google Authenticator's transfer QR text from a JSON description (spec section 16.1)."""
    body = b''
    for p in spec['otp']:
        sec = p['secret'].upper()
        raw = base64.b32decode(sec + '=' * (-len(sec) % 8))
        m = _pb_field(1, 2, raw) + _pb_field(2, 2, p['name'].encode()) + _pb_field(3, 2, p.get('issuer', '').encode())
        m += _pb_field(4, 0, ALGO[p.get('algorithm', 'SHA1')]) + _pb_field(5, 0, DIGITS[p.get('digits', 6)])
        m += _pb_field(6, 0, 2 if p.get('type', 'totp') == 'totp' else 1)
        if p.get('type') == 'hotp':
            m += _pb_field(7, 0, p.get('counter', 0))
        body += _pb_field(1, 2, m)
    body += _pb_field(2, 0, 1) + _pb_field(3, 0, spec.get('batchSize', 1)) + _pb_field(4, 0, spec.get('batchIndex', 0))
    body += _pb_field(5, 0, spec.get('batchId', 1))
    data = urllib.parse.quote(base64.b64encode(body).decode(), safe='')
    return ('otpauth-migration://offline?data=' + data + '\n').encode()


def fill_entry(entry):
    """A fixture entry to (bytes, {id: value})."""
    values = {}
    pack = entry.get('pack')
    if pack == 'zip':
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
            for inner, tmpl in entry['entries'].items():
                zi = zipfile.ZipInfo(inner, date_time=(2026, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(zi, fill_text(template(tmpl), values).encode('utf-8'))
        return buf.getvalue(), values
    if pack == 'magic':       # an encrypted container: its magic bytes, then noise (the sniff is all the corpus checks)
        return bytes.fromhex(FORMATS[entry['format']]['detect']['magic']) + os.urandom(256), values
    text = fill_text(template(entry['template']), values)
    if pack == 'gauth':
        return gauth_pack(json.loads(text)), values
    return text.encode(entry.get('charset', 'utf-8')), values


# ---------------------------------------------------------------- shared readers

def item(type_, title, urls=None, fields=None, custom=None, tags=None):
    return {'type': type_, 'title': title or '', 'urls': [u for u in (urls or []) if u],
            'fields': {k: v for k, v in (fields or {}).items() if v not in (None, '')},
            'custom': {k: v for k, v in (custom or {}).items() if v not in (None, '')},
            'tags': [t for t in (tags or []) if t]}


def otp_secret(raw):
    """The base32 secret of an otpauth URI or a bare secret, or None (same rule as OTP.uri in ImportCore.swift)."""
    if not raw:
        return None
    s = raw.strip()
    if s.lower().startswith('otpauth://'):
        q = urllib.parse.urlsplit(s).query
        sec = dict(urllib.parse.parse_qsl(q)).get('secret')
        return sec.upper().rstrip('=') if sec else None
    s = s.replace(' ', '').upper().rstrip('=')
    return s if len(s) >= 16 and all(c in B32 for c in s) else None


def csv_records(data):
    text = data.decode('utf-8-sig')
    rows = list(csv.reader(io.StringIO(text, newline='')))
    rows = [r for r in rows if r and not (len(r) == 1 and r[0] == '')]
    return rows


def csv_dicts(data, lower=True):
    rows = csv_records(data)
    if not rows:
        return []
    head = [h.strip().lower() if lower else h.strip() for h in rows[0]]
    return [{k: v for k, v in zip(head, r) if v != ''} for r in rows[1:]]


def jpath(obj, path):
    """`a.b.c` into nested dicts; None when any step is missing."""
    for part in path.split('.'):
        if not isinstance(obj, dict) or part not in obj:
            return None
        obj = obj[part]
    return obj


def parse_json(data):
    return json.loads(data.decode('utf-8-sig'))


def first_line(data):
    return data.decode('utf-8-sig', 'replace').lstrip().split('\n', 1)[0].strip()


def mini_yaml(text):
    """Two-level YAML maps of scalars: enough for a Kubernetes Secret and the SOPS marker. The Swift side uses the
    Find core's YAML line reader; anything this cannot read is a fixture problem, not a format the importer takes."""
    out, cur = {}, None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith('#') or raw.strip() == '---':
            continue
        indent = len(raw) - len(raw.lstrip(' '))
        k, _, v = raw.strip().partition(':')
        v = v.strip().strip('"').strip("'")
        if indent == 0:
            out[k] = v if v else {}
            cur = k if not v else None
        elif cur is not None and isinstance(out[cur], dict):
            out[cur][k] = v
    return out


# ---------------------------------------------------------------- detection (spec section 15.2)

def _zip_names(data):
    try:
        return zipfile.ZipFile(io.BytesIO(data)).namelist()
    except zipfile.BadZipFile:
        return None


def _xml_root(data):
    try:
        return ET.fromstring(data.decode('utf-8-sig').lstrip())
    except ET.ParseError:
        return None


def rule_matches(rule, data, ctx):
    if 'magic' in rule:
        return data.startswith(bytes.fromhex(rule['magic']))
    if 'zipEntry' in rule:
        names = ctx.setdefault('zip', _zip_names(data))
        return names is not None and any(re.fullmatch(rule['zipEntry'], n) for n in names)
    if 'csvHeader' in rule or 'csvHeaderAll' in rule:
        if data[:2] in (b'PK', b'{\n') or data.lstrip()[:1] in (b'{', b'[', b'<'):
            return False
        try:
            head = csv_records(data[:65536].split(b'\n', 1)[0] + b'\n')
        except (UnicodeDecodeError, csv.Error):
            return False
        if not head:
            return False
        names = [h.strip().lower() for h in head[0]]
        if 'csvHeader' in rule:
            return names in [[c.lower() for c in alt] for alt in rule['csvHeader']]
        return all(c.lower() in names for c in rule['csvHeaderAll'])
    if 'json' in rule:
        j = ctx.get('json')
        if j is None:
            try:
                j = ctx['json'] = parse_json(data)
            except (ValueError, UnicodeDecodeError):
                ctx['json'] = False
                return False
        if j is False:
            return False
        r = rule['json']
        if r.get('array'):
            if not isinstance(j, list) or not j or not isinstance(j[0], dict):
                return False
            return all(k in j[0] for k in r.get('keys', []))
        if not isinstance(j, dict):
            return False
        if any(jpath(j, k) is None for k in r.get('keys', [])):
            return False
        if any(jpath(j, k) is not None for k in r.get('absent', [])):
            return False
        for k, want in r.get('equals', {}).items():
            if jpath(j, k) != want:
                return False
        for k, rx in r.get('matches', {}).items():
            v = jpath(j, k)
            if not isinstance(v, str) or not re.search(rx, v):
                return False
        if 'itemKeys' in r:
            items = jpath(j, r['itemKeys']['in'])
            if not isinstance(items, list) or not items or not all(k in items[0] for k in r['itemKeys']['keys']):
                return False
            want = r['itemKeys'].get('typeOf')      # {"type": "int"} tells Bitwarden (numbers) from Psono (strings)
            for k, t in (want or {}).items():
                if not isinstance(items[0].get(k), {'int': int, 'str': str}[t]) or isinstance(items[0].get(k), bool):
                    return False
        return True
    if 'xmlRoot' in rule:
        root = ctx.get('xml')
        if root is None:
            root = ctx['xml'] = _xml_root(data) if data.lstrip()[:1] == b'<' else False
        return root is not False and root is not None and root.tag == rule['xmlRoot'] and \
            all(root.find(p) is not None for p in rule.get('xmlHas', []))
    if 'textLine' in rule:
        line = first_line(data)
        return re.match(rule['textLine'], line) is not None
    if 'textContains' in rule:
        t = data[:65536].decode('utf-8', 'replace')
        return all(re.search(rx, t, re.M) for rx in rule['textContains'])
    if 'yaml' in rule:
        y = mini_yaml(data.decode('utf-8', 'replace')) if data.lstrip()[:1] not in (b'{', b'[', b'<') else {}
        return all(jpath(y, k) is not None for k in rule['yaml'].get('keys', [])) and \
            all(jpath(y, k) == v for k, v in rule['yaml'].get('equals', {}).items())
    return False   # byRoute and byChoice formats are never sniffed


def detect(data):
    """Every format whose sniff rule matches. The corpus check wants exactly one."""
    ctx = {}
    return [f['id'] for f in CATALOG['formats'] if f.get('detect') and rule_matches(f['detect'], data, ctx)]


# ---------------------------------------------------------------- the declarative CSV mapper (spec section 15.3)

def csv_map(data, f):
    m = f['map']
    rows = csv_dicts(data, lower=f.get('lowerHeader', True))
    out, skipped = [], {}
    for r in rows:
        def g(key):
            col = m.get(key)
            if col is None:
                return None
            for c in (col if isinstance(col, list) else [col]):
                if r.get(c):
                    return r[c]
            return None
        rtype = 'login'
        if 'noteRow' in f and r.get(f['noteRow']['column']) == f['noteRow']['equals']:
            rtype = 'note'
        if 'typeColumn' in f:
            rtype = f['typeMap'].get(r.get(f['typeColumn'], ''), None)
            if rtype is None:
                skipped[f'{f["app"]} {r.get(f["typeColumn"], "unknown")} row'] = skipped.get(f'{f["app"]} {r.get(f["typeColumn"], "unknown")} row', 0) + 1
                continue
        fields = {'username': g('username'), 'password': g('password'), 'otp': otp_secret(g('otp')), 'notes': g('notes')}
        for p in ['number', 'code', 'holder', 'expiry']:
            fields[p] = g(p)
        if rtype == 'note':
            fields = {'notes': g('notes')}
        if not any(fields.values()) and not g('title'):
            skipped['empty row'] = skipped.get('empty row', 0) + 1
            continue
        custom = {}
        for label, col in f.get('custom', {}).items():
            if r.get(col):
                custom[label] = r[col]
        for col in f.get('kvColumns', []):     # Zoho Vault's SecretData and CustomData: `Name:value` lines
            for line in (r.get(col) or '').splitlines():
                k, sep, v = line.partition(':')
                if not sep or not v or k == 'SecretType':
                    continue
                kl = k.strip().lower()
                if kl in ('username', 'user name', 'login', 'email') and not fields.get('username'):
                    fields['username'] = v
                elif kl in ('password', 'secret') and not fields.get('password'):
                    fields['password'] = v
                else:
                    custom[k.strip()] = v
        urls = []
        if g('url'):
            urls = [g('url')]
        if m.get('moreUrls') and r.get(m['moreUrls']):
            extra = r[m['moreUrls']]
            urls += json.loads(extra) if extra.startswith('[') else [u for u in extra.split(',') if u]
        if f.get('skipUrl') and (g('url') or '').startswith(f['skipUrl']['prefix']):
            skipped[f['skipUrl']['why']] = skipped.get(f['skipUrl']['why'], 0) + 1
            continue
        folder = g('folder')
        if folder and f.get('folderSep'):
            folder = folder.replace(f['folderSep'], '/')
        if folder and f.get('folderNone') and folder == f['folderNone']:
            folder = None
        if folder and f.get('folderStrip'):
            folder = re.sub(f['folderStrip'], '', folder)
        title = g('title') or (urllib.parse.urlsplit(urls[0] if '://' in urls[0] else 'https://' + urls[0]).hostname if urls else '')
        out.append(item(rtype, title, urls if rtype != 'note' else [], fields, custom, [folder] if folder else []))
    return out, skipped


# ---------------------------------------------------------------- format parsers

def p_bitwarden_json(data, f):
    j = parse_json(data)
    folders = {x['id']: x['name'] for x in j.get('folders') or []}
    out, skipped = [], {}
    for it in j['items']:
        if it.get('deletedDate'):
            skipped["in Bitwarden's trash"] = skipped.get("in Bitwarden's trash", 0) + 1
            continue
        t = it['type']
        tags = [folders[it['folderId']]] if it.get('folderId') in folders else []
        custom = {x.get('name') or 'Field': x.get('value') for x in it.get('fields') or [] if x.get('type') in (0, 1, 2)}
        if t == 1:
            lg = it.get('login') or {}
            out.append(item('login', it.get('name'), [u.get('uri') for u in lg.get('uris') or []],
                            {'username': lg.get('username'), 'password': lg.get('password'), 'otp': otp_secret(lg.get('totp')),
                             'notes': it.get('notes')}, custom, tags))
        elif t == 2:
            out.append(item('note', it.get('name'), [], {'notes': it.get('notes')}, custom, tags))
        else:
            skipped[f'Bitwarden item of type {t} (not in this corpus)'] = 1
    return out, skipped


def p_onepux(data, f):
    z = zipfile.ZipFile(io.BytesIO(data))
    j = json.loads(z.read('export.data'))
    cats = {'001': 'login', '003': 'note', '005': 'password', '112': 'apiCredential'}
    out = []
    for acc in j['accounts']:
        for v in acc['vaults']:
            for it in v['items']:
                d, o = it.get('details', {}), it.get('overview', {})
                fields = {'notes': d.get('notesPlain')}
                for lf in d.get('loginFields', []):
                    if lf.get('designation') in ('username', 'password'):
                        fields[lf['designation']] = lf.get('value')
                for s in d.get('sections', []):
                    for fl in s.get('fields', []):
                        val = fl.get('value', {})
                        if 'totp' in val:
                            fields['otp'] = otp_secret(val['totp'])
                        elif fl.get('id') == 'credential':
                            fields['key'] = val.get('concealed')
                urls = ([o['url']] if o.get('url') else []) + [u['url'] for u in o.get('urls', []) if u.get('url') != o.get('url')]
                out.append(item(cats[it['categoryUuid']], o.get('title'), urls, fields, {},
                                o.get('tags', []) + [v['attrs']['name']]))
    return out, {}


ONEPIF_SEP = '***5642bee8-a5ff-11dc-8314-0800200c9a66***'


def p_onepif(data, f):
    out, skipped = [], {}
    for chunk in data.decode('utf-8').split(ONEPIF_SEP):
        chunk = chunk.strip()
        if not chunk:
            continue
        it = json.loads(chunk)
        if it.get('trashed'):
            skipped["in 1Password's trash"] = skipped.get("in 1Password's trash", 0) + 1
            continue
        sc = it.get('secureContents', {})
        fields = {'notes': sc.get('notesPlain')}
        for fl in sc.get('fields', []):
            if fl.get('designation') in ('username', 'password'):
                fields[fl['designation']] = fl.get('value')
        if it.get('typeName') == 'securenotes.SecureNote':
            out.append(item('note', it.get('title'), [], {'notes': sc.get('notesPlain')}))
            continue
        urls = [u['url'] for u in sc.get('URLs', [])] or ([it['location']] if it.get('location') else [])
        out.append(item('login', it.get('title'), urls, fields))
    return out, skipped


def p_dashlane_zip(data, f):
    z = zipfile.ZipFile(io.BytesIO(data))
    out, skipped = [], {}
    for name in z.namelist():
        rows = csv_dicts(z.read(name))
        if not rows:
            continue
        keys = list(csv_records(z.read(name))[0])
        if keys[:2] == ['username', 'username2']:
            for r in rows:
                out.append(item('login', r.get('title'), [r.get('url')],
                                {'username': r.get('username'), 'password': r.get('password'),
                                 'otp': otp_secret(r.get('otpurl') or r.get('otpsecret')), 'notes': r.get('note')},
                                {'Username 2': r.get('username2'), 'Username 3': r.get('username3')},
                                [r.get('category')]))
        elif keys[:2] == ['title', 'note']:
            for r in rows:
                out.append(item('note', r.get('title'), [], {'notes': r.get('note')}))
        else:
            skipped[f'Dashlane {name} (not in this corpus)'] = len(rows)
    return out, skipped


def p_proton_json(data, f):
    if data[:2] == b'PK':
        z = zipfile.ZipFile(io.BytesIO(data))
        data = z.read(next(n for n in z.namelist() if n.endswith('data.json')))
    j = parse_json(data)
    out, skipped = [], {}
    for v in j['vaults'].values():
        for it in v['items']:
            if it.get('state') == 2:
                skipped["in Proton Pass's trash"] = skipped.get("in Proton Pass's trash", 0) + 1
                continue
            d, md, c = it['data'], it['data']['metadata'], it['data'].get('content', {})
            custom = {x['fieldName']: x['data'].get('content') for x in d.get('extraFields', []) if x['type'] in ('text', 'hidden')}
            if d['type'] == 'login':
                user = c.get('itemUsername') or c.get('itemEmail') or c.get('username')
                if c.get('itemUsername') and c.get('itemEmail'):
                    custom['Email'] = c['itemEmail']
                out.append(item('login', md.get('name'), c.get('urls', []),
                                {'username': user, 'password': c.get('password'), 'otp': otp_secret(c.get('totpUri')),
                                 'notes': md.get('note')}, custom, [v['name']]))
            elif d['type'] == 'note':
                out.append(item('note', md.get('name'), [], {'notes': md.get('note')}, custom, [v['name']]))
            elif d['type'] == 'alias':
                skipped['Proton alias (kept at Proton; noted on its login)'] = skipped.get('Proton alias (kept at Proton; noted on its login)', 0) + 1
            else:
                skipped[f'Proton {d["type"]} (not in this corpus)'] = 1
    return out, skipped


def p_enpass_json(data, f):
    j = parse_json(data)
    folders = {x['uuid']: x['title'] for x in j.get('folders', [])}
    out, skipped = [], {}
    for it in j['items']:
        if it.get('trashed'):
            skipped["in Enpass's trash"] = skipped.get("in Enpass's trash", 0) + 1
            continue
        fields, custom, urls = {'notes': it.get('note')}, {}, []
        for fl in it.get('fields', []):
            t, val = fl.get('type'), fl.get('value')
            if not val or fl.get('deleted'):
                continue
            if t in ('username', 'email') and not fields.get('username'):
                fields['username'] = val
            elif t == 'password' and not fields.get('password'):
                fields['password'] = val
            elif t == 'url':
                urls.append(val)
            elif t == 'totp':
                fields['otp'] = otp_secret(val)
            elif t != 'section':
                custom[fl.get('label') or t] = val
        tags = [folders[x] for x in it.get('folders', []) if x in folders]
        kind = 'note' if it.get('category') == 'note' else 'login'
        out.append(item(kind, it.get('title'), urls if kind == 'login' else [],
                        fields if kind == 'login' else {'notes': it.get('note')}, custom, tags))
    return out, skipped


def p_keeper_json(data, f):
    j = parse_json(data)
    out = []
    for r in j.get('records', []):
        fields, custom = {'username': r.get('login'), 'password': r.get('password'), 'notes': r.get('notes')}, {}
        for k, v in (r.get('custom_fields') or {}).items():
            if k.startswith('$oneTimeCode') or k == 'TFC:Keeper':
                fields['otp'] = otp_secret(v)
            else:
                custom[k.split(':', 1)[1] if k.startswith('$') and ':' in k else k] = v
        tags = [x.get('folder') or x.get('shared_folder') for x in r.get('folders') or []]
        out.append(item('login', r.get('title'), [r.get('login_url')], fields, custom, tags))
    return out, {}


def p_keeper_csv(data, f):
    out = []
    for r in csv_records(data):
        r = r + [''] * (7 - len(r))
        custom = {r[i]: r[i + 1] for i in range(7, len(r) - 1, 2) if r[i]}
        otp = None
        for k in list(custom):
            if k.lower() in ('totp', 'tfc:keeper'):
                otp = otp_secret(custom.pop(k))
        out.append(item('login', r[1], [r[4]], {'username': r[2], 'password': r[3], 'notes': r[5], 'otp': otp},
                        custom, [r[0] or r[6]]))
    return out, {}


def p_keepass_xml(data, f):
    root = ET.fromstring(data.decode('utf-8-sig'))
    out, skipped = [], {}

    def walk(group, path):
        name = group.findtext('Name') or ''
        if name == 'Recycle Bin':
            n = len(group.findall('.//Entry'))
            skipped['in the KeePass Recycle Bin'] = skipped.get('in the KeePass Recycle Bin', 0) + n
            return
        here = path + [name] if path else []     # the root group's name is the database name, not a folder
        for e in group.findall('Entry'):
            s = {x.findtext('Key'): x.findtext('Value') or '' for x in e.findall('String')}
            std = {'Title', 'UserName', 'Password', 'URL', 'Notes', 'otp'}
            out.append(item('login', s.get('Title'), [s.get('URL')],
                            {'username': s.get('UserName'), 'password': s.get('Password'), 'notes': s.get('Notes'),
                             'otp': otp_secret(s.get('otp'))},
                            {k: v for k, v in s.items() if k not in std}, ['/'.join(here)] if here else []))
        for g in group.findall('Group'):
            walk(g, here if path else [''])
    for g in root.find('Root').findall('Group'):
        walk(g, [])
    for it in out:
        it['tags'] = [t.lstrip('/') for t in it['tags'] if t.lstrip('/')]
    return out, skipped


def p_safeincloud_xml(data, f):
    root = ET.fromstring(data.decode('utf-8-sig').lstrip())
    out = []
    for c in root.findall('card'):
        if c.get('template') == 'true' or c.get('deleted') == 'true':
            continue
        fields, urls, custom = {}, [], {}
        for fl in c.findall('field'):
            t, v = fl.get('type'), fl.text or ''
            if t == 'login' and not fields.get('username'):
                fields['username'] = v
            elif t == 'password' and not fields.get('password'):
                fields['password'] = v
            elif t == 'website':
                urls.append(v)
            elif t == 'one_time_password':
                fields['otp'] = otp_secret(v)
            else:
                custom[fl.get('name') or t] = v
        notes = '\n'.join(n.text or '' for n in c.findall('notes'))
        if c.get('type') == 'note':
            out.append(item('note', c.get('title'), [], {'notes': notes}))
        else:
            fields['notes'] = notes
            out.append(item('login', c.get('title'), urls, fields, custom))
    return out, {}


def p_pwsafe_xml(data, f):
    root = ET.fromstring(data.decode('utf-8-sig'))
    delim = root.get('delimiter') or '\n'
    out = []
    for e in root.findall('entry'):
        g = e.findtext('group')
        user, email = e.findtext('username'), e.findtext('email')
        custom = {'Email': email} if user and email else {}
        out.append(item('login', e.findtext('title'), [e.findtext('url')],
                        {'username': user or email, 'password': e.findtext('password'),
                         'notes': (e.findtext('notes') or '').replace(delim, '\n')}, custom,
                        [g.replace('.', '/')] if g else []))
    return out, {}


def p_kaspersky_txt(data, f):
    text = data.decode('utf-8-sig').replace('\r\n', '\n')
    out = []
    sections = re.split(r'^(Websites|Applications|Notes)\n\n', text, flags=re.M)
    for i in range(1, len(sections) - 1, 2):
        kind, body = sections[i], sections[i + 1]
        for block in body.split('\n---\n'):
            kv = {}
            for line in block.strip('\n').split('\n'):
                k, sep, v = line.partition(': ')
                if sep:
                    kv[k] = v
                elif line.endswith(':'):
                    kv[line[:-1]] = ''
            if not kv:
                continue
            if kind == 'Notes':
                out.append(item('note', kv.get('Name'), [], {'notes': kv.get('Text')}))
                continue
            name = kv.get('Website name') or kv.get('Application') or ''
            if kv.get('Login name'):
                name = (name + ': ' if name else '') + kv['Login name']
            out.append(item('login', name, [kv.get('Website URL')],
                            {'username': kv.get('Login'), 'password': kv.get('Password'), 'notes': kv.get('Comment')}))
    return out, {}


def p_psono_json(data, f):
    j = parse_json(data)
    out = []

    def items_of(node, path):
        for it in node.get('items', []):
            yield it, path
        for fo in node.get('folders', []):
            yield from items_of(fo, path + [fo.get('name', '')])
    for it, path in items_of(j, []):
        t, tags = it.get('type'), ['/'.join(path)] if path else []
        if t == 'website_password':
            out.append(item('login', it.get('website_password_title') or it.get('name'), [it.get('website_password_url')],
                            {'username': it.get('website_password_username'), 'password': it.get('website_password_password'),
                             'notes': it.get('website_password_notes')}, {}, tags))
        elif t == 'application_password':
            out.append(item('login', it.get('application_password_title') or it.get('name'), [],
                            {'username': it.get('application_password_username'),
                             'password': it.get('application_password_password'),
                             'notes': it.get('application_password_notes')}, {}, tags))
        elif t == 'environment_variables':
            # Named variables: each becomes its own key, the item the variables came from becomes the tag.
            for v in it.get('environment_variables_variables', []):
                out.append(item('apiCredential', v['key'], [], {'key': v['value']}, {},
                                [it.get('environment_variables_title') or it.get('name')]))
        elif t == 'totp':
            out.append(item('login', it.get('totp_title') or it.get('name'), [],
                            {'otp': otp_secret(it.get('totp_code')), 'notes': it.get('totp_notes')}, {}, tags))
        elif t == 'note':
            out.append(item('note', it.get('note_title') or it.get('name'), [], {'notes': it.get('note_notes')}, {}, tags))
    return out, {}


def p_msecure_csv(data, f):
    out = []
    for r in csv_records(data):
        if len(r) < 7 or r[1] not in ('Login', 'Web Logins'):
            continue
        last = lambda s: s.split('|')[-1] if s else s
        out.append(item('login', r[0].split('|')[0], [last(r[4])],
                        {'username': last(r[5]), 'password': last(r[6]), 'notes': r[3].replace('\\n', '\n')},
                        {}, [] if r[2] == 'Unassigned' else [r[2]]))
    return out, {}


# --------------------------------------------------- authenticators (spec section 16.1)

def _pb_read(buf):
    i, out = 0, []
    while i < len(buf):
        key, i = _rv(buf, i)
        num, wire = key >> 3, key & 7
        if wire == 0:
            v, i = _rv(buf, i)
        elif wire == 2:
            n, i = _rv(buf, i)
            v, i = buf[i:i + n], i + n
        else:
            raise ValueError('wire type %d' % wire)
        out.append((num, v))
    return out


def _rv(b, i):
    shift = n = 0
    while True:
        c = b[i]
        i += 1
        n |= (c & 0x7F) << shift
        shift += 7
        if not c & 0x80:
            return n, i


def p_gauth_migration(data, f):
    out = []
    for line in data.decode().split():
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(line).query))
        payload = base64.b64decode(q['data'])
        for num, v in _pb_read(payload):
            if num != 1:
                continue
            p = dict(_pb_read(v))
            secret = base64.b32encode(p[1]).decode().rstrip('=')
            issuer = p.get(3, b'').decode()
            name = p.get(2, b'').decode()
            title = issuer or name.split(':')[0]
            acct = name.split(':', 1)[1] if ':' in name else name
            out.append(item('login', title, [], {'username': acct, 'otp': secret}))
    return out, {}


def p_twofas(data, f):
    j = parse_json(data)
    out = []
    for s in j['services']:
        o = s.get('otp', {})
        out.append(item('login', o.get('issuer') or s.get('name'), [], {'username': o.get('account') or o.get('label'),
                                                                      'otp': otp_secret(s.get('secret'))}))
    return out, {}


def p_aegis(data, f):
    j = parse_json(data)
    if isinstance(j['db'], str):
        return [], {'encrypted Aegis vault (opened with its password, spec 16.1)': 1}
    out = []
    for e in j['db']['entries']:
        out.append(item('login', e.get('issuer') or e.get('name'), [], {'username': e.get('name'),
                                                                     'otp': otp_secret(e['info'].get('secret')),
                                                                     'notes': e.get('note')}))
    return out, {}


def p_otpauth_list(data, f):
    out = []
    for line in data.decode('utf-8-sig').splitlines():
        line = line.strip()
        if not line.lower().startswith('otpauth://'):
            continue
        u = urllib.parse.urlsplit(line)
        label = urllib.parse.unquote(u.path.lstrip('/'))
        q = dict(urllib.parse.parse_qsl(u.query))
        issuer = q.get('issuer') or (label.split(':')[0] if ':' in label else label)
        acct = label.split(':', 1)[1] if ':' in label else ''
        out.append(item('login', issuer, [], {'username': acct, 'otp': otp_secret(line)}))
    return out, {}


# --------------------------------------------------- developer secret stores (spec section 16.2)

def keys_item(name, value, tag=None, host=None):
    return item('apiCredential', name, [], {'key': value, 'host': host}, {}, [tag] if tag else [])


def p_flat_map(data, f):
    """Doppler `secrets download --format json`, Heroku `config --json`, JetBrains private env (one level deeper)."""
    j = parse_json(data)
    out = []
    if f.get('nested'):
        for env, kv in j.items():
            for k, v in kv.items():
                out.append(keys_item(k, v, env))
        return out, {}
    skip = set(f.get('skipNames', []))
    for k, v in j.items():
        if k in skip:
            continue
        out.append(keys_item(k, v if isinstance(v, str) else json.dumps(v)))
    return out, {}


def p_infisical(data, f):
    return [keys_item(x['key'], x['value']) for x in parse_json(data)], {}


def p_bws(data, f):
    out = []
    for x in parse_json(data):
        it = keys_item(x['key'], x['value'])
        if x.get('note'):
            it['fields']['notes'] = x['note']
        out.append(it)
    return out, {}


def p_vault_kv(data, f):
    j = parse_json(data)
    d = j['data']
    kv = d['data'] if isinstance(d.get('data'), dict) and 'metadata' in d else d
    return [keys_item(k, v) for k, v in kv.items()], {}


def p_aws_sm(data, f):
    j = parse_json(data)
    s = j.get('SecretString')
    if s is None:
        return [], {'binary secret (SecretBinary): stored as one key': 1}
    try:
        inner = json.loads(s)
    except ValueError:
        inner = None
    if isinstance(inner, dict):
        return [keys_item(k, v, j['Name']) for k, v in inner.items()], {}
    return [keys_item(j['Name'].split('/')[-1], s)], {}


def p_aws_ssm(data, f):
    return [keys_item(p['Name'].rstrip('/').split('/')[-1], p['Value'], '/'.join(p['Name'].split('/')[:-1]) or None)
            for p in parse_json(data)['Parameters']], {}


def p_azure_kv(data, f):
    j = parse_json(data)
    name = j.get('name') or j['id'].split('/secrets/')[1].split('/')[0]
    return [keys_item(name, j['value'])], {}


def p_op_item(data, f):
    j = parse_json(data)
    fields, custom = {}, {}
    for fl in j.get('fields', []):
        v = fl.get('value')
        if v in (None, ''):
            continue
        if fl.get('purpose') == 'USERNAME':
            fields['username'] = v
        elif fl.get('purpose') == 'PASSWORD':
            fields['password'] = v
        elif fl.get('purpose') == 'NOTES':
            fields['notes'] = v
        elif fl.get('type') == 'OTP':
            fields['otp'] = otp_secret(v)
        elif fl.get('id') == 'credential':
            fields['key'] = v
        else:
            custom[fl.get('label') or fl.get('id')] = v
    kind = {'LOGIN': 'login', 'API_CREDENTIAL': 'apiCredential', 'PASSWORD': 'password', 'SECURE_NOTE': 'note'}.get(j.get('category'), 'login')
    return [item(kind, j.get('title'), [u.get('href') for u in j.get('urls', [])], fields, custom,
                 j.get('tags', []))], {}


def p_dotenv(data, f):
    out = []
    for line in data.decode('utf-8-sig').splitlines():
        m = re.match(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$', line)
        if not m:
            continue
        v = m.group(2).strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in '"\'':
            v = v[1:-1]
        out.append(keys_item(m.group(1), v))
    return out, {}


def p_pass_entry(data, f):
    """`pass show NAME` or `gopass show -o NAME`: line one is the password; `key: value` lines; an otpauth line."""
    lines = data.decode('utf-8').split('\n')
    fields, custom = {'password': lines[0]}, {}
    notes = []
    for line in lines[1:]:
        if line.lower().startswith('otpauth://'):
            fields['otp'] = otp_secret(line)
            continue
        k, sep, v = line.partition(':')
        kl = k.strip().lower()
        if sep and kl in ('login', 'user', 'username', 'email') and not fields.get('username'):
            fields['username'] = v.strip()
        elif sep and kl in ('url', 'website') and v.strip():
            custom['__url'] = v.strip()
        elif sep and k and ' ' not in k.strip():
            custom[k.strip()] = v.strip()
        elif line.strip():
            notes.append(line)
    url = custom.pop('__url', None)
    fields['notes'] = '\n'.join(notes)
    return [item('login', f.get('_name', 'entry'), [url], fields, custom)], {}


def p_encrypted_marker(data, f):
    """SOPS and dotenvx files: recognised, never parsed here. The import opens them through the tool (spec 16.2)."""
    return [], {f['app'] + ' encrypted file: opened through its own tool': 1}


# --------------------------------------------------- API clients and server apps (spec section 16.3)

SECRETISH = re.compile(r'(key|token|secret|password|passwd|pwd|auth|bearer|credential|apikey|private)', re.I)


def p_postman_env(data, f):
    j = parse_json(data)
    out, skipped = [], {}
    for v in j.get('values', []):
        if not v.get('value'):
            continue
        if v.get('type') == 'secret' or SECRETISH.search(v.get('key', '')):
            out.append(keys_item(v['key'], v['value'], j.get('name')))
        else:
            skipped['plain variable (not a secret)'] = skipped.get('plain variable (not a secret)', 0) + 1
    return out, skipped


def _postman_auth(auth, tag, out):
    if not auth:
        return
    t = auth.get('type')
    kv = {x['key']: x.get('value') for x in auth.get(t, []) if isinstance(x, dict)}
    if t == 'bearer' and kv.get('token'):
        out.append(keys_item(tag + ' bearer token', kv['token'], tag))
    elif t == 'apikey' and kv.get('value'):
        out.append(keys_item(kv.get('key') or (tag + ' api key'), kv['value'], tag))
    elif t == 'basic' and kv.get('password'):
        out.append(item('login', tag, [], {'username': kv.get('username'), 'password': kv['password']}, {}, [tag]))


def p_postman_collection(data, f):
    j = parse_json(data)
    name = j['info']['name']
    out = []
    _postman_auth(j.get('auth'), name, out)

    def walk(items):
        for it in items:
            if 'item' in it:
                walk(it['item'])
            else:
                _postman_auth((it.get('request') or {}).get('auth'), name, out)
    walk(j.get('item', []))
    for v in j.get('variable', []):
        if v.get('value') and SECRETISH.search(v.get('key', '')):
            out.append(keys_item(v['key'], v['value'], name))
    return out, {}


def p_insomnia(data, f):
    j = parse_json(data)
    out, skipped = [], {}
    for r in j['resources']:
        if r['_type'] == 'environment':
            for k, v in (r.get('data') or {}).items():
                if isinstance(v, str) and v and SECRETISH.search(k):
                    out.append(keys_item(k, v, r.get('name')))
                elif isinstance(v, str):
                    skipped['plain variable (not a secret)'] = skipped.get('plain variable (not a secret)', 0) + 1
        elif r['_type'] == 'request':
            a = r.get('authentication') or {}
            if a.get('type') == 'bearer' and a.get('token') and '{{' not in a['token']:
                out.append(keys_item(r.get('name', 'request') + ' bearer token', a['token']))
    return out, skipped


def p_bruno_env(data, f):
    text = data.decode('utf-8')
    out, skipped = [], {}
    m = re.search(r'^vars\s*\{\n(.*?)^\}', text, re.S | re.M)
    secret_names = set()
    s = re.search(r'^vars:secret\s*\[\n(.*?)^\]', text, re.S | re.M)
    if s:
        secret_names = {x.strip().rstrip(',') for x in s.group(1).splitlines() if x.strip()}
        skipped['secret variable (Bruno keeps its value outside the file)'] = len(secret_names)
    for line in (m.group(1) if m else '').splitlines():
        k, sep, v = line.strip().partition(':')
        if sep and v.strip() and SECRETISH.search(k):
            out.append(keys_item(k.strip(), v.strip()))
        elif sep:
            skipped['plain variable (not a secret)'] = skipped.get('plain variable (not a secret)', 0) + 1
    return out, skipped


def p_k8s_secret(data, f):
    y = mini_yaml(data.decode('utf-8'))
    name = jpath(y, 'metadata.name') if isinstance(y.get('metadata'), dict) else None
    out = []
    for k, v in (y.get('data') or {}).items():
        out.append(keys_item(k, base64.b64decode(v).decode('utf-8'), name))
    for k, v in (y.get('stringData') or {}).items():
        out.append(keys_item(k, v, name))
    return out, {}


def p_filezilla(data, f):
    root = ET.fromstring(data.decode('utf-8-sig'))
    out, skipped = [], {}
    for s in root.iter('Server'):
        p = s.find('Pass')
        if p is not None and p.get('encoding') == 'crypt':
            skipped['FileZilla password under its master password'] = skipped.get('FileZilla password under its master password', 0) + 1
            continue
        pw = base64.b64decode(p.text).decode('utf-8') if p is not None and p.get('encoding') == 'base64' else (p.text if p is not None else None)
        proto = {'0': 'ftp', '1': 'sftp', '3': 'ftps', '4': 'ftpes'}.get(s.findtext('Protocol') or '0', 'ftp')
        out.append(item('server', s.findtext('Name') or s.findtext('Host'), [],
                        {'username': s.findtext('User'), 'password': pw, 'host': s.findtext('Host'), 'port': s.findtext('Port')},
                        {'Protocol': proto}))
    return out, skipped


PARSERS = {k[2:].replace('_', '-'): v for k, v in globals().items() if k.startswith('p_')}
PARSERS['csv-map'] = csv_map


def parse(fmt_id, data, extra=None):
    f = dict(FORMATS[fmt_id], **(extra or {}))
    return PARSERS[f['parser']](data, f)
