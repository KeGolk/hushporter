"""Reference model of the scanner's detection, in Python, for checking the catalog and the fixture corpus in the
cloud. It is not the product: the Find core in Swift (native/Sources/VaultCore/Find) is. Where the two disagree on a
fixture, one of them is wrong and the fixture says which.

Nothing here holds a value. Fake values are made at run time by `fill`, from the generators in providers.json.
Run with `python3 -I` so nothing is imported from the current folder.
"""
import base64, hashlib, json, math, os, re, secrets as _rnd, urllib.parse

D5 = '-' * 5   # PEM dashes, built so this file never holds a PEM-shaped line

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)            # scanner/
REPO = os.path.dirname(ROOT)            # repo root


def load(name):
    with open(os.path.join(ROOT, 'catalog', name), encoding='utf-8') as f:
        return json.load(f)


RULES, PROVIDERS, SOURCES = load('rules.json'), load('providers.json'), load('sources.json')
ALPHA = PROVIDERS['alphabets']

# ---------------------------------------------------------------- parity with the Swift source

def swift(path):
    with open(os.path.join(REPO, path), encoding='utf-8') as f:
        return f.read()


def shapes_table():
    """(name, pattern) in Shapes.table order, read from Shapes.swift."""
    src = swift('native/Sources/VaultCore/Shapes.swift')
    body = src[src.index('static let table'):src.index('static let kinds')]
    out = []
    for m in re.finditer(r'\(\s*"([^"]+)",\s*#"(.*?)"#,\s*\[', body, re.S):
        out.append((m.group(1), m.group(2)))
    return out


def swift_string_list(src, anchor):
    i = src.index(anchor)
    j = src.index('[', i)
    k = src.index(']', j)
    return re.findall(r'"([^"]*)"', src[j:k])


def doctor_lists():
    src = swift('native/Sources/VaultCore/Doctor.swift')
    fn = src[src.index('static func secretName'):src.index('static func literal')]
    excluded = re.findall(r'"([A-Z]+)"', fn[fn.index('guard let last'):fn.index('let words')])
    words = re.findall(r'"([A-Z]+)"', fn[fn.index('let words'):fn.index('return parts')])
    suffixes = re.findall(r'hasSuffix\("([A-Z]+)"\)', fn)
    lit = src[src.index('static func literal'):src.index('static func plainEnv')]
    prefixes = re.findall(r'hasPrefix\("([^"]+)"\)', lit)
    contains = re.findall(r'contains\("([^"]+)"\)', lit)
    minlen = int(re.search(r't\.count >= (\d+)', lit).group(1))
    return dict(excluded=excluded, words=words, suffixes=suffixes, prefixes=prefixes, contains=contains, minlen=minlen)


def keyshape_min():
    return int(re.search(r'minLength = (\d+)', swift('native/Sources/VaultCore/KeyShape.swift')).group(1))


def keyprobe_hosts():
    src = swift('native/Sources/VaultCore/KeyProbe.swift')
    body = src[src.index('static let paths'):src.index('public static func probe')]
    return set(re.findall(r'^\s*"([a-z0-9.-]+)":', body, re.M))


def gate_pattern():
    src = swift('egress/Sources/GateCore/Gate.swift')
    m = re.search(r'public static let pattern = try! NSRegularExpression\(\s*pattern: "(.*?)"\)', src, re.S)
    return m.group(1).replace('\\\\', '\\')


TABLE = shapes_table()
COMPILED = [(n, re.compile(p.encode(), re.S)) for n, p in TABLE]
HANDLE = re.compile(RULES['references']['standInHandle'].encode())
PROV = {p['kind']: p for p in PROVIDERS['providers']}

# ---------------------------------------------------------------- fake values

def rand(alphabet, n):
    a = ALPHA.get(alphabet, alphabet)
    return ''.join(_rnd.choice(a) for _ in range(n))


def from_gen(g, length=None):
    if g.get('jwt'):
        return 'eyJ' + rand('b64url', 30) + '.eyJ' + rand('b64url', 60) + '.' + rand('b64url', 43)
    if 'parts' in g:
        parts = []
        for i, p in enumerate(g['parts']):
            if isinstance(p, str):
                parts.append(p)
            else:
                n = p[1] if (length is None or i != len(g['parts']) - 1) else length
                parts.append(rand(p[0], n))
        return g.get('prefix', '') + ''.join(parts)
    return g['prefix'] + rand(g['alphabet'], g['length'] if length is None else length)


def wrap64(b, width=64):
    s = base64.b64encode(b).decode()
    return '\n'.join(s[i:i + width] for i in range(0, len(s), width))


def openssh_blob(cipher):
    def string(b):
        return len(b).to_bytes(4, 'big') + b
    kdf = b'bcrypt' if cipher != 'none' else b'none'
    opts = string(os.urandom(16)) + (16).to_bytes(4, 'big') if cipher != 'none' else b''
    pub = string(b'ssh-ed25519') + string(os.urandom(32))
    return (b'openssh-key-v1\0' + string(cipher.encode()) + string(kdf) + string(opts) + (1).to_bytes(4, 'big')
            + string(pub) + string(os.urandom(160)))


def pem(kind):
    if kind in ('openssh', 'openssh-enc'):
        body = openssh_blob('none' if kind == 'openssh' else 'aes256-ctr')
        return f'{D5}BEGIN OPENSSH PRIVATE KEY{D5}\n' + wrap64(body, 70) + f'\n{D5}END OPENSSH PRIVATE KEY{D5}'
    label = {'pkcs8': 'PRIVATE KEY', 'rsa': 'RSA PRIVATE KEY', 'ec': 'EC PRIVATE KEY',
             'encrypted-pkcs8': 'ENCRYPTED PRIVATE KEY'}[kind]
    return f'{D5}BEGIN {label}{D5}\n' + wrap64(os.urandom(600)) + f'\n{D5}END {label}{D5}'


def shape_gen(kind, prefix=None):
    p = PROV[kind]
    if prefix:
        v = next(v for v in p['variants'] if v['prefix'] == prefix)
        return v['generator']
    return p['generator']


def shape_value(kind, prefix=None):
    g = shape_gen(kind, prefix)
    if 'pem' in g:
        return pem(g['pem'])
    return from_gen(g)


def hits(b):
    """Every shape in b, earliest first; at one start the earlier table row wins, as the scanner resolves overlaps."""
    found = [(m.start(), i, m.end(), n) for i, (n, rx) in enumerate(COMPILED) for m in rx.finditer(b)]
    return [(n, s, e) for s, i, e, n in sorted(found)]


def clean_line(v):
    return not hits(('note ' + v + ' end').encode())


def near_short(kind):
    g = shape_gen(kind)
    if 'pem' in g:
        return f'{D5}BEGIN PRIVATE KEY{D5}\n' + wrap64(os.urandom(300))   # no END line
    if g.get('jwt'):
        return 'eyJ' + rand('b64url', 30) + '.eyJ' + rand('b64url', 60) + '.' + rand('b64url', 15)
    rx = dict(COMPILED)[kind]
    if 'parts' in g:   # one run of the first part's alphabet, total length varied
        make = lambda n: g.get('prefix', '') + rand(g['parts'][0][0], n)
        top = sum(p[1] if not isinstance(p, str) else len(p) for p in g['parts'])
    else:
        make = lambda n: from_gen(g, n)
        top = g['length']
    minimum = next((n for n in range(1, top + 1) if rx.fullmatch(make(n).encode())), None)
    assert minimum, kind
    for _ in range(50):
        v = make(minimum - 1)
        if clean_line(v):
            return v
    raise AssertionError('no clean near-short for ' + kind)


def near_prefix(kind):
    g = shape_gen(kind)
    if 'pem' in g:
        return pem('pkcs8').replace('PRIVATE KEY', 'PRIVATE KEX')
    prefix = 'eyJ' if g.get('jwt') else g['prefix']
    for _ in range(50):
        v = shape_value(kind)
        found = _near_prefix_from(v, prefix, g)
        if found:
            return found
    raise AssertionError('no clean near-prefix for ' + kind)


def _near_prefix_from(v, prefix, g):
    for i in reversed(range(len(prefix))):
        for c in 'qQzZ9':
            if prefix[i] == c:
                continue
            cand = v[:i] + c + v[i + 1:]
            if g.get('jwt'):
                cand = cand.replace('.eyJ', '.eyK', 1)
            if clean_line(cand):
                return cand
    return None


def example_value(kind):
    """A value of the right shape that a person would write in docs: low entropy or an example word."""
    g = shape_gen(kind)
    if 'pem' in g or g.get('jwt'):
        if g.get('jwt'):
            return 'eyJ' + 'example' * 2 + '.eyJ' + 'example' * 2 + '.' + 'example' * 3
        return f'{D5}BEGIN PRIVATE KEY{D5}\n...\n{D5}END PRIVATE KEY{D5}'

    def fill_from(alphabet, n):
        a = ALPHA.get(alphabet, alphabet)
        if '_' in a and 'y' in a:
            return ('your_key_here_' + 'x' * n)[:n]
        c = next(ch for ch in 'xX0' if ch in a)
        return c * n
    if 'parts' in g:
        return g.get('prefix', '') + ''.join(p if isinstance(p, str) else fill_from(p[0], p[1]) for p in g['parts'])
    return g['prefix'] + fill_from(g['alphabet'], g['length'])


def handle(name):
    b62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    r = rand(b62, 24)
    d = hashlib.sha256(f'sti1_{name}_{r}'.encode()).digest()
    x = int.from_bytes(d[:8], 'big') % 62 ** 6
    s = ''
    for _ in range(6):
        s = b62[x % 62] + s
        x //= 62
    return f'sti1_{name}_{r}{s}'


PW = ALPHA['alnum'] + '!#%*+-=?@^_~'


def password(n, extra=''):
    while True:
        v = ''.join(_rnd.choice(PW + extra) for _ in range(n))
        if all(c in v for c in extra) and sum(c.isdigit() for c in v) and clean_line(v) and not is_example(v):
            return v


def generate(gen):
    kind, _, arg = gen.partition(':')
    if kind == 'shape':
        k, _, pre = arg.partition('@')
        return shape_value(k, pre or None)
    if kind == 'near-short':
        return near_short(arg)
    if kind == 'near-prefix':
        return near_prefix(arg)
    if kind == 'example':
        return example_value(arg)
    if kind == 'random':
        while True:
            v = rand('alnum', int(arg))
            if clean_line(v) and sum(c.isdigit() for c in v) and not is_example(v):
                return v
    if kind == 'password':
        return password(int(arg))
    if kind == 'password-esc':
        return password(int(arg), '"\\')
    if kind == 'password-utf8':
        return password(int(arg) - 1) + 'ć'
    if kind == 'aws-secret':
        return from_gen(next(f for f in PROVIDERS['fieldKinds'] if f['kind'] == 'aws secret access key')['generator'])
    if kind == 'pem':
        return pem(arg)
    if kind == 'handle':
        return handle(arg)
    if kind == 'prefixed-handle':
        pre, _, name = arg.partition('+')
        return pre + handle(name)
    if kind == 'low-entropy':
        return 'a' * int(arg)
    if kind == 'uuid':
        h = os.urandom(16).hex()
        return f'{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}'
    raise ValueError('unknown generator ' + gen)


def encode(value, enc):
    if not enc:
        return value
    if enc == 'b64':
        return base64.b64encode(value.encode()).decode()
    if enc == 'docker-auth':
        return base64.b64encode(('fixture-user:' + value).encode()).decode()
    if enc == 'pct':
        return urllib.parse.quote(value, safe='')
    if enc == 'json':
        return json.dumps(value, ensure_ascii=False)[1:-1]
    if enc == 'toml':
        return value.replace('\\', '\\\\').replace('"', '\\"')
    raise ValueError('unknown encoding ' + enc)


TOKEN = re.compile(r'\{\{([a-z][a-z0-9]*):([^}|]+)(?:\|([a-z0-9-]+))?\}\}')


def fill(template):
    """Template text to (bytes, {id: value}). Values exist only in memory and in the caller's output folder."""
    values = {}

    def sub(m):
        tid, gen, enc = m.group(1), m.group(2), m.group(3)
        if tid in values:
            raise ValueError('token id used twice: ' + tid)
        values[tid] = generate(gen)
        return encode(values[tid], enc)
    return TOKEN.sub(sub, template).encode('utf-8'), values


def metafy(b):
    """zsh history bytes: a byte that zsh keeps for its tokens is written as Meta (0x83) and the byte XOR 32.
    [verify on a real .zsh_history: the range zsh treats as meta, here 0x83 to 0xA2 and NUL]"""
    out = bytearray()
    for c in b:
        if c == 0 or 0x83 <= c <= 0xA2:
            out += bytes([0x83, c ^ 0x20])
        else:
            out.append(c)
    return bytes(out)


def unmetafy(b):
    """(bytes, map from each output byte to its offset in b)."""
    out, where, i = bytearray(), [], 0
    while i < len(b):
        if b[i] == 0x83 and i + 1 < len(b):
            out.append(b[i + 1] ^ 0x20)
            where.append(i)
            i += 2
        else:
            out.append(b[i])
            where.append(i)
            i += 1
    return bytes(out), where

# ---------------------------------------------------------------- the reference detector


def name_parts(n):
    n = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', n)
    return [p for p in re.split(r'[_\-.]', n.upper()) if p]


def secret_name(n):
    sn = RULES['secretName']
    parts = name_parts(n)
    if not parts:
        return False
    if parts[-1] in sn['excludedLastParts'] + sn['scannerExtraExcludedLastParts']:
        return False
    suffixes = sn['suffixes'] + sn.get('scannerExtraSuffixes', [])
    return any(p in sn['words'] or any(p.endswith(s) for s in suffixes) for p in parts)


def is_password_name(n):
    parts = name_parts(n)
    return bool(parts) and any(parts[-1].endswith(w) for w in RULES['secretName']['passwordWords'])


def entropy(s):
    if not s:
        return 0.0
    counts = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    return -sum(v / len(s) * math.log2(v / len(s)) for v in counts.values())


def is_reference(v):
    lit = RULES['literal']
    t = v.strip()
    if any(t.startswith(p) for p in lit['notPrefixes'] + lit['scannerExtraNotPrefixes']):
        return True
    if any(c in t for c in lit['notContains'] + lit['scannerExtraNotContains']):
        return True
    if HANDLE.search(t.encode()):
        return True
    if any(m in t for m in RULES['references']['marks']):
        return True
    if re.fullmatch(RULES['references']['envRef'], t):
        return True
    return False


def is_example(v, prefix_len=0):
    low = v.lower()
    ex = RULES['exampleMarkers']
    if any(w in low for w in ex['words']):
        return True
    rest = v[prefix_len:]
    return len(rest) >= ex['entropyMinLength'] and entropy(rest) < ex['maxEntropyBits']


def not_secret(v, name=''):
    ns = RULES['notSecretValues']
    t = v.strip()
    if len(t) < RULES['minLength']:
        return True
    if t.lower() in ns['booleans'] or (ns['digitsOnly'] and t.isdigit()):
        return True
    if re.fullmatch(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', t) and \
            any(name.upper().endswith(s) for s in ns['uuidWhenNameEndsWith']):
        return True
    if ns['urlWithoutUserinfo'] and re.match(r'^[a-z][a-z0-9+.-]*://[^/@\s]*(/|$)', t) and '@' not in t.split('/')[2]:
        return True
    if ns['absolutePath'] and t.startswith('/'):
        return True
    return False


class Cand:
    def __init__(self, start, end, value, key=None, path=None, structured=False, field_kind=None, decoded=False, rule=None):
        self.start, self.end, self.value, self.key, self.path, self.rule = start, end, value, key, path, rule or {}
        self.structured, self.field_kind, self.decoded = structured, field_kind, decoded


def glob_match(pattern, path):
    """pattern: dotted, * matches one segment; path: a list of segments (a key may hold dots: ghcr.io)."""
    if pattern == '*':
        return True
    pp, xp = pattern.split('.'), path
    if len(pp) != len(xp):
        return False
    return all(re.fullmatch(re.escape(a).replace(r'\*', '.*'), b) for a, b in zip(pp, xp))


def field_rule(source, path, key):
    for f in (source or {}).get('secretFields', []):
        if glob_match(f['path'], path):
            if f.get('when') == 'secretName' and not secret_name(key):
                continue
            return f
    return None

# -- per-format value spans: (start, end, raw_text, key, path, kind) where raw is the literal content


def unquote_shell(raw):
    r = raw.strip()
    lead = len(raw) - len(raw.lstrip())
    if len(r) >= 2 and r[0] == r[-1] and r[0] in '\'"':
        inner = r[1:-1]
        return lead + 1, lead + 1 + len(inner), inner if r[0] == "'" else inner.replace('\\"', '"').replace('\\\\', '\\')
    cut = re.search(r'\s#', r)
    v = r[:cut.start()] if cut else r
    return lead, lead + len(v), v


def spans_lines(text, rx, key_group, val_group):
    out, pos = [], 0
    for line in text.split('\n'):
        m = rx.match(line)
        if m:
            s, e, v = unquote_shell(m.group(val_group))
            base = pos + m.start(val_group)
            out.append((base + s, base + e, v, m.group(key_group), [m.group(key_group)]))
        pos += len(line) + 1
    return out


DOTENV = re.compile(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$')
FISH = re.compile(r'^\s*set\s+(?:-[a-zA-Z]+\s+)*([A-Za-z_][A-Za-z0-9_]*)\s+(.*)$')
PROPS = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_.\-]*)\s*[=:]\s*(.*)$')
ASSIGN = re.compile(r'(?:^|[\s;&|(])(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(\'[^\']*\'|"[^"]*"|[^\s;&|)]+)')


def spans_dotenv(text):
    return spans_lines(text, DOTENV, 1, 2)


def spans_shell(text):
    return spans_lines(text, DOTENV, 1, 2) + spans_lines(text, FISH, 1, 2)


def spans_history(text):
    out, pos = [], 0
    for line in text.split('\n'):
        body = line.split(';', 1)[1] if line.startswith(': ') and ';' in line else line
        off = len(line) - len(body)
        for m in ASSIGN.finditer(body):
            s, e, v = unquote_shell(m.group(2))
            base = pos + off + m.start(2)
            out.append((base + s, base + e, v, m.group(1), [m.group(1)]))
        pos += len(line) + 1
    return out


def spans_ini(text):
    out, pos, section = [], 0, ''
    for line in text.split('\n'):
        t = line.strip()
        m = re.match(r'^\[\s*(?:profile\s+)?([^\]]+?)\s*\]$', t)
        if m:
            section = m.group(1)
        else:
            m = re.match(r'^(\s*)([A-Za-z0-9_.\-]+)\s*[=:]\s*(.*?)\s*$', line)
            if m and not t.startswith(('#', ';')):
                s, e, v = unquote_shell(m.group(3))
                base = pos + m.start(3)
                out.append((base + s, base + e, v, m.group(2), [section, m.group(2)] if section else [m.group(2)]))
        pos += len(line) + 1
    return out


def spans_props(text):
    return spans_lines(text, PROPS, 1, 2)


def spans_npmrc(text):
    out, pos = [], 0
    for line in text.split('\n'):
        m = re.match(r'^\s*([^=#\s][^=]*?)\s*=\s*(.*?)\s*$', line)
        if m:
            s, e, v = unquote_shell(m.group(2))
            base = pos + m.start(2)
            key = m.group(1)
            out.append((base + s, base + e, v, key.rsplit(':', 1)[-1], [key]))
        pos += len(line) + 1
    return out


def spans_netrc(text):
    out = []
    toks = list(re.finditer(r'\S+', text))
    machine = None
    for i, t in enumerate(toks):
        w = t.group(0)
        if w == 'machine' and i + 1 < len(toks):
            machine = toks[i + 1].group(0)
        if w == 'password' and i + 1 < len(toks):
            n = toks[i + 1]
            out.append((n.start(), n.end(), n.group(0), 'password', ['password'], machine))
    return out


def spans_toml(text):
    out, pos, section = [], 0, ''
    for line in text.split('\n'):
        t = line.strip()
        if t.startswith('[') and t.endswith(']') and not t.startswith('[['):
            section = t.strip('[]').strip()
        elif t and not t.startswith('#') and '=' in t:
            m = re.match(r'^(\s*)("?[A-Za-z0-9_.\-]+"?)\s*=\s*(.*)$', line)
            if m:
                key = m.group(2).strip('"')
                rest, rbase = m.group(3), pos + m.start(3)
                if rest.startswith('{'):
                    for im in re.finditer(r'([A-Za-z0-9_\-]+)\s*=\s*"((?:[^"\\]|\\.)*)"', rest):
                        v = im.group(2).replace('\\"', '"').replace('\\\\', '\\')
                        out.append((rbase + im.start(2), rbase + im.end(2), v, im.group(1), (section.split('.') if section else []) + [key, im.group(1)]))
                else:
                    sm = re.match(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'|(\S+)', rest)
                    g = 1 if sm.group(1) is not None else 2 if sm.group(2) is not None else 3
                    v = sm.group(g)
                    if g == 1:
                        v = v.replace('\\"', '"').replace('\\\\', '\\')
                    out.append((rbase + sm.start(g), rbase + sm.end(g), v, key, (section.split('.') if section else []) + [key]))
        pos += len(line) + 1
    return out


def spans_yaml(text):
    """`key: value` lines with a dotted path from indentation; `- ` list items are `*`."""
    out, pos, stack = [], 0, []
    for line in text.split('\n'):
        body = line.lstrip(' ')
        if not body or body.startswith('#'):
            pos += len(line) + 1
            continue
        ind = len(line) - len(body)
        item = body.startswith('- ')
        # a list may sit at its parent key's indent (`users:` then `- name:`), so an item only closes items
        while stack and (stack[-1][0] > ind or (stack[-1][0] == ind and (not item or stack[-1][1] == '*'))):
            stack.pop()
        boff = ind
        if item:
            stack.append((ind, '*'))
            body, boff = body[2:], ind + 2
        m = re.match(r'^("[^"]*"|\'[^\']*\'|[A-Za-z0-9_.\-/]+)\s*:(?:\s+(.*?))?\s*$', body)
        if m:
            key = m.group(1).strip('"\'')
            val = m.group(2)
            path = [p for _, p in stack] + [key]
            if val and not val.startswith(('|', '>')):
                s, e, v = unquote_shell(val)
                base = pos + boff + m.start(2)
                out.append((base + s, base + e, v, key, path))
            else:
                stack.append((boff, key))
        pos += len(line) + 1
    return out


def spans_json(text):
    """String values with their dotted key path; JSONC comments allowed."""
    out, i, n = [], 0, len(text)

    def ws():
        nonlocal i
        while i < n:
            if text[i] in ' \t\r\n,:':
                i += 1
            elif text.startswith('//', i):
                i = text.index('\n', i) if '\n' in text[i:] else n
            elif text.startswith('/*', i):
                i = text.index('*/', i) + 2
            else:
                break

    def string():
        nonlocal i
        assert text[i] == '"'
        start, i = i + 1, i + 1
        while text[i] != '"':
            i += 2 if text[i] == '\\' else 1
        end, i = i, i + 1
        return start, end, json.loads('"' + text[start:end] + '"')

    def value(path, key):
        nonlocal i
        ws()
        c = text[i]
        if c == '{':
            i += 1
            while True:
                ws()
                if text[i] == '}':
                    i += 1
                    return
                _, _, k = string()
                ws()
                value(path + [k], k)
        elif c == '[':
            i += 1
            while True:
                ws()
                if text[i] == ']':
                    i += 1
                    return
                value(path + ['*'], key)
        elif c == '"':
            s, e, v = string()
            out.append((s, e, v, key, list(path)))
        else:
            m = re.compile(r'[^\s,\]}]+').match(text, i)
            i = m.end()
    value([], '')
    return out


def spans_xml(text):
    """`<tag>value</tag>` on one line, with the path of open tags above it."""
    out, pos, stack = [], 0, []
    for line in text.split('\n'):
        for m in re.finditer(r'<(/?)([A-Za-z0-9_.\-]+)[^>]*?(/?)>', line):
            if m.group(1):
                if stack and stack[-1] == m.group(2):
                    stack.pop()
            elif not m.group(3):
                stack.append(m.group(2))
        m = re.match(r'^\s*<([A-Za-z0-9_.\-]+)>([^<]*)</\1>\s*$', line)
        if m:
            out.append((pos + m.start(2), pos + m.end(2), m.group(2), m.group(1), stack + [m.group(1)]))
        pos += len(line) + 1
    return out


PARSERS = {'xml-lines': spans_xml, 'dotenv': spans_dotenv, 'shell': spans_shell, 'ini': spans_ini, 'properties': spans_props,
           'npmrc': spans_npmrc, 'netrc': spans_netrc, 'toml': spans_toml, 'yaml-lines': spans_yaml,
           'json': spans_json, 'jsonc': spans_json, 'plain-history': spans_history, 'zsh-history': spans_history}


def parser_for(path, source):
    if source and source['parser'] != 'by-file-type':
        return source['parser']
    base = os.path.basename(path)
    if base in ('.env', '.envrc', '.dev.vars') or base.startswith('.env.') or base.endswith('.env'):
        return 'dotenv'
    if base == '.npmrc':
        return 'npmrc'
    ext = base.rsplit('.', 1)[-1].lower() if '.' in base else ''
    return {'json': 'json', 'yaml': 'yaml-lines', 'yml': 'yaml-lines', 'toml': 'toml', 'ini': 'ini', 'cfg': 'ini',
            'conf': 'ini', 'properties': 'properties'}.get(ext, 'text')


def source_for(path):
    best = None
    for s in SOURCES['sources']:
        for p in s['paths']:
            if p == '**':
                continue
            rx = '^' + re.escape(p).replace(r'\*\*', '.*').replace(r'\*', '[^/]*') + '$'
            if re.match(rx, path):
                best = s
    return best or next(s for s in SOURCES['sources'] if s['id'] == 'home-walk')


def variant(kind, value):
    p = PROV[kind]
    best = None
    for v in p.get('variants', []):
        if value.startswith(v['prefix']) and (best is None or len(v['prefix']) > len(best['prefix'])):
            best = v
    return best or p


def pem_protected(block):
    if 'ENCRYPTED' in block.split('\n', 1)[0] or 'Proc-Type: 4,ENCRYPTED' in block:
        return True
    if 'OPENSSH PRIVATE KEY' in block:
        body = ''.join(l for l in block.split('\n')[1:-1])
        raw = base64.b64decode(body + '=' * (-len(body) % 4))
        if raw.startswith(b'openssh-key-v1\0'):
            n = int.from_bytes(raw[15:19], 'big')
            return raw[19:19 + n] != b'none'
    return False


GENERIC_LAST = {'SECRET', 'KEY', 'TOKEN', 'PASSWORD', 'PASSWD', 'PASS', 'API', 'APIKEY', 'AUTH', 'SECRET_KEY',
                'API_KEY', 'API_TOKEN', 'AUTH_TOKEN', 'ACCESS_TOKEN', 'CLIENT_SECRET', 'PRIVATE_KEY'}


def to_name(s):
    s = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', s)
    s = re.sub(r'[^A-Za-z0-9]+', '_', s).strip('_').upper()
    return s if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', s or '-') else None


def suggest_name(c, source, provider_name, rel):
    if c.rule.get('name'):
        return c.rule['name']
    fixed = source.get('nameFrom') if source else None
    if source and source['id'] == 'terraform':
        return 'TF_TOKEN_' + to_name(c.path[-2] if c.path and len(c.path) > 1 else '')
    if source and source['id'] in ('aws-credentials', 'aws-config'):
        prof = c.path[0] if c.path and len(c.path) > 1 else 'default'
        base = c.key.upper()
        return base if prof == 'default' else f'{base}_{to_name(prof)}'
    if source and source['id'] == 'ssh-keys':
        return 'SSH_KEY_' + to_name(os.path.basename(rel))
    if source and source['id'] == 'kube':
        return 'KUBE_' + ('KEY' if c.key == 'client-key-data' else 'TOKEN')
    if source and source['id'] in ('git-credentials', 'netrc', 'docker'):
        if provider_name:
            return provider_name
        host = c.path[-2] if source['id'] == 'docker' and c.path and len(c.path) > 1 else (c.path or [''])[0]
        return {'git-credentials': 'GIT_', 'netrc': 'NETRC_', 'docker': 'DOCKER_'}[source['id']] + to_name(host)
    if fixed and re.fullmatch(r'[A-Z_][A-Z0-9_]*', fixed):
        return fixed
    if c.field_kind == 'password in URL':
        return (to_name(c.key) or 'URL') + '_PASSWORD'
    keyish = c.key and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_\-]*', c.key)
    if keyish and (c.structured or secret_name(c.key)) and c.key.lower() not in ('authorization', 'auth', 'x-api-key'):
        n = to_name(c.key)
        if n and n in GENERIC_LAST and c.path and len(c.path) > 1:
            parent = c.path[-2]
            if parent not in ('*', 'env', 'headers'):
                n = to_name(parent + '_' + c.key)
        if n:
            return n
    return provider_name


def detect(rel, data, source_id=None):
    """Findings for one file: [dict(start, end, value, kind, provider, name, confidence, status)].
    source_id: read the file as that source although it sits elsewhere (a second fixture for one place)."""
    source = next(s for s in SOURCES['sources'] if s['id'] == source_id) if source_id else source_for(rel)
    parser = parser_for(rel, source)
    where = None
    orig_len = len(data)
    if parser == 'zsh-history':
        data, where = unmetafy(data)
    text = data.decode('utf-8', errors='surrogateescape')
    # byte offsets: work on bytes for shapes, map char offsets of text spans to bytes
    char_to_byte = None

    def b(i):
        nonlocal char_to_byte
        if char_to_byte is None:
            char_to_byte, acc = [], 0
            for ch in text:
                char_to_byte.append(acc)
                acc += len(ch.encode('utf-8', errors='surrogateescape'))
            char_to_byte.append(acc)
        return char_to_byte[i]

    cands = []
    if parser in PARSERS:
        for sp in PARSERS[parser](text):
            s, e, v, key, path = sp[:5]
            rule = field_rule(source, path, key)
            if parser == 'netrc':
                path = [sp[5] or '']
            cands.append(Cand(b(s), b(e), v, key, path, structured=bool(rule), field_kind=(rule or {}).get('kind'), rule=rule))
            if rule and rule.get('decode') in ('docker-auth', 'base64'):
                cands[-1].decoded = rule['decode']
    elif parser == 'git-credentials':
        pos = 0
        for line in text.split('\n'):
            m = re.match(r'^[a-z]+://([^:@/]+):([^@/]+)@([^/\s]+)', line)
            if m:
                v = urllib.parse.unquote(m.group(2))
                cands.append(Cand(b(pos + m.start(2)), b(pos + m.end(2)), v, 'password', [m.group(3)], structured=True,
                                  field_kind='password'))
            pos += len(line) + 1
    elif parser in ('whole-file', 'pem'):
        t = text.strip()
        s = text.index(t) if t else 0
        cands.append(Cand(b(s), b(s + len(t)), t, None, ['*'], structured=True))

    # URL userinfo inside any value
    extra = []
    for c in cands:
        m = re.match(r'^[a-z][a-z0-9+.-]*://([^:@/\s]+):([^@/\s]+)@', c.value)
        if m and not c.decoded:
            pw = urllib.parse.unquote(m.group(2))
            raw = c.value.encode()
            extra.append(Cand(c.start + len(raw[:m.start(2)]), c.start + len(raw[:m.end(2)]), pw, c.key, c.path,
                              structured=True, field_kind='password in URL', rule=c.rule))
            c.value = ''
    cands += extra

    findings = []

    def add(start, end, value, kind, confidence, extra_status=None):
        findings.append(dict(start=start, end=end, value=value, kind=kind, confidence=confidence, status=extra_status))

    shape_hits = []
    for idx, (kind, rx) in enumerate(COMPILED):
        for m in rx.finditer(data):
            shape_hits.append((m.start(), idx, m.end(), kind))
    shape_hits.sort()
    kept, last_end = [], -1
    for s, idx, e, kind in shape_hits:
        if s >= last_end:
            kept.append((s, e, kind))
            last_end = e
    used = set()
    for c in cands:
        v = c.value
        if c.decoded == 'docker-auth':
            try:
                v = base64.b64decode(v).decode().split(':', 1)[1]
            except Exception:
                continue
        elif c.decoded == 'base64':
            try:
                v = base64.b64decode(v).decode()
            except Exception:
                continue
        weak = not v or len(v.strip()) < RULES['minLength'] or is_reference(v) or is_example(v)
        if weak or (not c.structured and not_secret(v, c.key or '')):
            for i, (s, e, k) in enumerate(kept):
                if c.start <= s and e <= c.end:
                    used.add(i)
            continue
        inner = [(i, s, e, k) for i, (s, e, k) in enumerate(kept) if c.start <= s and e <= c.end]
        if c.decoded:
            dh = [(n, s, e) for n, rx in COMPILED for m in [rx.search(v.encode())] if m for s, e in [(m.start(), m.end())]]
            kind = dh[0][0] if dh else c.field_kind or 'password'
            dv = v.encode()[dh[0][1]:dh[0][2]].decode() if dh else v
            add(c.start, c.end, dv, kind, 'structured' if c.structured else 'shape')
            continue
        if inner:
            for i, s, e, k in inner:
                used.add(i)
                add(s, e, data[s:e].decode('utf-8', 'surrogateescape'), k, 'structured' if c.structured else 'shape')
            continue
        if c.structured:
            add(c.start, c.end, v, c.field_kind or ('password' if c.key and is_password_name(c.key) else 'secret by name'), 'structured')
            continue
        if c.key and secret_name(c.key):
            ok = len(v) >= RULES['minLength'] if is_password_name(c.key) else (
                len(v) >= RULES['nameLayer']['entropyMinLength'] and entropy(v) >= RULES['nameLayer']['entropyBits'])
            if ok:
                add(c.start, c.end, v, 'password' if is_password_name(c.key) else 'secret by name', 'name')
    for i, (s, e, k) in enumerate(kept):
        if i not in used:
            add(s, e, data[s:e].decode('utf-8', 'surrogateescape'), k, 'shape')

    out = []
    for f in findings:
        v, kind = f['value'], f['kind']
        status = f['status'] or 'new'
        if kind in PROV:
            var = variant(kind, v)
            pre = len(var.get('prefix') or (PROV[kind].get('generator') or {}).get('prefix') or '')
            if is_reference(v) or is_example(v, pre):
                continue
            provider, pname = var['provider'], var['name']
            status = var.get('status') or status
            if PROV[kind].get('lifetime') == 'short':
                status = 'shortLived'
            if kind == 'private key' and pem_protected(v):
                status = 'protected'
        else:
            if is_reference(v):
                continue
            provider, pname = None, None
            fk = next((x for x in PROVIDERS['fieldKinds'] if x['kind'] == kind), None)
            if fk and fk['provider']:
                provider, pname = fk['provider'], fk['name']
        c = next((c for c in cands if c.start <= f['start'] and f['end'] <= c.end and c.value != ''), None) \
            or next((c for c in cands if c.start <= f['start'] and f['end'] <= c.end), None) \
            or Cand(f['start'], f['end'], v)
        name = suggest_name(c, source, pname, rel)
        if c.rule.get('provider'):
            provider = c.rule['provider']
        if c.rule.get('status') and status == 'new':
            status = c.rule['status']
        if provider is None and c.key:
            hint = next((h for h in PROVIDERS['nameHints'] if h['word'] in name_parts(c.key)), None)
            if hint:
                provider = hint['provider']
        st, en = f['start'], f['end']
        if where is not None:
            st, en = where[st], (where[en] if en < len(where) else orig_len)
        out.append(dict(start=st, end=en, value=v, kind=kind, provider=provider, name=name,
                        confidence=f['confidence'], status=status))
    return sorted(out, key=lambda x: x['start'])
