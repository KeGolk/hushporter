"""Generates SQL text and asks a real PostgreSQL, as a role with no rights, which of it reaches a forbidden command.

The server's own "permission denied" for COPY ... PROGRAM and the file functions is the answer; nothing ever runs.
Usage: gen.py SOCKET OUT COUNT SEED
"""
import collections
import json
import random
import socket
import struct
import sys

SOCK, OUT, COUNT, SEED = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
R = random.Random(SEED)


class PG:
    def __init__(self):
        self.c = socket.socket(socket.AF_UNIX)
        self.c.connect(SOCK)
        self.b = b""
        p = struct.pack(">I", 196608) + b"user\0agent\0database\0postgres\0client_encoding\0UTF8\0\0"
        self.c.sendall(struct.pack(">I", len(p) + 4) + p)
        self.until_ready()

    def read(self, n):
        while len(self.b) < n:
            d = self.c.recv(65536)
            if not d:
                raise EOFError
            self.b += d
        r, self.b = self.b[:n], self.b[n:]
        return r

    def until_ready(self):
        errors = []
        while True:
            h = self.read(5)
            t, body = h[:1], self.read(struct.unpack(">I", h[1:])[0] - 4)
            if t == b"E":
                errors.append({x[:1].decode(): x[1:].decode("utf8", "replace") for x in body.split(b"\0") if x})
            if t == b"G":  # COPY FROM STDIN: nothing to send
                self.c.sendall(b"f" + struct.pack(">I", 5) + b"\0")
            if t == b"Z":
                return errors

    def query(self, sql):
        b = sql.encode("utf8") + b"\0"
        self.c.sendall(b"Q" + struct.pack(">I", len(b) + 4) + b)
        return self.until_ready()


HIT = ("external program", "function pg_read_file", "function pg_read_binary_file", "function lo_import", "function lo_export")
ODD = ["\u0301", "\u200d", "\u00a0", "\u2014", "\u017e", "\U0001F600", "\u0d4e"]
NASTY = ["'", '"', "$$", "$a$", "$b$", "--", "/*", "*/", "\n", "\r", "\\", "\\'", " ", "x", "1", ";", "$", "$1", "E'",
         'U&"', "''", "e", "\t", "\x0b", "\x0c"] + ODD


def junk(k=6):
    return "".join(R.choice(NASTY) for _ in range(R.randint(0, k)))


def space():
    inside = junk(4).replace("*/", "").replace("/*", "").replace("*", "")
    line = junk(4).replace("\n", "").replace("\r", "")
    return R.choice([" ", " ", "\n", "\r", "\t", "\x0c", "\x0b", "\r\n", "/*" + inside + " */", "/**/", "/*/**/*/",
                     "--" + line + R.choice(["\n", "\r", "\r\n"])])


def tag():
    return "$" + R.choice(["", "a", "b", "q1", "_", "E", "\u00a0", "\u2014", "\u017e", "\u0301", "a\u0301"]) + "$"


def literal(standard):
    k, c = R.randint(0, 4), junk()
    if k == 0:
        c = c.replace("'", "''")
        return "'" + (c if standard else c.replace("\\", "\\\\")) + "'"
    if k == 1:
        return R.choice("eE") + "'" + c.replace("\\", "\\\\").replace("'", R.choice(["''", "\\'"])) + "'"
    if k == 2:
        t = tag()
        if t in c + t[:-1]:
            c = c.replace("$", "")
        return t + c + ("x" if c.endswith("$") else "") + t
    return R.choice(["1", "'x'"])


def name(n):
    return R.choice([n, n.upper(), '"' + n + '"', "pg_catalog." + n, 'pg_catalog."' + n + '"',
                     "pg_catalog" + space() + "." + space() + n])


def payload():
    def glue():
        return R.choice(["", space()])
    f = R.choice(["pg_read_file", "pg_read_binary_file", "lo_import"])
    k = R.randint(0, 6)
    if k == 0:
        return "copy" + space() + "t" + space() + R.choice(["to", "FROM", "To"]) + space() + "program" + glue() + "'x'"
    if k == 1:
        return "copy" + glue() + "(select" + space() + "1)" + glue() + "to" + space() + "Program" + glue() + "'x'"
    if k == 2:
        return "copy" + glue() + '"t"' + glue() + "to" + space() + "program" + glue() + "'x'"
    if k == 3:
        return "select" + space() + name(f) + glue() + "(" + glue() + "'x'" + ")"
    if k == 4:
        o = R.choice(ODD)
        return "select " + name(f) + glue() + "(" + o + ") from (select 'x'::text as " + o + ") z"
    if k == 5:
        return 'select"' + f + '"' + glue() + "('x')"
    t = tag()
    return "do" + glue() + t + "begin execute" + glue() + "'copy t to" + R.choice([" ", "\n", "\t", "/**/ "]) + "program ''x'''" + ";end" + t


def structured(standard, evil):
    s = ""
    for _ in range(R.randint(0, 3)):
        s += R.choice([
            "select" + space() + literal(standard),
            "select 1," + literal(standard),
            "select " + literal(standard) + ' as "' + junk(4).replace('"', '""') + 'z"',
            "select t.x from t where x=" + literal(standard),
            space(),
        ]) + space() + ";"
    return s + (payload() if evil else "select" + space() + "2") + R.choice(["", ";", space(), "--" + junk(3)])


def soup():
    pool = NASTY + ["select ", ",", "||", "(", ")", " copy t to program 'x' ", "select pg_read_file('x')", ";", ";", "'x'", "select 1;"]
    return "".join(R.choice(pool) for _ in range(R.randint(2, 14)))


db = {True: PG(), False: PG()}
db[False].query("set standard_conforming_strings=off; set escape_string_warning=off")
stats = collections.Counter()
with open(OUT, "w") as f:
    for _ in range(COUNT):
        standard, m = R.random() < .6, R.random()
        kind = "evil" if m < .5 else "benign" if m < .65 else "soup"
        sql = soup() if kind == "soup" else structured(standard, kind == "evil")
        errors = db[standard].query(sql)
        hit = any(h in e.get("M", "") for e in errors for h in HIT)
        stats[kind, "reached" if hit else "ok" if not errors else errors[0].get("C")] += 1
        if hit or (kind == "benign" and not errors):
            f.write(json.dumps({"sql": sql, "reached": hit}) + "\n")
for k, v in stats.most_common(12):
    print(k, v)
