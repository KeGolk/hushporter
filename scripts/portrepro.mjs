// Repro for the fillcheck flake (2026-10-29): Node's listen(0) with no host binds the IPv6 wildcard [::]:P. Does
// macOS let another socket bind 127.0.0.1:P, and does Chrome's https://127.0.0.1:P then reach that one?
// Usage: copy into PLAYWRIGHT_DIR (as scripts/fillcheck does), then node portrepro.mjs WORKDIR (holds key.pem and
// cert.pem). Prints one line per check. Kept as the record of why every test server binds 127.0.0.1.
import { chromium } from "playwright";
import { createServer } from "node:https";
import { createServer as createHttp } from "node:http";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const work = process.argv[2];
const opts = { key: readFileSync(join(work, "key.pem")), cert: readFileSync(join(work, "cert.pem")) };
const listen = (srv, ...a) => new Promise((res, rej) => { srv.once("error", rej); srv.listen(...a, () => res(srv)) });
const page = "<!doctype html><p>tls</p>";

const ctx = await chromium.launchPersistentContext(join(work, "profile"), {
  channel: "chromium", headless: true, ignoreHTTPSErrors: true, args: ["--ignore-certificate-errors"],
});
// A fresh tab per visit: an error page's own navigation would otherwise interrupt the next goto.
const visit = async url => { const tab = await ctx.newPage(); try { await tab.goto(url, { timeout: 10000 }); return "loaded " + (await tab.textContent("body")).trim() } catch (e) { return String(e.message).split("\n")[0] } finally { await tab.close() } };

// Control: only the HTTPS server on [::]:P.
const a = await listen(createServer(opts, (_q, r) => r.end(page)), 0);
const P = a.address().port;
console.log(`control: https on ${a.address().address}:${P}; https://127.0.0.1:${P} -> ${await visit(`https://127.0.0.1:${P}/`)}`);
console.log(`control: https://localhost:${P} -> ${await visit(`https://localhost:${P}/`)}`);

// 1. A plain HTTP server binds 127.0.0.1:P explicitly while [::]:P is held.
let b;
try { b = await listen(createHttp((_q, r) => r.end("plain")), P, "127.0.0.1"); console.log(`bind 127.0.0.1:${P} while [::]:${P} is held: ALLOWED`) }
catch (e) { console.log(`bind 127.0.0.1:${P} while [::]:${P} is held: refused (${e.code})`) }
if (b) {
  a.closeAllConnections()  // Chrome keeps the control's connection alive; a reused one would never reach the imposter
  console.log(`with the imposter: https://127.0.0.1:${P} -> ${await visit(`https://127.0.0.1:${P}/`)}`);
  console.log(`with the imposter: https://localhost:${P} -> ${await visit(`https://localhost:${P}/`)}`);
  b.close();
}

// 2. Can an IPv4 port-0 bind elsewhere be handed P while [::]:P is held? Bind and close 127.0.0.1:0 many times.
let hits = 0, n = 0; const seen = new Set();
const t0 = Date.now();
while (n < 200000 && hits === 0) {
  const s = await listen(createHttp(), 0, "127.0.0.1"); const q = s.address().port; seen.add(q); n++
  if (q === P) hits++
  await new Promise(r => s.close(r));
}
console.log(`port-0 binds on 127.0.0.1 while [::]:${P} is held: ${n} binds, ${seen.size} distinct ports, handed ${P}: ${hits ? "YES" : "no"}`);

// 2b. The other order: IPv4 ports are held first (another test's servers), then Node's listen(0) with no host.
const held = [];
for (let i = 0; i < 2000; i++) held.push(await listen(createHttp(), 0, "127.0.0.1"));
const heldPorts = new Set(held.map(s => s.address().port));
let clash = 0, m = 0;
while (m < 20000 && !clash) {
  const s = await listen(createHttp(), 0); m++
  if (heldPorts.has(s.address().port)) clash = s.address().port
  await new Promise(r => s.close(r));
}
console.log(`[::] port-0 binds while 2000 ports are held on 127.0.0.1: ${m} binds, handed a held port: ${clash ? "YES (" + clash + ")" : "no"}`);
if (clash) {
  const imp = held.find(s => s.address().port === clash); imp.removeAllListeners("request"); imp.on("request", (_q, r) => r.end("plain"))
  const v = await listen(createServer(opts, (_q, r) => r.end(page)), clash);
  console.log(`  https on [::]:${clash} next to plain http on 127.0.0.1:${clash}: https://127.0.0.1:${clash} -> ${await visit(`https://127.0.0.1:${clash}/`)}`);
  console.log(`  https://localhost:${clash} -> ${await visit(`https://localhost:${clash}/`)}`);
  v.close();
}
for (const s of held) s.close();

// 3. The fix: bind the HTTPS server to 127.0.0.1 explicitly; the same imposter bind must be refused.
const c = await listen(createServer(opts, (_q, r) => r.end(page)), 0, "127.0.0.1");
const Q = c.address().port;
try { const d = await listen(createHttp(), Q, "127.0.0.1"); console.log(`fixed: bind 127.0.0.1:${Q} again: ALLOWED (fix does not hold)`); d.close() }
catch (e) { console.log(`fixed: bind 127.0.0.1:${Q} again: refused (${e.code})`) }
let fhits = 0, fn = 0; const t1 = Date.now();
while (fn < 200000 && fhits === 0) {
  const s = await listen(createHttp(), 0, "127.0.0.1"); fn++; if (s.address().port === Q) fhits++
  await new Promise(r => s.close(r));
}
console.log(`fixed: ${fn} port-0 binds on 127.0.0.1, handed ${Q}: ${fhits ? "YES" : "no"}`);
const held2 = [];
for (let i = 0; i < 2000; i++) held2.push(await listen(createHttp(), 0, "127.0.0.1"));
const held2Ports = new Set(held2.map(s => s.address().port));
let clash2 = 0, m2 = 0;
while (m2 < 20000 && !clash2) {
  const s = await listen(createServer(opts), 0, "127.0.0.1"); m2++
  if (held2Ports.has(s.address().port)) clash2 = s.address().port
  await new Promise(r => s.close(r));
}
for (const s of held2) s.close();
console.log(`fixed: 127.0.0.1 port-0 binds while 2000 ports are held on 127.0.0.1: ${m2} binds, handed a held port: ${clash2 ? "YES" : "no"}`);
console.log(`fixed: https://127.0.0.1:${Q} -> ${await visit(`https://127.0.0.1:${Q}/`)}`);
await ctx.close(); a.close(); c.close();
