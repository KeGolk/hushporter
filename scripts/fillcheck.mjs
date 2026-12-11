// N7 login fill, end to end in Chrome for Testing (Playwright) with the unpacked extension and the debug build as
// its native host. A local HTTPS login page on localhost is the "site". The fill request goes to the native host's
// socket exactly as `hushporter fill` sends it after Touch ID (the panel itself is tested live, not here).
// Checks: the right page is filled; a page on another host and a plain-HTTP page are refused and stay empty.
// H2: `hushporter fill` itself fills through the host Chrome started; it sends nothing to another program holding the
// socket; a host started by hand refuses to run; and a page that is no longer on the login's host when the script
// runs (the tab navigated after the check) fills nothing.
// Usage: node scripts/fillcheck.mjs WORKDIR EXTDIR HUSHPORTER  (run by scripts/fillcheck, which sets up the rest)
import { chromium } from "playwright";
import { createServer } from "node:https";
import { createServer as createHttp } from "node:http";
import { readFileSync } from "node:fs";
import { connect, createServer as createUnix } from "node:net";
import { spawnSync, spawn } from "node:child_process";
import { writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";

const [work, extDir, bin] = process.argv.slice(2);
const page = `<!doctype html><form><input name="login" autocomplete="username"><input type="password" name="pw"><input name="otp" autocomplete="one-time-code"></form>`;
const opts = { key: readFileSync(join(work, "key.pem")), cert: readFileSync(join(work, "cert.pem")) };
// Both on 127.0.0.1, never listen(0) with no host: that binds [::]:P, and macOS hands out a P that another process
// already holds on 127.0.0.1, so https://127.0.0.1:P reached a plain-HTTP server and failed ERR_SSL_PROTOCOL_ERROR
// under load (local CI 2026-10-29 12:37; repro in the commit). A socket bound to 127.0.0.1 is never shared that way,
// and Chrome maps localhost to it below, so both hosts reach a socket this script owns.
const https = createServer(opts, (_q, r) => { r.writeHead(200, { "content-type": "text/html" }); r.end(page) }).listen(0, "127.0.0.1");
const http = createHttp((_q, r) => { r.writeHead(200, { "content-type": "text/html" }); r.end(page) }).listen(0, "127.0.0.1");
await new Promise(r => setTimeout(r, 200));
const port = https.address().port, hport = http.address().port;

const ctx = await chromium.launchPersistentContext(join(work, "profile"), {
  channel: "chromium", headless: true, ignoreHTTPSErrors: true,
  args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`, "--ignore-certificate-errors", "--host-resolver-rules=MAP localhost 127.0.0.1"],
});
const sock = join(work, "s/browser.sock");
const ask = req => new Promise((resolve, reject) => {
  const c = connect(sock, () => c.write(JSON.stringify(req) + "\n"));
  let buf = ""; c.on("data", d => { buf += d; if (buf.includes("\n")) { c.end(); resolve(JSON.parse(buf)) } });
  c.on("error", reject);
});
let fail = 0;
const ok = (c, m) => { console.log(`${c ? "ok  " : "FAIL"} ${m}`); if (!c) fail = 1 };
const values = { site: "https://localhost", username: "ivan@example.test", password: process.env.FILL_TEST_PASSWORD, otp: "123456" };

// Wait for the extension's worker to connect its native host (it opens the socket). Up to 30 s: under load the
// host took over 10 s to start (local CI 2026-10-28 22:16).
for (let i = 0; i < 150; i++) { try { await ask({ ...values, site: "https://nothing.invalid" }); break } catch { await new Promise(r => setTimeout(r, 200)) } }

const tab = await ctx.newPage();
await tab.goto(`https://localhost:${port}/login`);
await tab.bringToFront();
const r1 = await ask(values);
const got = await tab.evaluate(() => [...document.querySelectorAll("input")].map(i => i.value));
ok(r1.ok === true && got[0] === values.username && got[1] === values.password && got[2] === "123456", `the login page is filled (${(r1.filled || []).join(", ")} on ${r1.origin})`);
ok(!JSON.stringify(r1).includes(values.password), "the answer names fields and origin, never a value");

const other = await ctx.newPage();
await other.goto(`https://127.0.0.1:${port}/login`);
await other.bringToFront();
const r2 = await ask(values);
const empty2 = await other.evaluate(() => [...document.querySelectorAll("input")].every(i => i.value === ""));
ok(r2.ok === false && empty2, `another host is refused and stays empty: ${r2.why}`);

const plain = await ctx.newPage();
await plain.goto(`http://localhost:${hport}/login`);
await plain.bringToFront();
const r3 = await ask(values);
const empty3 = await plain.evaluate(() => [...document.querySelectorAll("input")].every(i => i.value === ""));
ok(r3.ok === false && empty3, `plain HTTP on the same host is refused and stays empty: ${r3.why}`);

// H2, the real client: `hushporter fill` checks who holds the socket, then fills the login page through it.
const loginFile = join(work, "login.json");
writeFileSync(loginFile, JSON.stringify({ site: "https://localhost", username: values.username, password: values.password }), { mode: 0o600 });
const fillEnv = state => ({ ...process.env, HUSHPORTER_TEST_STATE: state, HUSHPORTER_FILL_TEST_APPROVE: "yes", HUSHPORTER_FILL_TEST_LOGIN: loginFile });
await tab.bringToFront();
await tab.evaluate(() => document.querySelectorAll("input").forEach(i => { i.value = "" }));
const f1 = spawnSync(bin, ["fill", "FILLCHECK"], { env: fillEnv(join(work, "s")), encoding: "utf8" });
const got1 = await tab.evaluate(() => [...document.querySelectorAll("input")].map(i => i.value));
ok(f1.status === 0 && got1[1] === values.password, `hushporter fill fills through the host Chrome started (exit ${f1.status}: ${(f1.stdout + f1.stderr).trim()})`);

// H2, a fake host: another program holds the socket. fill must refuse and send it nothing.
let heard = "";
const fakeSock = join(work, "fake/browser.sock");
const fake = createUnix(c => c.on("data", d => { heard += d })).listen(fakeSock);
await new Promise(r => setTimeout(r, 100));
const f2 = spawnSync(bin, ["fill", "FILLCHECK"], { env: fillEnv(join(work, "fake")), encoding: "utf8" });
await new Promise(r => setTimeout(r, 200));
fake.close();
ok(f2.status === 77 && !heard.includes(values.password) && heard.length === 0, `fill refuses a socket held by another program (exit ${f2.status}, ${heard.length} bytes reached it)`);

// H2, the host started by hand instead of by Chrome: it must refuse before opening a socket.
const handState = join(work, "hand");
const extId = (await ctx.serviceWorkers()[0]?.evaluate(() => chrome.runtime.id)) || "";
const hand = spawn(bin, [`chrome-extension://${extId}/`], { env: { ...process.env, HUSHPORTER_TEST_STATE: handState }, stdio: ["pipe", "pipe", "pipe"] });
const handExit = await new Promise(r => { hand.on("exit", code => r(code)); setTimeout(() => { hand.kill(); r("still running") }, 3000) });
ok(handExit === 77 && !existsSync(join(handState, "browser.sock")), `a host started by hand refuses to run (exit ${handExit})`);

// H2, navigation: the script reaches a page that is no longer on the login's host (the tab check is skipped here,
// as if the tab navigated right after it passed). The page's own check must leave it empty.
await other.bringToFront();
const worker = ctx.serviceWorkers()[0];
const nav = await worker.evaluate(async ([user, pw]) => {
  const [t] = await chrome.tabs.query({ url: "https://127.0.0.1/*" });
  const [r] = await chrome.scripting.executeScript({ target: { tabId: t.id, frameIds: [0] }, func: fillPage, args: ["localhost", user, pw, "123456"] });
  return r.result;
}, [values.username, values.password]);
const empty4 = await other.evaluate(() => [...document.querySelectorAll("input")].every(i => i.value === ""));
ok(Array.isArray(nav) && nav.length === 0 && empty4, "a page that navigated off the login's host fills nothing");

await ctx.close(); https.close(); http.close();
console.log(fail ? "FILLCHECK FAIL" : "FILLCHECK PASS");
process.exit(fail);
