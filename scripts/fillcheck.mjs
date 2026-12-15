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

import vm from "node:vm";

// RT-10 unit checks, no extension and no host: `node fillcheck.mjs --unit EXTDIR`. The extension's own originOf,
// matches and fillPage (loaded from background.js) and focus.js, on pages Playwright serves itself over https.
if (process.argv[2] === "--unit") {
  const ext = process.argv[3];
  const src = readFileSync(join(ext, "background.js"), "utf8"), focusSrc = readFileSync(join(ext, "focus.js"), "utf8");
  const listener = { addListener() {} };
  const sandbox = { URL, console, setTimeout() {}, chrome: { runtime: { onStartup: listener, onInstalled: listener, connectNative() { throw new Error("no host") } } } };
  vm.createContext(sandbox); vm.runInContext(src, sandbox);
  let bad = 0;
  const check = (c, m) => { console.log(`${c ? "ok  " : "FAIL"} ${m}`); if (!c) bad = 1 };
  const { originOf, matches, fillPage } = sandbox;
  check(matches("https://github.com/login", "https://github.com"), "the login's own origin matches");
  for (const [url, why] of [["https://gist.github.com/", "a subdomain"], ["https://github.com:8443/", "another port"],
                            ["http://github.com/", "plain http"], ["https://github.com.evil.test/", "a lookalike host"],
                            ["https://evilgithub.com/", "a suffix host"]]) check(!matches(url, "https://github.com"), `${why} does not match`);
  check(originOf("https://u:p@github.com") === null && originOf("http://github.com") === null, "credentials in a site, or http, give no origin");

  const browser = await chromium.launch({ headless: true });
  const page = async html => {
    const p = await browser.newPage();
    await p.addInitScript(focusSrc);
    await p.route("https://login.test/**", r => r.fulfill({ status: 200, contentType: "text/html", body: html }));
    await p.goto("https://login.test/login");
    return p;
  };
  const fill = async (p, test = true) => { const r = await p.evaluate(([f, args]) => (0, eval)("(" + f + ")")(...args), [fillPage.toString(), ["https://login.test", "ivan@example.test", "pw-unit-check", "123456", { test }]]); return Array.isArray(r) ? { filled: r, why: "" } : r; };
  const values = p => p.evaluate(() => Object.fromEntries([...document.querySelectorAll("input")].map(i => [i.name, i.value])));
  const form = `<form action="/session"><input name="user" autocomplete="username"><input type="password" name="pw"><input name="otp" autocomplete="one-time-code"><input name="postal" autocomplete="postal-code"><input name="promo_code"></form>`;

  let p = await page(form);
  await p.click("input[name=pw]");
  let r = await fill(p);
  let v = await values(p);
  check(r.filled.join() === "username,password,one-time code" && v.user && v.pw === "pw-unit-check" && v.otp === "123456", `a form the person clicked in is filled (${r.filled})`);
  check(v.postal === "" && v.promo_code === "", "only autocomplete=one-time-code gets the code: postal and promo fields stay empty");
  await p.close();

  p = await page(form);
  await p.click("input[name=pw]");
  r = await fill(p, false);
  check(r.filled.length === 0 && /automation/.test(r.why) && (await values(p)).pw === "", `navigator.webdriver: refused (${r.why})`);
  await p.close();

  p = await page(form);
  r = await fill(p);
  check(r.filled.length === 0 && /click into/.test(r.why), `no click or key by the person: refused (${r.why})`);
  await p.evaluate(() => { const el = document.querySelector("input[name=pw]"); el.focus(); el.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true })); el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true })); });
  r = await fill(p);
  check(r.filled.length === 0 && (await values(p)).pw === "", "the page's own focus() and synthetic events do not count as the person");
  await p.click("input[name=pw]");
  await p.evaluate(() => { self.__hushporterFocus.t = Date.now() - 31000; });
  r = await fill(p);
  check(r.filled.length === 0, "a click more than 30 s ago does not count");
  await p.close();

  p = await page(`<form id="a"><input name="user" autocomplete="username"><input type="password" name="pw"></form>
    <form id="b"><input name="user2" autocomplete="username"><input type="password" name="pw2"></form>`);
  await p.click("input[name=pw2]");
  r = await fill(p); v = await values(p);
  check(v.pw === "" && v.user === "" && v.pw2 === "pw-unit-check", "only the form the person clicked in is filled");
  await p.close();

  p = await page(`<form><input name="user" autocomplete="username">
    <input type="password" name="trap" style="opacity:0">
    <div style="visibility:hidden"><input type="password" name="trap2"></div>
    <input type="password" name="pw"></form>`);
  await p.click("input[name=user]");
  r = await fill(p); v = await values(p);
  check(v.trap === "" && v.trap2 === "" && v.pw === "pw-unit-check", "hidden honeypot fields stay empty, the visible one is filled");
  await p.close();

  p = await page(`<form><div style="position:relative"><input type="password" name="pw" style="width:240px;height:40px">
    <label for="pwid" style="position:absolute;left:0;top:0;width:240px;height:40px">Password</label></div></form>`);
  await p.evaluate(() => { document.querySelector("input[name=pw]").id = "pwid"; });
  await p.click("input[name=pw]", { force: true });
  r = await fill(p);
  check((await values(p)).pw === "pw-unit-check", `a field under its own floating label is filled (${r.why || r.filled})`);
  await p.close();

  p = await page(`<form action="https://evil.test/steal"><input name="user" autocomplete="username"><input type="password" name="pw"></form>`);
  await p.click("input[name=pw]");
  r = await fill(p);
  check(r.filled.length === 0 && (await values(p)).pw === "", "a form that posts to another site is refused");
  await p.close();

  await browser.close();
  console.log(bad ? "FILLCHECK UNIT FAIL" : "FILLCHECK UNIT PASS");
  process.exit(bad);
}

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
