// N7 login fill, end to end in Chrome for Testing (Playwright) with the unpacked extension and the debug build as
// its native host. A local HTTPS login page on localhost is the "site". The fill request goes to the native host's
// socket through `hushporter fill`, whose Touch ID panel is approved by a debug seam (the panel is tested live).
// Checks: the right page is filled; a page on another host and a plain-HTTP page are refused and stay empty.
// H2: `hushporter fill` itself fills through the host Chrome started; it sends nothing to another program holding the
// socket; a host started by hand refuses to run; and a page that is no longer on the login's host when the script
// runs (the tab navigated after the check) fills nothing. RT-02: the first fill pairs the extension (the host keeps a
// token hash) and an extension without the token gets nothing. RT-10: nothing is filled without the person's click.
// Usage: node scripts/fillcheck.mjs WORKDIR EXTDIR HUSHPORTER  (run by scripts/fillcheck, which sets up the rest)
import { chromium } from "playwright";
import { createServer } from "node:https";
import { createServer as createHttp } from "node:http";
import { readFileSync } from "node:fs";
import { connect, createServer as createUnix } from "node:net";
import { spawnSync, spawn } from "node:child_process";
import { writeFileSync, existsSync, rmSync } from "node:fs";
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
let fail = 0;
const ok = (c, m) => { console.log(`${c ? "ok  " : "FAIL"} ${m}`); if (!c) fail = 1 };
const values = { username: "ivan@example.test", password: process.env.FILL_TEST_PASSWORD };

// Wait for the extension's worker to start its native host (it opens the socket). Up to 30 s: under load the host
// took over 10 s to start (local CI 2026-10-28 22:16).
for (let i = 0; i < 150 && !existsSync(sock); i++) await new Promise(r => setTimeout(r, 200));
ok(existsSync(sock), "Chrome started the native host");

// Every fill goes through the real client: `hushporter fill` checks who holds the socket, asks whether this Chrome is
// paired, approves (debug seam for the Touch ID panel) and sends. Nothing else can talk to the host (CRIT-07).
const loginFile = join(work, "login.json");
writeFileSync(loginFile, JSON.stringify({ site: `https://localhost:${port}`, ...values }), { mode: 0o600 });
const fillEnv = state => ({ ...process.env, HUSHPORTER_TEST_STATE: state, HUSHPORTER_FILL_TEST_APPROVE: "yes", HUSHPORTER_FILL_TEST_LOGIN: loginFile });
const runFill = (state = join(work, "s")) => { const f = spawnSync(bin, ["fill", "FILLCHECK"], { env: fillEnv(state), encoding: "utf8" }); return { code: f.status, out: (f.stdout + f.stderr).trim() } };
const inputs = p => p.evaluate(() => [...document.querySelectorAll("input")].map(i => i.value));
// RT-10: the person clicks into the form first; Playwright's click is a trusted event.
const front = async (url, click = true) => { const t = await ctx.newPage(); await t.goto(url); await t.bringToFront(); if (click) await t.click("input[name=login]"); return t };

const tab = await front(`https://localhost:${port}/login`);
const f1 = runFill();
const got = await inputs(tab);
ok(f1.code === 0 && got[0] === values.username && got[1] === values.password, `the login page is filled and the extension paired (exit ${f1.code}: ${f1.out})`);
ok(!f1.out.includes(values.password), "the answer names fields and origin, never a value");
const pairs = JSON.parse(readFileSync(join(work, "s/browser-pairs.json"), "utf8"));
const hashes = Object.values(pairs).flat();
ok(hashes.length === 1 && /^[0-9a-f]{64}$/.test(hashes[0]), "RT-02: the host kept one token hash for this Chrome, not the token");

await tab.evaluate(() => document.querySelectorAll("input").forEach(i => { i.value = "" }));
await tab.click("input[name=login]");
const f1b = runFill();
ok(f1b.code === 0 && (await inputs(tab))[1] === values.password && Object.values(JSON.parse(readFileSync(join(work, "s/browser-pairs.json"), "utf8"))).flat().length === 1,
   `the second fill uses the pairing, no new token (exit ${f1b.code})`);

const noClick = await front(`https://localhost:${port}/login`, false);
const f0 = runFill();
ok(f0.code === 77 && /click into/.test(f0.out) && (await inputs(noClick)).every(v => v === ""), `RT-10: without a click by the person nothing is filled (${f0.out})`);

const other = await front(`https://127.0.0.1:${port}/login`);
const f2 = runFill();
ok(f2.code === 77 && (await inputs(other)).every(v => v === ""), `another host is refused and stays empty: ${f2.out}`);

const plain = await front(`http://localhost:${hport}/login`);
const f3 = runFill();
ok(f3.code === 77 && (await inputs(plain)).every(v => v === ""), `plain HTTP on the same host is refused and stays empty: ${f3.out}`);

// H2, a fake host: another program holds the socket. fill must refuse and send it nothing.
let heard = "";
const fakeSock = join(work, "fake/browser.sock");
const fake = createUnix(c => c.on("data", d => { heard += d })).listen(fakeSock);
await new Promise(r => setTimeout(r, 100));
const f4 = runFill(join(work, "fake"));
await new Promise(r => setTimeout(r, 200));
fake.close();
ok(f4.code === 77 && heard.length === 0, `fill refuses a socket held by another program (exit ${f4.code}, ${heard.length} bytes reached it)`);

// H2, the host started by hand instead of by Chrome: it must refuse before opening a socket.
const handState = join(work, "hand");
const extId = (await ctx.serviceWorkers()[0]?.evaluate(() => chrome.runtime.id)) || "";
const hand = spawn(bin, [`chrome-extension://${extId}/`], { env: { ...process.env, HUSHPORTER_TEST_STATE: handState }, stdio: ["pipe", "pipe", "pipe"] });
const handExit = await new Promise(r => { hand.on("exit", code => r(code)); setTimeout(() => { hand.kill(); r("still running") }, 3000) });
ok(handExit === 77 && !existsSync(join(handState, "browser.sock")), `a host started by hand refuses to run (exit ${handExit})`);

// H2, navigation: the script reaches a page that is no longer on the login's origin (the tab check is skipped here,
// as if the tab navigated right after it passed). The page's own check must leave it empty.
await other.bringToFront();
await other.click("input[name=login]");
const worker = ctx.serviceWorkers()[0];
const nav = await worker.evaluate(async ([want, user, pw]) => {
  const [t] = await chrome.tabs.query({ url: "https://127.0.0.1/*" });
  const [r] = await chrome.scripting.executeScript({ target: { tabId: t.id, frameIds: [0] }, func: fillPage, args: [want, user, pw, "123456", { test: true }] });
  return r.result;
}, [`https://localhost:${port}`, values.username, values.password]);
ok(nav && nav.filled.length === 0 && (await inputs(other)).every(v => v === ""), `a page that navigated off the login's origin fills nothing (${nav && nav.why})`);

// RT-02: a copy of the extension with fresh storage (no pairing token) on a new host is not believed: the host sends
// it nothing until a person pairs it again. Clearing the storage and ending the host (the extension starts another,
// as after a Chrome restart) stands in for it.
const lockOwner = () => { try { return JSON.parse(readFileSync(join(work, "s/browser.lock"), "utf8")).pid } catch { return 0 } };
const oldHost = lockOwner();
await worker.evaluate(() => chrome.storage.local.clear());
if (oldHost > 1) process.kill(oldHost);
for (let i = 0; i < 200 && (lockOwner() === oldHost || !existsSync(sock)); i++) await new Promise(r => setTimeout(r, 200));
ok(lockOwner() !== oldHost, `RT-02: a new host took the stale socket (pid ${oldHost} then ${lockOwner()})`);
const again = await front(`https://localhost:${port}/login`);
const f5 = spawnSync(bin, ["fill", "FILLCHECK"], { env: { ...fillEnv(join(work, "s")), HUSHPORTER_FILL_TEST_SKIP_PAIR: "yes" }, encoding: "utf8" });
ok(f5.status === 77 && /not paired/.test(f5.stdout + f5.stderr) && (await inputs(again)).every(v => v === ""),
   `an extension without the pairing token gets nothing (${(f5.stdout + f5.stderr).trim()})`);
await again.click("input[name=login]");
const f6 = runFill();
ok(f6.code === 0 && (await inputs(again))[1] === values.password && Object.values(JSON.parse(readFileSync(join(work, "s/browser-pairs.json"), "utf8"))).flat().length === 2,
   `after the person approves pairing again it fills (exit ${f6.code})`);

await ctx.close(); https.close(); http.close();
rmSync(loginFile, { force: true });   // the only file holding the test password; the runner removes the folder too
console.log(fail ? "FILLCHECK FAIL" : "FILLCHECK PASS");
process.exit(fail);
