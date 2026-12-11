// N7: Hushporter login fill. The native host (the installed hushporter binary) sends a fill request after the user
// approved it with Touch ID in Hushporter's own panel. This worker fills the login only if the front tab is on the
// login's own site over HTTPS, and answers with the page's origin, never the values. Nothing is stored here.

const HOST = "com.hushporter.fill";
let port = null;

function hostOf(site) {
  try {
    const u = new URL(site);
    return u.protocol === "https:" && !u.username && !u.password ? u.hostname.toLowerCase() : null;
  } catch { return null; }
}

// The same rule as Hushporter's own check (LoginFill.pageMatches): the login's host or a subdomain, HTTPS only.
function matches(pageURL, site) {
  const want = hostOf(site);
  if (!want) return false;
  try {
    const u = new URL(pageURL);
    const h = u.hostname.toLowerCase();
    return u.protocol === "https:" && (h === want || h.endsWith("." + want));
  } catch { return false; }
}

// Runs inside the page. Sets values the way a person typing would, so the page's own scripts see them.
// The tab can navigate between the check above and this script, so the page checks its own address first (H2).
function fillPage(want, username, password, otp) {
  const h = location.hostname.toLowerCase();
  if (location.protocol !== "https:" || !want || (h !== want && !h.endsWith("." + want))) return [];
  const visible = el => el && el.offsetParent !== null && !el.disabled && !el.readOnly;
  const set = (el, v) => {
    const proto = Object.getPrototypeOf(el);
    Object.getOwnPropertyDescriptor(proto, "value").set.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll("input")].filter(visible);
  const pw = inputs.find(i => i.type === "password");
  const code = inputs.find(i => i.autocomplete === "one-time-code" || /otp|totp|2fa|one.?time|verification|code/i.test(i.name + " " + i.id));
  let user = inputs.find(i => i.autocomplete === "username" || i.autocomplete === "email");
  if (!user && pw) {
    const before = inputs.slice(0, inputs.indexOf(pw)).filter(i => ["text", "email", "tel", ""].includes(i.type));
    user = before[before.length - 1];
  }
  const filled = [];
  if (user && username) { set(user, username); filled.push("username"); }
  if (pw && password) { set(pw, password); filled.push("password"); }
  if (code && otp && code !== pw) { set(code, otp); filled.push("one-time code"); }
  return filled;
}

async function onRequest(msg, from) {
  if (msg.type !== "fill") return;
  // On the port the request came in on: a reply on another port goes to a host nobody is waiting on.
  const answer = extra => { try { from.postMessage({ id: msg.id, ...extra }); } catch { /* the host is gone */ } };
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (!tab || !tab.url) return answer({ ok: false, why: "no tab is in front" });
  const origin = (() => { try { return new URL(tab.url).origin; } catch { return "unknown"; } })();
  if (!matches(tab.url, msg.site)) return answer({ ok: false, origin, why: `the front tab is ${origin}, not ${msg.site}` });
  try {
    // Main frame only: a login form in a frame from another site never gets the values.
    const [r] = await chrome.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, func: fillPage, args: [hostOf(msg.site), msg.username || "", msg.password || "", msg.otp || ""] });
    const filled = r && Array.isArray(r.result) ? r.result : [];
    answer(filled.length ? { ok: true, origin, filled } : { ok: false, origin, why: "no login fields on this page" });
  } catch (e) {
    answer({ ok: false, origin, why: "could not fill this page" });
  }
}

// One host at a time. The worker runs this at load and again on onStartup and onInstalled; each connectNative starts
// a host, and the one that binds the socket last (an order load decides) was not always the one answers went to.
function connect() {
  if (port) return;
  try {
    const p = chrome.runtime.connectNative(HOST);
    port = p;
    p.onMessage.addListener(m => { onRequest(m, p); });
    p.onDisconnect.addListener(() => { if (port === p) port = null; setTimeout(connect, 5000); });
  } catch { setTimeout(connect, 5000); }
}

chrome.runtime.onStartup.addListener(connect);
chrome.runtime.onInstalled.addListener(connect);
connect();
