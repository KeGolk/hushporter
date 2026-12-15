// N7: Hushporter login fill. The native host (the installed hushporter binary) sends a fill request after the user
// approved it with Touch ID in Hushporter's own panel. This worker fills the login only if the front tab is on the
// login's own site over HTTPS, and answers with the page's origin, never the values. Nothing is stored here.

const HOST = "com.hushporter.fill";
let port = null;

function originOf(site) {
  try {
    const u = new URL(site);
    if (u.protocol !== "https:" || u.username || u.password) return null;
    return u.origin.toLowerCase();
  } catch { return null; }
}

// CRIT-07: exact HTTPS origin (scheme + host + port) match by default; no wildcard subdomain sharing.
function matches(pageURL, site) {
  const want = originOf(site);
  if (!want) return false;
  try {
    const u = new URL(pageURL);
    return u.protocol === "https:" && u.origin.toLowerCase() === want;
  } catch { return false; }
}

// Runs inside the page. Sets values the way a person typing would, so the page's own scripts see them.
// The tab can navigate between the check above and this script, so the page checks its own exact origin first (CRIT-07).
function fillPage(wantOrigin, username, password, otp) {
  if (location.protocol !== "https:" || !wantOrigin || location.origin.toLowerCase() !== wantOrigin) return [];
  const isActuallyVisible = el => {
    if (!el || el.disabled || el.readOnly) return false;
    // Walk ancestor chain: fixes position:fixed modals (where offsetParent is null) AND catches ancestor opacity:0 / hidden wrappers.
    for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
      const cs = getComputedStyle(cur);
      if (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse" || parseFloat(cs.opacity) < 0.2) return false;
    }
    const r = el.getBoundingClientRect();
    if (r.width < 16 || r.height < 12) return false;
    const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
    if (cx < 0 || cy < 0 || cx > window.innerWidth || cy > window.innerHeight) return false;
    const stack = document.elementsFromPoint(cx, cy);
    if (!stack.length || (stack[0] !== el && !el.contains(stack[0]) && !stack[0].contains(el))) return false;
    return true;
  };
  const isSameOriginURL = raw => {
    if (!raw) return true;
    try {
      // Resolve against document.baseURI so an injected <base href="https://evil.com/"> cannot hijack relative actions.
      const target = new URL(raw, document.baseURI || location.href);
      return target.protocol === "https:" && target.origin.toLowerCase() === wantOrigin;
    } catch { return false; }
  };
  const formSameOrigin = el => {
    const form = el.form;
    if (!form) return true;
    if (!isSameOriginURL(form.getAttribute("action"))) return false;
    // Check submit controls with formaction overrides inside the form or bound to it via form="id".
    const submitters = [...form.querySelectorAll("[formaction]")];
    if (form.id) {
      for (const ext of document.querySelectorAll(`[formaction][form="${CSS.escape(form.id)}"]`)) submitters.push(ext);
    }
    for (const s of submitters) {
      if (!isSameOriginURL(s.getAttribute("formaction"))) return false;
    }
    return true;
  };
  const set = (el, v) => {
    const proto = Object.getPrototypeOf(el);
    Object.getOwnPropertyDescriptor(proto, "value").set.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll("input")].filter(el => isActuallyVisible(el) && formSameOrigin(el));
  const pw = inputs.find(i => i.type === "password");
  // CRIT-07: restrict TOTP fill strictly to explicit autocomplete="one-time-code" inputs.
  const code = inputs.find(i => (i.autocomplete || "").toLowerCase() === "one-time-code");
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
  const wantOrigin = originOf(msg.site);
  if (!wantOrigin || !matches(tab.url, msg.site)) {
    // CRIT-07: do NOT leak the front tab's actual origin on mismatch.
    return answer({ ok: false, why: `the front tab does not match ${wantOrigin || msg.site}` });
  }
  const origin = wantOrigin;
  try {
    // Main frame only: a login form in a frame from another site never gets the values.
    const [r] = await chrome.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, func: fillPage, args: [wantOrigin, msg.username || "", msg.password || "", msg.otp || ""] });
    const filled = r && Array.isArray(r.result) ? r.result : [];
    answer(filled.length ? { ok: true, origin, filled } : { ok: false, origin, why: "no eligible same-origin login fields on this page" });
  } catch (e) {
    answer({ ok: false, origin, why: "could not fill this page" });
  }
}

// One host at a time. The worker runs this at load and again on onStartup and onInstalled; each connectNative starts
// a host, and the one that binds the socket last (an order load decides) was not always the one answers went to.
// A host that exits at once (another browser or profile already holds the socket, so this one refuses to take it
// over) is retried later and later, up to five minutes, instead of every five seconds all day (1.0.1).
let retry = 5000;
function connect() {
  if (port) return;
  const started = Date.now();
  try {
    const p = chrome.runtime.connectNative(HOST);
    port = p;
    p.onMessage.addListener(m => { retry = 5000; onRequest(m, p); });
    p.onDisconnect.addListener(() => {
      if (port === p) port = null;
      retry = Date.now() - started < 10000 ? Math.min(retry * 2, 300000) : 5000;
      setTimeout(connect, retry);
    });
  } catch { retry = Math.min(retry * 2, 300000); setTimeout(connect, retry); }
}

chrome.runtime.onStartup.addListener(connect);
chrome.runtime.onInstalled.addListener(connect);
connect();
