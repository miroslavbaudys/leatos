// Login screen, session token, and api(): fetch with the session.
import { applyPatch, mergeStatus, statusQuery } from "./lib/statusmerge";
import { $, store } from "./lib/util";
import type { Status } from "./types/status";

// ================= Login screen and session =================
// With a password, everything but the page and /api/info needs a login
// (as in LuCI): the login screen covers the page until there is a
// session. POST /api/login with the password (HTTP Basic, once) returns a
// token; every later request sends "Authorization: Bearer <token>", so
// the password is not kept. The token is kept across tabs and restarts of
// the browser (localStorage); the router forgets it after 12 h unused, at
// a logout, a reboot or a password change, and the page then asks again.
// Without a password the page is read-only and needs no login.
export let token = store.get("leatos-token");
export let authAvailable = false;
export const setAuthAvailable = (v) => { authAvailable = v; };
export const b64 = (s) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
const authHeaders = () => ({ "X-Leatos-UI": "1", ...(token ? { Authorization: "Bearer " + token } : {}) });
export function setToken(t) { token = t; store.set("leatos-token", t); showLogin(); }
export function showLogin() {
  $("loginbtn").textContent = authAvailable ? "Log out" : "Read-only";
  $("loginbtn").disabled = !authAvailable;
  $("loginbtn").title = authAvailable ? "" : "Changes are disabled: no password yet (serial CLI: config set mgmt.password = \"…\", or boot with mgmt_pass=)";
}
export const locked = () => document.body.classList.contains("locked");
let loginWaiters = [];
// Show the login screen; resolves once logged in. Pending changes stay. Shown already (two
// calls refused at once) and no reason to give: it stays as it is, with its message.
export function lock(why = "") {
  if (!why && loginWaiters.length) return new Promise((resolve) => loginWaiters.push(resolve));
  for (const d of document.querySelectorAll<HTMLDialogElement>("dialog[open]")) d.close();
  document.body.classList.add("locked");
  $("gate").hidden = false; $("loginform").hidden = false;
  $("gatemsg").innerHTML = "Log in as <b>admin</b> with the router's password (or the boot argument <code>mgmt_pass=</code>).";
  $("loginmsg").textContent = why; $("loginpass").value = "";
  $("loginpass").focus();
  return new Promise((resolve) => loginWaiters.push(resolve));
}
export function unlock() {
  document.body.classList.remove("locked"); $("gate").hidden = true;
  for (const w of loginWaiters.splice(0)) w(true);
}
$("loginform").onsubmit = async (ev) => {
  ev.preventDefault();
  const p = $("loginpass").value;
  $("loginmsg").textContent = "…";
  try {
    const r = await fetch("/api/login", { method: "POST", headers: { "X-Leatos-UI": "1", Authorization: "Basic " + b64("admin:" + p) } });
    const j = await r.json().catch(() => ({}));
    if (r.ok && j.token) { setToken(j.token); unlock(); return; }
    $("loginmsg").textContent = r.status === 401 ? "Wrong password." : r.status === 429 ? "Too fast: wait a second and try again." : (j.error ?? `Refused (${r.status})`);
  } catch (e) { $("loginmsg").textContent = "Request failed: " + e; }
};
$("loginbtn").onclick = async () => {
  try { await fetch("/api/logout", { method: "POST", headers: authHeaders() }); } catch {}
  setToken(null);
  lock("Logged out.");
};
export async function ensureLogin() {
  if (!authAvailable) return false;
  return token ? true : lock();
}
// One API call with the session. A 401 (no session, expired, the router
// rebooted, the password changed) shows the login screen; once logged in
// the call is sent again.
// raw: j is the response body as text (downloads) instead of parsed JSON.
export async function api(method: string, path: string,
  { body, type, headers = {}, raw = false, limitMs = 0 }: { body?: BodyInit; type?: string; headers?: Record<string, string>; raw?: boolean; limitMs?: number } = {}) {
  for (;;) {
    // limitMs: no whole answer by then = failed. Per request: a login in between may take long.
    const ctl = limitMs ? new AbortController() : null;
    const timer = ctl && setTimeout(() => ctl.abort(), limitMs);
    let r: Response, j;
    try {
      r = await fetch(path, { method, cache: "no-store", body, signal: ctl?.signal,
        headers: { ...authHeaders(), ...(type ? { "Content-Type": type } : {}), ...headers } });
      j = raw && r.status !== 401 ? await r.text() : await r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` }));
      if (ctl?.signal.aborted) throw new Error("no answer in time");
    } finally { if (timer) clearTimeout(timer); }
    if (r.status !== 401) return { r, j };
    authAvailable = true; // a 401 means there is a password
    const had = token !== null;
    setToken(null);
    await lock(had ? "Session ended: log in again." : "");
  }
}

// ================= Live data =================
// Pages never fetch the status themselves (docs/web-ui.md §5): they subscribe, and the
// transport behind it can change without touching them. Topics: "status" = the whole status
// after each update; "offline" = true after two failed polls in a row, false at the next
// answer.
// Transport: the event stream GET /api/events (a line per second: the whole status, then
// patches; step 7) while the router serves it; else polling /api/status every 2 s for only
// the history samples the page lacks (step 6), and the stream tried again after 2, 4, … 30 s.
interface Topics { status: Status; offline: boolean }
const listeners: { [K in keyof Topics]: Set<(v: Topics[K]) => void> } = { status: new Set(), offline: new Set() };
export function subscribe<K extends keyof Topics>(topic: K, fn: (v: Topics[K]) => void): () => void {
  listeners[topic].add(fn);
  return () => { listeners[topic].delete(fn); };
}
function publish<K extends keyof Topics>(topic: K, v: Topics[K]) {
  // One card that fails takes neither the others nor the polling with it.
  for (const fn of listeners[topic]) try { fn(v); } catch (e) { reportError(e); }
}
// A router that lost its power closes no connection: this long without a line of the stream (one
// is due every second) or without the answer to a poll, and it is taken as gone.
const SILENT_MS = 8000;
let latest: Status | null = null, failures = 0, inFlight: Promise<void> | null = null, again = false;
function update(next: Status) {
  latest = mergeStatus(latest, next);
  failures = 0;
  publish("offline", false);
  publish("status", latest);
}
// The lease list is big and used on few pages: asked for only while one of them is open.
let leasesWanted = false;
export function wantLeases(on: boolean) {
  if (on === leasesWanted) return;
  leasesWanted = on;
  if (streamCtl) restartStream();
  else if (on) poll();
}
/** Poll now (after a change the page made; also while streaming). One at a time: a call
 * during a poll runs one more after it, so two answers never race on `since`. */
export function poll(): Promise<void> {
  if (inFlight) { again = true; return inFlight; }
  inFlight = (async () => {
    try {
      do {
        again = false;
        await pollOnce();
      } while (again);
    } finally { inFlight = null; }
  })();
  return inFlight;
}
async function pollOnce() {
  if (locked() || paused) return;
  let j: Status;
  try {
    const { r, j: body } = await api("GET", "/api/status" + statusQuery(latest, leasesWanted), { limitMs: SILENT_MS });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    j = body;
  } catch {
    // The router serves few connections at once: one failed poll (e.g.
    // while the page loads) is retried soon; offline after two in a row.
    if (++failures >= 2) publish("offline", true);
    else setTimeout(poll, 700);
    return;
  }
  update(j);
}
let pollTimer: ReturnType<typeof setInterval> | null = null;
const pollEvery = () => { pollTimer ??= setInterval(poll, 2000); };
const stopPolling = () => { if (pollTimer) clearInterval(pollTimer); pollTimer = null; };
// The open stream (abort ends it), and the status its last line described: the next patch's
// base.
let streamCtl: AbortController | null = null, streamRaw: Status | null = null, restarting = false;
// Seconds until the next try after a stream failed: 2, 4, … 30; back to 2 once a line arrives.
let retryS = 2;
function restartStream() {
  restarting = true;
  streamCtl?.abort();
}
async function openStream() {
  if (streamCtl || paused) return;
  // Behind the login screen: look again soon (no request until logged in).
  if (locked()) { setTimeout(openStream, 2000); return; }
  const ctl = new AbortController();
  streamCtl = ctl; streamRaw = null; restarting = false;
  // Counts as the first failure: the page says offline after one poll without an answer.
  const gone = () => { failures++; ctl.abort(); };
  let silent = setTimeout(gone, SILENT_MS);
  try {
    const r = await fetch("/api/events" + (leasesWanted ? "" : "?leases=0"), { cache: "no-store", headers: authHeaders(), signal: ctl.signal });
    if (!r.ok || !r.body) throw new Error(`HTTP ${r.status}`);
    stopPolling();
    const rd = r.body.getReader(), dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await rd.read();
      if (done) break;
      clearTimeout(silent);
      silent = setTimeout(gone, SILENT_MS);
      buf += dec.decode(value, { stream: true });
      for (let n = buf.indexOf("\n"); n >= 0; n = buf.indexOf("\n")) {
        const line = JSON.parse(buf.slice(0, n));
        buf = buf.slice(n + 1);
        retryS = 2;
        if (!onLine(line)) { restarting = true; ctl.abort(); }
      }
    }
  } catch { /* refused, cut, or aborted: see below */ }
  clearTimeout(silent);
  streamCtl = null;
  if (restarting) { openStream(); return; }
  if (paused) return; // hidden: visibilitychange opens it again
  // Ended or refused: poll meanwhile (at once, then every 2 s), try again later.
  poll();
  pollEvery();
  setTimeout(openStream, retryS * 1000);
  retryS = Math.min(retryS * 2, 30);
}
/** One stream line: `false` if it does not fit what the page holds (the stream then starts
 * again with a whole status). */
function onLine(line: { full?: Status; patch?: unknown }): boolean {
  const s = line.full ?? (streamRaw && line.patch ? applyPatch(streamRaw, line.patch) : null);
  if (!s) return false;
  streamRaw = s;
  update(s);
  // Not whole after the merge: its histories did not meet ours.
  return latest.cpu?.since == null;
}
// A hidden page (another tab, another app, a phone's lock screen) takes nothing: the stream is
// closed and nothing is polled, and it opens again when the page is shown (its first line is the
// whole status, so nothing is missed). A hidden page that kept a connection busy and redrew
// every second is what Safari stops and reloads when it is shown again.
let paused = document.hidden;
document.addEventListener("visibilitychange", () => {
  paused = document.hidden;
  if (paused) {
    stopPolling();
    streamCtl?.abort();
  } else {
    retryS = 2;
    openStream();
  }
});
/** Start: the stream's first line is the whole status (no poll first: one connection less
 * while the page loads); if it fails, polling. */
export function startLive() {
  openStream();
}
