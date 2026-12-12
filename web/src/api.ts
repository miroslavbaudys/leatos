// Login screen, session token, and api(): fetch with the session.
import { $, store } from "./lib/util";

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
const b64 = (s) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
const authHeaders = () => ({ "X-Leatos-UI": "1", ...(token ? { Authorization: "Bearer " + token } : {}) });
export function setToken(t) { token = t; store.set("leatos-token", t); showLogin(); }
export function showLogin() {
  $("loginbtn").textContent = authAvailable ? "Log out" : "Read-only";
  $("loginbtn").disabled = !authAvailable;
  $("loginbtn").title = authAvailable ? "" : "Changes are disabled: no password yet (serial CLI: config set mgmt.password = \"…\", or boot with mgmt_pass=)";
}
export const locked = () => document.body.classList.contains("locked");
let loginWaiters = [];
// Show the login screen; resolves once logged in. Pending changes stay.
export function lock(why = "") {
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
  { body, type, headers = {}, raw = false }: { body?: BodyInit; type?: string; headers?: Record<string, string>; raw?: boolean } = {}) {
  for (;;) {
    const r = await fetch(path, { method, cache: "no-store", body,
      headers: { ...authHeaders(), ...(type ? { "Content-Type": type } : {}), ...headers } });
    const j = raw && r.status !== 401 ? await r.text() : await r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` }));
    if (r.status !== 401) return { r, j };
    authAvailable = true; // a 401 means there is a password
    const had = token !== null;
    setToken(null);
    await lock(had ? "Session ended: log in again." : "");
  }
}
