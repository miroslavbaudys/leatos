// The config working copy: forms ↔ /api/config.json, pending changes and their
// diff, review, save, export / import.
import type { Status } from "./types/status";
import type { Config } from "./types/config";
import { api, authAvailable, ensureLogin, lock, poll, setToken } from "./api";
import { ask } from "./components/dialogs";
import { changedPaths, issuePaths, setEdited } from "./components/edittable";
import { render } from "preact";
import { $ } from "./lib/util";
import { linked, pageOf } from "./nav";
import { isBackup, openRestore } from "./pages/backup";
import { openDnsIssues, readBlock, readHosts, readUpstreams, renderBlock, renderHostWarn, renderHosts, renderUpstreams } from "./pages/dns";
import { openFirewallIssues, readFwds, readRedirs, readRules, readZones, renderFwds, renderMatrix, renderRedirs, renderRules, renderZones } from "./pages/firewall";
import { readMdns, readMdnsProxy, renderMdns, renderMdnsProxy, renderMdnsProxyWarn, renderMdnsWarn } from "./pages/mdns";
import { readNets, refreshPortMenus, renderNets, setNetIssues, setNetPending } from "./pages/networks";
import { openRouteIssues, readRoutes, renderRoutes } from "./pages/routes";
import { readTrafficSkip, renderTrafficSkip } from "./pages/traffic";
import { pppoeVisibility } from "./pages/wan";
import { openWgIssues, readWg, renderWg } from "./pages/wireguard";
import { placeOf, readUnifi, readWifi, renderUnifiConfig } from "./pages/unifi";
import { savedReboot, setSavedReboot, st } from "./status";

// ================= Configuration: forms ↔ /api/config.json =================
// data-path = the field's path in the schema, which is also how validation
// issues name it. All pages' forms are one working copy; the bar at the
// bottom shows how it differs from the saved config (cfgBase).
export let cfgOrig: Config = null, cfgBase: Config = null;
// Which saved config the forms were filled from. A save sends the whole config, so one made from
// an older config would undo what another tab saved since: the router refuses it (409).
let cfgRev: string | null = null, saving = false, toldRev: string | null = null;
// The newest load of the config and whether it still runs: an older one's answer is not used.
let loadNo = 0, loading = false;
const ELSEWHERE = "The configuration was changed elsewhere, for example in another tab. Your changes here cannot be saved on top of it: look at them in Review, press Discard to load the new one, and make them again.";
/** The router's config, by each status: loaded again when it was saved elsewhere, unless that would lose edits. */
export function seenRev(rev: string | undefined) {
  if (!rev || !cfgRev || rev === cfgRev || saving || loading) return;
  // This page's own save, in effect since the router restarted.
  if (savedReboot) { setSavedReboot(false); loadConfig(); }
  else if (!changes().length) loadConfig(true);
  else if (toldRev !== rev) { toldRev = rev; pSay(ELSEWHERE, true); }
}
// Paths as the router names them: list entries by name
// (`network.lan.ipv4`) or index (`dhcp.static[2].ip`).
const segs = (path) => path.replace(/\[(\d+)\]/g, ".$1").split(".");
const isIdx = (k) => /^\d+$/.test(k);
const step = (x, k) => Array.isArray(x) && !isIdx(k) ? x.find((e) => e?.name === k) : x?.[k];
export const getp = (o, path) => segs(path).reduce((x, k) => x == null ? x : step(x, k), o);
export const setp = (o, path, v) => {
  const ks = segs(path), last = ks.pop();
  let t = o;
  for (const k of ks) {
    let next = step(t, k);
    if (next == null) {
      next = {};
      if (Array.isArray(t) && !isIdx(k)) { next.name = k; t.push(next); } else t[k] = next;
    }
    t = next;
  }
  if (v === undefined) delete t[last]; else t[last] = v;
};
// Inputs and selects alike: both have .value, .type and .dataset.
const cfgFields = () => [...document.querySelectorAll<HTMLInputElement>("form.cfg [data-path]")];
// Inputs read generically by their data-path; list editors (statics,
// network rows and DHCP panels, zones, rules, forwards) read their own.
const fields = () => cfgFields().filter((e) => !e.hasAttribute("data-x") && !e.dataset.key && !e.dataset.dkey && !e.dataset.skey);

const option = (text: string, value: string) => {
  const o = document.createElement("option");
  o.value = value; o.textContent = text;
  return o;
};
// A number the list does not offer (set in the CLI, or on another board) stays selectable, so
// saving something else never changes it.
function keepOption(s: HTMLSelectElement, v: number | undefined) {
  if (v && ![...s.options].some((o) => o.value === String(v))) s.append(option(`${v} ${s.dataset.num}`, String(v)));
}
// The CPU clock card: only where the router can set it, with the rates of this board.
let clockRange = "";
export function showClock(cpu: Status["cpu"]) {
  const k = cpu.clock;
  $("clockcard").hidden = !k || k.min === k.max;
  if (!k) return;
  const now = cpu.mhz.filter((m) => m != null);
  $("clocknow").textContent = now.length ? `Now ${Math.round(Math.max(...now))} MHz. ` : "";
  if (clockRange === `${k.min}-${k.max}`) return;
  clockRange = `${k.min}-${k.max}`;
  const s = $("cpumhz") as HTMLSelectElement, v = s.value;
  const opts = [option(`Full speed (${k.max} MHz)`, "")];
  for (let m = Math.ceil(k.max / 100) * 100 - 100; m > k.min; m -= 100) opts.push(option(`${m} MHz`, String(m)));
  opts.push(option(`${k.min} MHz (lowest)`, String(k.min)));
  s.replaceChildren(...opts);
  keepOption(s, Number(v));
  s.value = v;
}

// The fan card: only where the router drives a fan.
export function showFan(f: Status["fan"] | undefined) {
  $("fancard").hidden = !f;
  if (!f) return;
  $("fannow").textContent = f.failed ? "The fan controller does not answer; it sets full speed by itself. "
    : f.stopped ? `No turn seen: stuck, or no fan connected. Set to ${f.percent} %. `
    : `Now ${f.rpm == null ? "" : `${f.rpm} rpm, `}set to ${f.percent} %. `;
}

function fillForm(c: Config) {
  for (const e of fields()) {
    // Left out of the config = the default: the first option, or
    // data-default (fields the config omits while they hold their default).
    const v = getp(c, e.dataset.path) ?? (e.type === "checkbox" && e.dataset.default ? e.dataset.default === "true" : e.dataset.default);
    if (e.hasAttribute("data-num")) keepOption(e as unknown as HTMLSelectElement, v);
    if (e.type === "checkbox") e.checked = !!v;
    else if (e.tagName === "SELECT") e.value = v ?? (e as unknown as HTMLSelectElement).options[0].value;
    else e.value = v ?? "";
  }
  $("ntp").value = (c.time?.ntp_servers ?? []).join(", ");
  renderUpstreams(c.dns?.upstreams ?? []);
  $("dnsca").value = c.dns?.tls_ca ?? "";
  $("wsip").value = c.wan?.static?.ipv4 ?? "";
  $("wsgw").value = c.wan?.static?.gateway ?? "";
  $("wsdns").value = (c.wan?.static?.dns ?? []).join(", ");
  pppoeVisibility();
  renderZones(c.zone ?? []);
  renderNets(c.network ?? []);
  refreshPortMenus();
  renderRules(c.firewall?.rule ?? []);
  renderFwds(c.firewall?.forward ?? []);
  renderRedirs(c.firewall?.redirect ?? []);
  renderRoutes(c.route ?? []);
  renderMdns(c.mdns?.reflect ?? []);
  renderHosts(c.dns?.host ?? []);
  renderWg(c.wireguard);
  renderBlock(c); // after renderWg: offers "wireguard" when it is on
  renderMdnsProxy(c.mdns?.proxy ?? []); // after renderWg: offers "wireguard" when it is on
  renderTrafficSkip(c);
  renderUnifiConfig(c.unifi?.device ?? [], c.unifi?.wifi ?? []);
  $("dnsdom").textContent = c.dns?.domain ?? "home.arpa";
}
function readForm(): Config {
  const c = structuredClone(cfgOrig);
  // Lists edited on the Networks and Firewall pages first.
  const nets = readNets();
  if (nets) c.network = nets;
  const zones = readZones();
  if (zones.length) c.zone = zones; else delete c.zone;
  const rules = readRules();
  c.firewall = { ...(c.firewall ?? {}) };
  if (rules.length) c.firewall.rule = rules; else delete c.firewall.rule;
  const fwds = readFwds();
  if (fwds.length) c.firewall.forward = fwds; else delete c.firewall.forward;
  const redirs = readRedirs();
  if (redirs.length) c.firewall.redirect = redirs; else delete c.firewall.redirect;
  if (!Object.keys(c.firewall).length) delete c.firewall;
  const routes = readRoutes();
  if (routes.length) c.route = routes; else delete c.route;
  const md = readMdns(), mp = readMdnsProxy();
  c.mdns = { ...(c.mdns ?? {}) };
  if (md.length) c.mdns.reflect = md; else delete c.mdns.reflect;
  if (mp.length) c.mdns.proxy = mp; else delete c.mdns.proxy;
  if (!Object.keys(c.mdns).length) delete c.mdns;
  const wg = readWg();
  if (wg) c.wireguard = wg; else delete c.wireguard;
  const hs = readHosts();
  c.dns = { ...(c.dns ?? {}) };
  if (hs.length) c.dns.host = hs; else delete c.dns.host;
  readBlock(c);
  for (const e of fields()) {
    let v;
    if (e.type === "checkbox") v = e.checked;
    else if (e.type === "number") v = e.value.trim() === "" ? (e.hasAttribute("data-opt") ? undefined : NaN) : Number(e.value);
    else if (e.hasAttribute("data-secret")) v = e.value === "" ? undefined : e.value; // left out: the router keeps it
    else {
      v = e.value.trim();
      if (v === "" && e.hasAttribute("data-opt")) v = undefined; // optional: left out
      else if (e.hasAttribute("data-num")) v = Number(v); // a <select> of numbers
    }
    // Optional and not there: no empty section for it.
    if (v !== undefined || getp(c, e.dataset.path) !== undefined) setp(c, e.dataset.path, v);
  }
  // Off and no address of its own = the default: left out, an older kernel refuses the section.
  if (c.connection_quality && !c.connection_quality.enabled && !c.connection_quality.target && !c.connection_quality.target6) delete c.connection_quality;
  const ud = readUnifi();
  if (ud.length) setp(c, "unifi.device", ud); else if (c.unifi) delete c.unifi.device;
  const wf = readWifi();
  if (wf.length) setp(c, "unifi.wifi", wf); else if (c.unifi) delete c.unifi.wifi;
  if (c.unifi?.mesh && !c.unifi.mesh.ssid) delete c.unifi.mesh;
  if (c.unifi?.history_days === 30) delete c.unifi.history_days;
  if (c.unifi?.firmware_check) delete c.unifi.firmware_check;
  // Off and nothing set = the default: an older kernel refuses the section.
  if (c.unifi && !c.unifi.enabled && c.unifi.history_days === undefined && c.unifi.reconnect_below === undefined && c.unifi.choose_channels === undefined && c.unifi.firmware_check === undefined && !c.unifi.device && !c.unifi.ssh_password && !c.unifi.country && !c.unifi.wifi && !c.unifi.mesh) delete c.unifi;
  readTrafficSkip(c);
  if (c.system && !Object.keys(c.system).length) delete c.system;
  setp(c, "time.ntp_servers", $("ntp").value.split(",").map((x) => x.trim()).filter((x) => x));
  const ups = readUpstreams();
  setp(c, "dns.upstreams", ups.length ? ups : undefined);
  // [wan.static]: kept while another mode is chosen, left out when empty.
  const sip = $("wsip").value.trim(), sgw = $("wsgw").value.trim();
  const sdns = $("wsdns").value.split(",").map((x) => x.trim()).filter((x) => x);
  setp(c, "wan.static", sip || sgw || sdns.length ? { ipv4: sip, gateway: sgw, ...(sdns.length ? { dns: sdns } : {}) } : undefined);
  setp(c, "dns.tls_ca", $("dnsca").value.trim() ? $("dnsca").value.trim() + "\n" : undefined);
  if (!c.dns?.tls) setp(c, "dns.tls", undefined);
  if (c.dns?.views === "all") setp(c, "dns.views", undefined); // the default: left out
  // A new password only when both fields agree.
  const np = $("newpass").value, np2 = $("newpass2").value;
  if (np && np === np2) setp(c, "mgmt.password", np); else setp(c, "mgmt.password", undefined);
  $("passhint").textContent = np && np !== np2 ? "The two passwords differ."
    : "Stored as a salted PBKDF2 hash, never shown. Saving it ends every login session, this one too.";
  $("passhint").className = "hint" + (np && np !== np2 ? " warn" : "");
  return c;
}

// path → shown value; arrays of plain values stay one entry, entries with
// a name are named by it (as in the router's validation messages).
const KEYED = ["network", "zone", "route", "firewall.rule", "firewall.forward", "firewall.redirect", "mdns.reflect", "mdns.proxy", "wireguard.peer"];
// Keyed lists whose order matters (first match wins): the order is one more entry.
const ORDERED = ["firewall.rule"];
export function flatten(o, pre = "", out: Record<string, string> = {}, named = false): Record<string, string> {
  if (Array.isArray(o) && o.some((x) => x && typeof x === "object")) {
    const byName = KEYED.includes(pre);
    if (byName && ORDERED.includes(pre)) out[`${pre}[order]`] = o.map((x) => x?.name).join(", ");
    o.forEach((x, i) => flatten(x, byName ? `${pre}.${x?.name}` : `${pre}[${i}]`, out, byName));
  } else if (o && typeof o === "object" && !Array.isArray(o)) {
    for (const [k, v] of Object.entries(o)) if (!(named && k === "name")) flatten(v, pre ? `${pre}.${k}` : k, out);
  }
  else if (o !== undefined) out[pre] = Array.isArray(o) ? o.join(", ") : String(o);
  return out;
}
export interface Change { path: string; old: string | undefined; new: string | undefined }
// Never shown: passwords and keys, wherever they are (Wi-Fi networks and peers have one each).
const SECRET = /\.(password|ssh_password|preshared_key|private_key)$/;
// What differs between two configs, path by path.
export function diff(base: Config, cur: Config): Change[] {
  const a = flatten(base), b = flatten(cur), out = [];
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
    if (k === "version" || a[k] === b[k]) continue;
    out.push({ path: k, old: a[k], new: b[k] && SECRET.test(k) ? (k.endsWith("_key") ? "(new key)" : "(new password)") : b[k] });
  }
  return out;
}
export function changes(): Change[] {
  if (!cfgBase) return [];
  return diff(cfgBase, readForm());
}
export function updatePending() {
  const ch = changes();
  if (cfgOrig) { const c = readForm(); renderMatrix(c); renderMdnsWarn(c); renderMdnsProxyWarn(c); renderHostWarn(c); }
  $("pending").hidden = !ch.length && !$("pmsg").textContent;
  $("pcount").textContent = ch.length ? `${ch.length} unsaved change${ch.length > 1 ? "s" : ""}` : "";
  const blocked = !st?.store ? "no store: changes cannot be saved" : st?.trial ? "confirm or revert the trial first"
    : st?.image?.trial ? "confirm or revert the trial kernel first" : !authAvailable ? "read-only: boot with mgmt_pass=" : "";
  $("save").disabled = $("rsave").disabled = !ch.length || !!blocked || saving;
  $("save").title = blocked;
  // Mark changed fields and the pages that hold them.
  const paths = new Set(ch.map((c) => c.path));
  for (const e of cfgFields()) {
    const p = e.dataset.path;
    e.classList.toggle("changed", [...paths].some((x) => x === p || x.startsWith(p + ".") || x.startsWith(p + "[")));
  }
  setNetPending([...paths].filter((p) => p.startsWith("network")));
  if ([...paths].join() !== changedPaths.value.join()) changedPaths.value = [...paths];
  const pages = new Set(ch.map((c) => pageOf(c.path)));
  for (const a of document.querySelectorAll<HTMLAnchorElement>("nav a")) {
    const pg = linked(a);
    let m = a.querySelector<HTMLElement>(".mark");
    if (pages.has(pg) && pg) { if (!m) { m = document.createElement("span"); m.className = "mark"; m.textContent = "●"; m.title = "unsaved changes"; a.append(m); } }
    else if (m) m.remove();
  }
}
export const pSay = (t, err?) => { $("pmsg").textContent = t; $("pmsg").className = "msg" + (err ? " err" : ""); updatePending(); };
document.addEventListener("input", (ev) => { if ((ev.target as Element).closest("form.cfg")) { if ($("pmsg").className.includes("err")) pSay(""); updatePending(); } });
document.addEventListener("change", (ev) => { if ((ev.target as Element).closest("form.cfg")) updatePending(); });
for (const f of document.querySelectorAll<HTMLFormElement>("form.cfg")) f.onsubmit = (ev) => ev.preventDefault();
setEdited(updatePending);

function markIssues(issues) {
  document.querySelectorAll("form.cfg .bad").forEach((e) => e.classList.remove("bad"));
  for (const x of issues) {
    for (const e of cfgFields()) {
      const p = e.dataset.path;
      if (x.path === p || x.path.startsWith(p + ".") || x.path.startsWith(p + "[") || p.startsWith(x.path + ".")) e.classList.add("bad");
    }
  }
  // A problem in a network: its row is marked, and its editor shown.
  setNetIssues(issues.map((x) => x.path));
  issuePaths.value = issues.map((x) => x.path);
  openFirewallIssues(issuePaths.value);
  openRouteIssues(issuePaths.value);
  openDnsIssues(issuePaths.value);
  openWgIssues(issuePaths.value);
}
/** The router's config into the forms, over what they hold. `follow` (nobody asked for it): not
 * over an edit made meanwhile; the next status then says that the config changed. */
export async function loadConfig(follow = false) {
  const mine = ++loadNo;
  loading = true;
  try {
    const { r, j } = await api("GET", "/api/config.json");
    if (mine !== loadNo) return;
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    if (follow && changes().length) return;
    if (!follow) $("newpass").value = $("newpass2").value = ""; // no config field: not filled below
    cfgOrig = j; cfgRev = r.headers?.get("X-Config-Rev") ?? null;
    fillForm(cfgOrig); markIssues([]);
    cfgBase = readForm(); // what the forms make of the saved config
    updatePending();
  } catch (e) { pSay("Could not load the configuration: " + e, true); }
  finally { if (mine === loadNo) loading = false; }
}
// While a save or a Discard runs, the forms take no input: it would be lost when they are filled
// with the router's answer.
const holdForms = (on: boolean) => { for (const f of document.querySelectorAll("form.cfg")) f.toggleAttribute("inert", on); };
function showReview(issues = []) {
  const ch = changes();
  const go = (path: string) => <a href={`#/${path.startsWith("unifi") ? placeOf(path) : pageOf(path)}`} data-close>{path}</a>;
  render(issues.length ? <>Not saved:{issues.map((x) => <><br />{go(x.path)}: {x.msg}</>)}</> : null, $("issues"));
  render(ch.length ? <>
    <tr><th>Setting</th><th>Saved</th><th>New</th></tr>
    {ch.map((c) => <tr><td>{go(c.path)}</td><td class="old">{c.old ?? "(default)"}</td><td class="new">{c.new ?? "(default)"}</td></tr>)}
  </> : <tr><td>No changes.</td></tr>, $("difftab"));
  if (!$("reviewdlg").open) $("reviewdlg").showModal();
}
$("reviewdlg").onclick = (ev) => { if (ev.target.hasAttribute?.("data-close")) $("reviewdlg").close(); };
$("review").onclick = () => showReview();
$("newreload").onclick = () => location.reload();
$("rclose").onclick = () => $("reviewdlg").close();
$("discard").onclick = async () => {
  if (changes().length && !(await ask("Discard changes?", "All unsaved changes on every page are lost.", "Discard", true))) return;
  pSay("");
  holdForms(true);
  try { await loadConfig(); } finally { holdForms(false); }
};
async function postConfig(body, type, headers = {}) {
  if (saving) return false; // a second click
  saving = true;
  holdForms(true); updatePending();
  try { return await sendConfig(body, type, headers); } finally { saving = false; holdForms(false); updatePending(); }
}
async function sendConfig(body, type, headers) {
  if (!(await ensureLogin())) return false;
  markIssues([]);
  pSay("Saving…");
  let r, j;
  try { ({ r, j } = await api("POST", "/api/config", { body, type, headers })); }
  catch (e) { pSay("Request failed: " + e, true); return false; }
  if (!j.ok) {
    markIssues(j.issues ?? []);
    if (j.issues?.length) { pSay(`Not saved (${r.status}): ${j.issues.length} problem(s), see Review.`, true); showReview(j.issues); }
    else if (r.status === 409 && /changed elsewhere/.test(j.error)) pSay("Not saved. " + ELSEWHERE, true);
    else pSay(`Not saved (${r.status}): ${j.error}`, true);
    return false;
  }
  if (j.reboot) setSavedReboot(true);
  if (j.reboot && !j.trial) {
    pSay(`${j.detail}. The networks change: the router is back in a few seconds.`);
  } else if (j.trial) {
    pSay(`${j.detail}. This change boots as a trial. The router's LAN address is now ${j.lan}: ` +
      `open http://${j.lan}/ (renew your DHCP lease if needed) and press Confirm within ${j.confirm_within_s} s, ` +
      "or the router goes back to the previous configuration.");
  } else {
    const pwChanged = changes().some((c) => c.path === "mgmt.password");
    pSay(`${j.detail[0].toUpperCase() + j.detail.slice(1)}: in effect now.` + (pwChanged ? " The password changed: log in again with the new one." : ""));
    if (pwChanged) { $("newpass").value = ""; $("newpass2").value = ""; setToken(null); lock("The password changed: log in with the new one."); }
    setTimeout(() => { if (!changes().length) pSay(""); }, 6000);
    await loadConfig(); poll();
  }
  return j;
}
const saveNow = () => { if ($("reviewdlg").open) $("reviewdlg").close(); if (cfgOrig && changes().length) postConfig(JSON.stringify(readForm()), "application/json", cfgRev ? { "X-Config-Rev": cfgRev } : {}); };
$("save").onclick = saveNow;
$("rsave").onclick = saveNow;

// Boot arguments win over the stored config: say so at each field they
// set (the form shows the stored value).
// Settings without a label around one field: the note goes after this element.
const NOTE_AFTER: Record<string, () => Element> = {
  "wan.mode": () => $("wanmodehint"),
  "dns.upstreams": () => $("dnsups").parentElement,
};
// A boot password does too, but is no config field: its note says what a new one is good for.
export function showOverrides(ov: Status["overrides"], password?: string) {
  $("effective").hidden = !Object.keys(ov).length;
  document.querySelectorAll("form.cfg .ovr").forEach((e) => e.remove());
  for (const [path, kv] of Object.entries(ov)) {
    const el = document.querySelector(`form.cfg [data-path="${path}"]`);
    const label = el && el.closest("label");
    const after = NOTE_AFTER[path]?.();
    if (!label && !after) continue;
    const note = document.createElement("span");
    note.className = "ovr";
    note.textContent = `In effect: boot argument ${kv} (overrides the saved value)`;
    if (label) label.append(note); else after.after(note);
  }
  if (password === "boot argument") {
    const note = document.createElement("span");
    note.className = "ovr";
    note.textContent = "In effect: the password from the boot argument mgmt_pass=. One saved here is stored, but is not used until that argument is removed from the boot disk's command line.";
    $("newpass").closest("label")!.append(note);
  }
}
$("effective").onclick = async () => {
  try {
    const { r, j: eff } = await api("GET", "/api/config/effective.json");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    fillForm(eff); markIssues([]); updatePending();
    $("bkmsg").textContent = "The forms now hold the values in effect. Save them, then remove the boot arguments marked in red.";
  } catch (e) { $("bkmsg").textContent = "Could not load the values in effect: " + e; }
};
// Not a plain link: a navigation carries no session token (it lives in
// localStorage), so the router would answer 401 and the browser would show
// its own Basic login.
$("export").onclick = async (ev) => {
  ev.preventDefault();
  $("bkmsg").textContent = "";
  try {
    const { r, j } = await api("GET", "/api/config", { raw: true });
    if (!r.ok) { $("bkmsg").textContent = `Export failed (HTTP ${r.status})`; return; }
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([j], { type: "application/toml" }));
    a.download = "config.toml";
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  } catch (e) { $("bkmsg").textContent = "Export failed: " + e.message; }
};
$("import").onchange = async () => {
  const f = $("import").files[0];
  $("import").value = "";
  if (!f) return;
  const text = await f.text();
  if (isBackup(text)) return openRestore(text, f.name);
  if (!(await ask("Import configuration?", `Replace the whole configuration with ${f.name}? Changes to the LAN address or management boot as a trial.`, "Import"))) return;
  $("bkmsg").textContent = "";
  const j = await postConfig(text, "application/toml");
  if (j) $("bkmsg").textContent = `${f.name} imported.` + (j.new_wireguard_key
    ? ` It had no WireGuard private key and this router has none, so a new one was made. Every peer needs the new public key: ${j.new_wireguard_key}` : "");
};
