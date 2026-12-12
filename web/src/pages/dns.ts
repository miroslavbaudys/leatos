// DNS page: blocking (blocklists), the cache, local names ([[dns.host]]).
import { api, ensureLogin } from "../api";
import { multiSelect } from "../components/multiselect";
import { cfgOrig, setp, updatePending } from "../config";
import { $, bytes, el, esc, n, rows } from "../lib/util";
import { netItems, netNames } from "./networks";
import { st } from "../status";
import type { Dns } from "../types/status";
import type { Config, DnsBlocklist, DnsHost } from "../types/config";

// ================= DNS blocking =================
// st.dns.block: null when off; sources[0] = the config's own names, then
// one per [[dns.blocklist]] (docs/dns-blocklists.md §6).
const ago = (s) => s === null || s === undefined ? "–" : s < 90 ? `${s} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${(s / 3600).toFixed(1)} h` : `${Math.round(s / 86400)} d`;
export function blockStatus(b: Dns["block"]) {
  $("blockst").innerHTML = b ? rows([
    ["Entries", `${n(b.names)} blocked · ${n(b.allow_names)} allowed · ${bytes(b.bytes)}`],
    ["Queries", `${n(b.blocked)} blocked · ${n(b.allowed)} let through by "never block"` + (b.by_network.length ? " · " + b.by_network.map((x) => `${esc(x.name)} ${n(x.blocked)}`).join(", ") : "")],
    ...(b.build ? [["Last build", `${n(b.build.ms)} ms in ${n(b.build.steps)} step(s); longest step ${n(b.longest_step_us)} µs (download ${n(b.longest_fetch_us)}, build ${n(b.longest_build_us)})`]] : []),
    ...(b.stored ? [["Saved set", esc(b.stored)]] : []),
  ]) : rows([["State", "off: no list and no name saved"]]);
  // Each saved list's state in its row (by URL); new rows say "not saved".
  const by = Object.fromEntries((b?.sources ?? []).slice(1).map((l) => [l.name, l]));
  for (const td of document.querySelectorAll<HTMLElement>("#blocklists [data-bstate]")) {
    const l = by[td.dataset.bstate];
    td.innerHTML = !l ? '<span class="muted">not saved</span>'
      : `${esc(l.state === "stored" ? "saved copy" : l.state.replace("_", " "))}${l.error ? ` <span class="muted">· ${esc(l.error)}</span>` : ""}`
        + `<br><span class="muted">${n(l.blocks)} names${l.allows ? `, ${n(l.allows)} allowed` : ""}${l.ignored ? `, ${n(l.ignored)} line${l.ignored === 1 ? "" : "s"} ignored` : ""}, ${bytes(l.bytes)}`
        + ` · ${l.last_ok_secs_ago === null ? "never loaded" : "loaded " + ago(l.last_ok_secs_ago) + " ago"}${l.next_in_secs === null ? "" : ", next in " + ago(l.next_in_secs)} · ${n(l.hits)} hits</span>`;
  }
  $("blockupdate").disabled = !(b?.sources?.length > 1);
  const nets = [...netNames(), ...(cfgOrig?.wireguard ? ["wireguard"] : [])];
  const sel = $("blocknet");
  if (sel.dataset.nets !== nets.join()) {
    sel.innerHTML = nets.map((x) => `<option>${esc(x)}</option>`).join("");
    sel.dataset.nets = nets.join();
  }
}
// ---- [[dns.blocklist]] rows (by index: dns.blocklist[1].url) and [dns.block].
let blOrig = [];
export function renderBlock(c: Config) {
  const blk = c.dns?.block ?? {};
  $("blockdeny").value = (blk.deny ?? []).join("\n");
  $("blockallow").value = (blk.allow ?? []).join("\n");
  $("blockreply").value = blk.reply ?? "null";
  $("blockrefresh").value = blk.refresh_hours ?? "";
  renderBlocklists(c.dns?.blocklist ?? []);
}
export function renderBlocklists(list: DnsBlocklist[]) {
  blOrig = list.map((x) => structuredClone(x));
  const t = $("blocklists");
  t.replaceChildren(el("tr", {}, ["URL", "Networks", "State", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((l, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const to = el("td", {}, [multiSelect({ key: "networks", items: netItems($("wgon").checked), chosen: l.networks ?? [],
      empty: "All networks and peers", all: "All networks and peers" })]);
    tr.append(el("td", {}, [el("input", { value: l.url ?? "", placeholder: "https://big.oisd.nl/", size: 36, spellcheck: false, dataset: { key: "url" } })]),
      to, el("td", { dataset: { bstate: l.url ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); blocklistPaths(); updatePending(); } })]));
    t.append(tr);
  });
  if (!list.length) t.append(el("tr", {}, [el("td", { colSpan: 4, className: "muted", textContent: "No lists." })]));
  blocklistPaths();
  blockStatus(st?.dns?.block);
}
const blRows = () => [...$("blocklists").rows].filter((tr) => tr.dataset.orig !== undefined);
function blocklistPaths() {
  blRows().forEach((tr, i) => {
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `dns.blocklist[${i}].${e.dataset.key}`;
  });
}
export function readBlocklists(): DnsBlocklist[] {
  if (!$("blocklists").rows.length) return cfgOrig?.dns?.blocklist ?? [];
  return blRows().map((tr) => {
    const o = structuredClone(blOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.url = v("url").value.trim();
    const ns = [...v("networks").querySelectorAll("input:checked")].map((b) => b.value);
    if (ns.length) o.networks = ns; else delete o.networks;
    return o;
  });
}
// [dns.block] from the fields, defaults left out (as the router writes it).
export function readBlock(c: Config) {
  const lines = (id) => $(id).value.split(/[\s,]+/).filter((x) => x);
  const blk = { ...(c.dns?.block ?? {}) };
  const deny = lines("blockdeny"), allow = lines("blockallow");
  if (deny.length) blk.deny = deny; else delete blk.deny;
  if (allow.length) blk.allow = allow; else delete blk.allow;
  if ($("blockreply").value !== "null") blk.reply = $("blockreply").value; else delete blk.reply;
  const r = $("blockrefresh").value.trim();
  if (r !== "" && Number(r) !== 24) blk.refresh_hours = Number(r); else delete blk.refresh_hours;
  setp(c, "dns.block", Object.keys(blk).length ? blk : undefined);
  const bl = readBlocklists();
  setp(c, "dns.blocklist", bl.length ? bl : undefined);
}
$("addblocklist").onclick = () => {
  const bl = readBlocklists();
  bl.push({ url: "" });
  renderBlocklists(bl);
  blRows().at(-1).querySelector('[data-key="url"]').focus();
  updatePending();
};
$("blockupdate").onclick = async () => {
  if (!(await ensureLogin())) return;
  try {
    const { r, j } = await api("POST", "/api/dns/block/update");
    $("blockmsg").textContent = j.ok ? "Fetching every list: the table shows how it goes." : `Refused (${r.status}): ${j.error}`;
  } catch (e) { $("blockmsg").textContent = "Request failed: " + e; }
};
async function blockTest() {
  const name = $("blockname").value.trim();
  if (!name) return;
  if (!(await ensureLogin())) return;
  try {
    const q = `name=${encodeURIComponent(name)}` + ($("blocknet").value ? `&network=${encodeURIComponent($("blocknet").value)}` : "");
    const { j } = await api("GET", "/api/dns/block/test?" + q);
    $("blockmsg").innerHTML = j.error ? esc(j.error)
      : j.verdict === "blocked" ? `<b>${esc(j.name)}</b>: blocked for ${esc(j.network)} by ${j.source === "dns.block" ? "“Always block”" : esc(j.source)} (entry <code>${esc(j.rule)}</code>${j.subdomains ? " and its subdomains" : ", exact"})`
      : j.verdict === "allowed" ? `<b>${esc(j.name)}</b>: listed, but allowed for ${esc(j.network)} (“Never block” or a list's exception wins)`
      : `<b>${esc(j.name)}</b>: not blocked for ${esc(j.network)}`;
  } catch (e) { $("blockmsg").textContent = "Request failed: " + e; }
}
$("blocktest").onclick = blockTest;
$("blocklists").addEventListener("input", blocklistPaths);
$("blockname").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); blockTest(); } });
// The DNS cache's fill: live entries answer, stale ones only when the
// upstream fails (serve-stale), expired ones wait to be evicted or
// replaced. Live evictions mean the cache is too small.
export function dnsCache(d: Dns) {
  const c = d.cache, held = c.live + c.stale + c.expired, pct = (v) => (100 * v / c.limit).toFixed(1) + "%";
  const asked = d.cache_hits + d.forwarded;
  return `<div class=fill title="live · stale · expired, of ${n(c.limit)}"><i class=live style="width:${pct(c.live)}"></i><i class=stale style="width:${pct(c.stale)}"></i><i class=dead style="width:${pct(c.expired)}"></i></div>`
    + `${n(held)} of ${n(c.limit)} entries (${Math.round(100 * held / c.limit)} %): <span style="color:var(--s3)">■</span> ${n(c.live)} live · <span style="color:var(--s4)">■</span> ${n(c.stale)} stale · <span class=muted>■</span> ${n(c.expired)} expired`
    + ` · ${bytes(c.bytes)}`
    + (asked ? ` · ${Math.round(100 * d.cache_hits / asked)} % of non-local answers from the cache` : "")
    + ` · ${n(c.evictions)} evicted to make room` + (c.live_evictions ? `, <span class=warn>${n(c.live_evictions)} before their TTL ran out</span> (cache too small?)` : "")
    + `<br><span class=hint>stale = expired, answered only when the upstream fails (serve-stale); expired = past that too, kept until evicted or replaced</span>`;
}
// ---- Local DNS names (docs/dns-views.md): [[dns.host]], by index (as the
// router's validation names them: dns.host[2].name).
let hostsOrig = [];
export function renderHosts(list: DnsHost[]) {
  hostsOrig = list.map((h) => structuredClone(h));
  const t = $("dnshosts");
  t.replaceChildren(el("tr", {}, ["Name", "Address", "Answered to", "Hits", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((h, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const to = el("td", {}, [multiSelect({ key: "networks", items: netItems(), chosen: h.networks ?? [], empty: "By DNS views", all: "By DNS views" })]);
    tr.append(el("td", {}, [el("input", { value: h.name ?? "", placeholder: "nas", size: 22, dataset: { key: "name" } })]),
      el("td", {}, [el("input", { value: h.ip ?? "", placeholder: "192.168.1.10", size: 14, dataset: { key: "ip" } })]),
      to,
      el("td", { className: "num", dataset: { hhits: `${(h.name ?? "").toLowerCase()}|${h.ip ?? ""}` } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); hostPaths(); updatePending(); } })]));
    t.append(tr);
  });
  hostPaths();
  renderHostHits();
}
// Queries each saved name answered (/api/status dns.hosts), by name and
// address as saved; "–" for names not saved yet.
export function renderHostHits() {
  const by = Object.fromEntries((st?.dns?.hosts ?? []).map((h) => [`${h.name.toLowerCase()}|${h.ip}`, h.hits]));
  for (const td of document.querySelectorAll<HTMLElement>("#dnshosts [data-hhits]")) td.textContent = td.dataset.hhits in by ? n(by[td.dataset.hhits]) : "–";
}
function hostPaths() {
  [...$("dnshosts").rows].slice(1).forEach((tr, i) => {
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `dns.host[${i}].${e.dataset.key}`;
  });
}
export function readHosts(): DnsHost[] {
  if (!$("dnshosts").rows.length) return cfgOrig?.dns?.host ?? [];
  return [...$("dnshosts").rows].slice(1).map((tr) => {
    const o = structuredClone(hostsOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    o.ip = v("ip").value.trim();
    const ns = [...v("networks").querySelectorAll("input:checked")].map((b) => b.value);
    if (ns.length) o.networks = ns; else delete o.networks;
    return o;
  });
}
// Before saving: names outside the local domains override public names.
export function renderHostWarn(c: Config) {
  const doms = [c.dns?.domain ?? "home.arpa", ...(c.network ?? []).map((x) => x.domain).filter((d) => d)].map((d) => d.toLowerCase());
  const out = [];
  for (const h of c.dns?.host ?? []) {
    const name = (h.name ?? "").toLowerCase();
    if (!name.includes(".") || doms.some((d) => name === d || name.endsWith("." + d))) continue;
    out.push(h.networks?.length
      ? `${h.name}: not in a local domain, so it overrides the public name on ${h.networks.join(", ")}. Devices that check DNSSEC for it refuse the local answer.`
      : `${h.name}: not in a local domain, so it overrides a public name: check the networks that get it (the router refuses it for everyone).`);
  }
  $("dnshostwarn").replaceChildren(...out.map((m) => el("p", { className: "hint warn", textContent: m })));
}
$("adddnshost").onclick = () => {
  const hs = readHosts();
  hs.push({ name: "", ip: "" });
  renderHosts(hs);
  [...$("dnshosts").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
