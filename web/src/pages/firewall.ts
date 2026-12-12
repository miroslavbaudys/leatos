// Firewall page: zones, rules, port forwards, redirects, the zone matrix.
import { multiSelect } from "../components/multiselect";
import { cfgOrig, updatePending } from "../config";
import { $, el, n } from "../lib/util";
import { readBlocklists, renderBlocklists } from "./dns";
import { readMdns, readMdnsProxy, renderMdns, renderMdnsProxy } from "./mdns";
import { SERVICES, readNets, refreshPortMenus, renderNets, zoneNames } from "./networks";
import { st } from "../status";
import type { Config, Forward, Redirect, Rule, Zone } from "../types/config";

// ---- Zones: the defined ones, editable; lan and wan are built in.
let zoneOrig = [];
export function renderZones(list: Zone[]) {
  zoneOrig = list.map((z) => structuredClone(z));
  const t = $("zones");
  t.replaceChildren(el("tr", {}, ["Name", "To the router", "Still allowed", "May open connections to", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((z, i) => zoneRow(z, i, list));
}
function zoneRow(z, i, list) {
  const all = ["wan", ...zoneNames(list)];
  const tr = el("tr", { dataset: { orig: String(i) } });
  const name = el("input", { value: z.name ?? "", size: 10, placeholder: "guest", dataset: { key: "name" } });
  const input = el("select", { dataset: { key: "input" } }, ["accept", "drop", "reject"].map((p) => el("option", { value: p, textContent: p })));
  input.value = z.input ?? "accept";
  const boxes = (key, opts, on) => el("td", {}, [multiSelect({ key, items: opts.map((o) => [o, o]), chosen: on })]);
  const rm = el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); rezone(); } });
  tr.append(el("td", {}, [name]), el("td", {}, [input]), boxes("allow", SERVICES, z.allow ?? []),
    boxes("forward_to", all.filter((n) => n !== z.name), z.forward_to ?? ["wan"]), el("td", {}, [rm]));
  $("zones").append(tr);
  for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `zone.${z.name}.${e.dataset.key}`;
}
export function readZones(): Zone[] {
  if (!$("zones").rows.length) return cfgOrig?.zone ?? [];
  return [...$("zones").rows].slice(1).map((tr) => {
    const o = structuredClone(zoneOrig[Number(tr.dataset.orig)] ?? {});
    const q = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = q("name").value.trim();
    o.input = q("input").value;
    const ticked = (k) => [...q(k).querySelectorAll("input:checked")].map((b) => b.value);
    o.allow = ticked("allow");
    if (!o.allow.length) delete o.allow;
    o.forward_to = ticked("forward_to");
    return o;
  });
}
// Zone names changed: rebuild the zone rows and the networks' zone menus.
function rezone() {
  const zs = readZones(), ns = readNets();
  renderZones(zs);
  if (ns) { renderNets([cfgOrig.network[0], ...ns]); refreshPortMenus(); }
  renderRules(readRules());
  renderRedirs(readRedirs());
  renderMdns(readMdns());
  renderMdnsProxy(readMdnsProxy());
  renderBlocklists(readBlocklists());
  updatePending();
}
$("addzone").onclick = () => {
  const zs = readZones();
  zs.push({ name: zs.some((z) => z.name === "guest") ? "" : "guest", input: "drop", allow: ["dhcp", "dns"], forward_to: ["wan"] });
  renderZones(zs);
  updatePending();
};
$("zones").addEventListener("change", (ev) => { if (ev.target.dataset.key === "name") rezone(); });

// ---- Rules: ordered; first match decides.
const PROTOS = ["any", "tcp", "udp", "tcp+udp", "icmp"];
let ruleOrig = [];
export function renderRules(list: Rule[]) {
  ruleOrig = list.map((r) => structuredClone(r));
  const zs = ["wan", ...zoneNames()];
  const t = $("rules");
  t.replaceChildren(el("tr", {}, ["On", "Name", "From", "To", "Protocol", "Source", "Destination", "IPv6 host ID", "Port", "Action", "Hits", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const sel = (key, opts, v) => { const x = el("select", { dataset: { key } }, opts.map((o) => el("option", { value: o, textContent: o }))); x.value = v; return el("td", {}, [x]); };
    const inp = (key, v, ph, size) => el("td", {}, [el("input", { value: v ?? "", placeholder: ph, size, dataset: { key } })]);
    const move = (d) => () => { const rs = readRules(); const j = i + d; if (j < 0 || j >= rs.length) return; [rs[i], rs[j]] = [rs[j], rs[i]]; renderRules(rs); updatePending(); };
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      inp("name", r.name, "allow-printer", 10), sel("from", ["any", ...zs], r.from ?? "any"), sel("to", ["any", "router", ...zs], r.to ?? "any"),
      sel("proto", PROTOS, r.proto ?? "any"), inp("src", r.src, "any", 11), inp("dst", r.dst, "any", 11),
      el("td", {}, [el("input", { value: r.dst_iid ?? "", placeholder: "any", size: 10, title: "IPv6 only: the destination's interface identifier (low 64 bits, e.g. ::5054:ff:fe00:10), under any prefix: a pinhole that survives renumbering", dataset: { key: "dst_iid" } })]),
      inp("dst_port", r.dst_port, "any", 6),
      sel("action", ["accept", "drop", "reject"], r.action ?? "accept"), el("td", { className: "num", dataset: { hits: r.name ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "↑", title: "Move up", onclick: move(-1) }),
        el("button", { type: "button", className: "plain", textContent: "↓", title: "Move down", onclick: move(1) }),
        el("button", { type: "button", className: "plain", textContent: "✕", title: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  rulePaths();
  renderRuleHits();
}
function rulePaths() {
  for (const tr of [...$("rules").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `firewall.rule.${name}.${e.dataset.key}`;
  }
}
export function readRules(): Rule[] {
  if (!$("rules").rows.length) return cfgOrig?.firewall?.rule ?? [];
  return [...$("rules").rows].slice(1).map((tr) => {
    const o = structuredClone(ruleOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    for (const k of ["from", "to", "action"]) o[k] = v(k).value;
    if (v("proto").value === "any") delete o.proto; else o.proto = v("proto").value;
    for (const k of ["src", "dst", "dst_iid", "dst_port"]) { const x = v(k).value.trim(); if (x) o[k] = x; else delete o[k]; }
    return o;
  });
}
export function renderRuleHits() {
  const by = Object.fromEntries((st?.rules ?? []).map((r) => [r.name, r.hits]));
  for (const td of document.querySelectorAll<HTMLElement>("#rules [data-hits]")) td.textContent = td.dataset.hits in by ? n(by[td.dataset.hits]) : "–";
  const fb = Object.fromEntries((st?.forwards ?? []).map((r) => [r.name, r.hits]));
  for (const td of document.querySelectorAll<HTMLElement>("#fwds [data-fhits]")) td.textContent = td.dataset.fhits in fb ? n(fb[td.dataset.fhits]) : "–";
  const rb = Object.fromEntries((st?.redirects ?? []).map((r) => [r.name, r.hits]));
  for (const td of document.querySelectorAll<HTMLElement>("#redirs [data-rhits]")) td.textContent = td.dataset.rhits in rb ? n(rb[td.dataset.rhits]) : "–";
}
$("addrule").onclick = () => {
  const rs = readRules();
  rs.push({ name: "", from: zoneNames().includes("guest") ? "guest" : "lan", to: "router", proto: "tcp", dst_port: "80", action: "accept" });
  renderRules(rs);
  [...$("rules").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("rules").addEventListener("input", rulePaths);

// ---- Port forwards.
let fwdOrig = [];
export function renderFwds(list: Forward[]) {
  fwdOrig = list.map((f) => structuredClone(f));
  const t = $("fwds");
  t.replaceChildren(el("tr", {}, ["On", "Name", "Protocol", "WAN port", "To", "Only from", "Hairpin", "Connections", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((f, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const inp = (key, v, ph, size) => el("td", {}, [el("input", { value: v ?? "", placeholder: ph, size, dataset: { key } })]);
    const proto = el("select", { dataset: { key: "proto" } }, ["tcp", "udp", "tcp+udp"].map((o) => el("option", { value: o, textContent: o })));
    proto.value = f.proto ?? "tcp";
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: f.enabled !== false, dataset: { key: "enabled" } })]),
      inp("name", f.name, "nas-https", 12), el("td", {}, [proto]), inp("wan_port", f.wan_port, "8443 or 8000-8010", 12),
      inp("to", f.to, "192.168.1.10:443", 18), inp("src", f.src, "anyone", 14),
      el("td", {}, [el("input", { type: "checkbox", checked: f.hairpin !== false, dataset: { key: "hairpin" } })]),
      el("td", { className: "num", dataset: { fhits: f.name ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  fwdPaths();
  renderRuleHits();
}
function fwdPaths() {
  for (const tr of [...$("fwds").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `firewall.forward.${name}.${e.dataset.key}`;
  }
}
export function readFwds(): Forward[] {
  if (!$("fwds").rows.length) return cfgOrig?.firewall?.forward ?? [];
  return [...$("fwds").rows].slice(1).map((tr) => {
    const o = structuredClone(fwdOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    for (const k of ["enabled", "hairpin"]) { if (v(k).checked) delete o[k]; else o[k] = false; }
    if (v("proto").value === "tcp") delete o.proto; else o.proto = v("proto").value;
    o.wan_port = v("wan_port").value.trim();
    o.to = v("to").value.trim();
    const src = v("src").value.trim(); if (src) o.src = src; else delete o.src;
    return o;
  });
}
$("addfwd").onclick = () => {
  const fs = readFwds();
  fs.push({ name: "", wan_port: "", to: "" });
  renderFwds(fs);
  [...$("fwds").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("fwds").addEventListener("input", fwdPaths);

// ---- Redirects: connections to outside servers, to a device inside.
let redirOrig = [];
export function renderRedirs(list: Redirect[]) {
  redirOrig = list.map((r) => structuredClone(r));
  const t = $("redirs");
  t.replaceChildren(el("tr", {}, ["On", "Name", "From zone", "Protocol", "Port", "To", "Connections", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const inp = (key, v, ph, size) => el("td", {}, [el("input", { value: v ?? "", placeholder: ph, size, dataset: { key } })]);
    const sel = (key, opts, v) => { const x = el("select", { dataset: { key } }, opts.map((o) => el("option", { value: o, textContent: o }))); x.value = v; return el("td", {}, [x]); };
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      inp("name", r.name, "ntp", 12), sel("from", ["any", ...zoneNames()], r.from ?? "any"),
      sel("proto", ["udp", "tcp", "tcp+udp"], r.proto ?? "udp"), inp("dst_port", r.dst_port, "123", 9),
      redirTo(inp("to", r.to, "router or 192.168.1.200", 18)), el("td", { className: "num", dataset: { rhits: r.name ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  redirPaths();
  renderRuleHits();
}
// "To": suggests router (the router's NTP server), else an address.
function redirTo(td) {
  td.firstChild.setAttribute("list", "redirto");
  return td;
}
function redirPaths() {
  for (const tr of [...$("redirs").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `firewall.redirect.${name}.${e.dataset.key}`;
  }
}
export function readRedirs(): Redirect[] {
  if (!$("redirs").rows.length) return cfgOrig?.firewall?.redirect ?? [];
  return [...$("redirs").rows].slice(1).map((tr) => {
    const o = structuredClone(redirOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    o.from = v("from").value;
    if (v("proto").value === "udp") delete o.proto; else o.proto = v("proto").value;
    o.dst_port = v("dst_port").value.trim();
    o.to = v("to").value.trim();
    return o;
  });
}
$("addredir").onclick = () => {
  const rs = readRedirs();
  rs.push({ name: rs.length ? "" : "ntp", from: "any", dst_port: "123", to: rs.length ? "" : "router" });
  renderRedirs(rs);
  [...$("redirs").rows].at(-1).querySelector('[data-key="to"]').focus();
  updatePending();
};
$("redirs").addEventListener("input", redirPaths);

// Zone matrix of the working copy: who may open connections to whom.
export function renderMatrix(c: Config) {
  const defs = c.zone ?? [];
  const zone = (n): Zone => n === "wan" ? { name: "wan", input: "drop", forward_to: [] }
    : defs.find((z) => z.name === n) ?? (n === "lan" ? { name: "lan", input: "accept", forward_to: ["wan"] } : null);
  const names = ["wan", ...zoneNames(defs)];
  const used = (n) => n === "wan" || (c.network ?? []).some((x) => (x.zone ?? "lan") === n);
  const head = el("tr", {}, [el("th", { textContent: "From \\ to" }), ...names.map((n) => el("th", { textContent: n })), el("th", { textContent: "Router itself" })]);
  const body = names.map((from) => {
    const z: Partial<Zone> = zone(from) ?? { forward_to: [] };
    const cells = names.map((to) => {
      if (from === to) return el("td", { className: "muted", textContent: from === "wan" ? "–" : "same zone" });
      const ok = (z.forward_to ?? ["wan"]).includes(to);
      return el("td", {}, [el("span", { className: "pill " + (ok ? "ok" : "bad"), textContent: ok ? "allow" : "drop" }), to === "wan" && ok ? " NAT" : ""]);
    });
    const inp = from === "wan" ? "replies to the router's own clients"
      : (z.input ?? "accept") === "accept" ? "everything" : (z.allow?.length ? "only " + z.allow.join(", ") : "nothing");
    const nets = (c.network ?? []).filter((x) => (x.zone ?? "lan") === from).map((x) => x.name);
    return el("tr", { className: used(from) ? "" : "muted" }, [el("th", { textContent: from + (nets.length ? ` (${nets.join(", ")})` : from === "wan" ? "" : " (no network)") }), ...cells, el("td", { textContent: inp })]);
  });
  $("zmatrix").replaceChildren(head, ...body);
}
