// Firewall page, mDNS: reflect rules and browse over DNS ([[mdns.proxy]]).
import { multiSelect } from "../components/multiselect";
import { cfgOrig, updatePending } from "../config";
import { $, el, n } from "../lib/util";
import { netItems, netNames, readNets } from "./networks";
import { st } from "../status";
import type { Config, MdnsProxy, MdnsReflect } from "../types/config";

// ---- mDNS across networks (docs/mdns.md): reflect rules, by network.
const MDNS_PRESETS: [string, string[]][] = [
  ["AirPlay", ["_airplay._tcp", "_raop._tcp"]],
  ["Chromecast", ["_googlecast._tcp"]],
  ["Printers", ["_ipp._tcp", "_ipps._tcp", "_pdl-datastream._tcp", "_printer._tcp"]],
  ["Scanners", ["_uscan._tcp", "_uscans._tcp"]],
  ["HomeKit", ["_hap._tcp"]],
  // _http._tcp: devices without the native API announce only their web server.
  ["ESPHome", ["_esphomelib._tcp", "_http._tcp"]],
  ["Spotify Connect", ["_spotify-connect._tcp"]],
  ["File shares", ["_smb._tcp", "_afpovertcp._tcp"]],
];
let mdnsOrig = [];
// A rule's service types: the text field and a menu of common devices.
function serviceInput(services) {
  const svc = el("input", { value: (services ?? []).join(", "), placeholder: "_ipp._tcp, _airplay._tcp", size: 30, dataset: { key: "services" } });
  const preset = el("select", { title: "Add the service types of a common device" },
    [el("option", { value: "", textContent: "Add…" }), ...MDNS_PRESETS.map(([n]) => el("option", { value: n, textContent: n }))]);
  preset.onchange = () => {
    const p = MDNS_PRESETS.find(([n]) => n === preset.value);
    preset.value = "";
    if (!p) return;
    const have = svc.value.split(",").map((x) => x.trim()).filter((x) => x);
    svc.value = [...have, ...p[1].filter((x) => !have.includes(x))].join(", ");
    updatePending();
  };
  return [svc, preset];
}
// The networks of the working copy (the LAN page's first, then the others).
export function renderMdns(list: MdnsReflect[]) {
  mdnsOrig = list.map((r) => structuredClone(r));
  const nets = netNames();
  const t = $("mdns");
  t.replaceChildren(el("tr", {}, ["On", "Name", "Services on", "Discoverable on", "Service types", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const from = el("select", { dataset: { key: "from" } }, nets.map((n) => el("option", { value: n, textContent: n })));
    if (r.from && !nets.includes(r.from)) from.append(el("option", { value: r.from, textContent: r.from + " (gone)" }));
    from.value = r.from ?? nets[0];
    const to = el("td", {}, [multiSelect({ key: "to", items: netItems(), chosen: r.to ?? [] })]);
    const [svc, preset] = serviceInput(r.services);
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      el("td", {}, [el("input", { value: r.name ?? "", placeholder: "iot-to-lan", size: 12, dataset: { key: "name" } })]),
      el("td", {}, [from]), to, el("td", {}, [svc, " ", preset]),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  mdnsPaths();
  renderMdnsStats();
}
function mdnsPaths() {
  for (const tr of [...$("mdns").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `mdns.reflect.${name}.${e.dataset.key}`;
  }
}
export function readMdns(): MdnsReflect[] {
  if (!$("mdns").rows.length) return cfgOrig?.mdns?.reflect ?? [];
  return [...$("mdns").rows].slice(1).map((tr) => {
    const o = structuredClone(mdnsOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    o.from = v("from").value;
    o.to = [...v("to").querySelectorAll("input:checked")].map((b) => b.value);
    o.services = v("services").value.split(",").map((x) => x.trim()).filter((x) => x);
    return o;
  });
}
// Before saving: what the router would refuse (a zone without mdns) and
// what would not work (clients that cannot open connections to the
// devices found).
export function renderMdnsWarn(c: Config) {
  const defs = c.zone ?? [];
  const zone = (n) => defs.find((z) => z.name === n) ?? (n === "lan" ? { name: "lan", input: "accept", forward_to: ["wan"] } : null);
  const zoneOf = (net) => (c.network ?? []).find((x) => x.name === net)?.zone ?? "lan";
  const takesMdns = (zn) => { const z = zone(zn); return !z || (z.input ?? "accept") === "accept" || (z.allow ?? []).includes("mdns"); };
  const opens = (a, b) => a === b || (zone(a)?.forward_to ?? ["wan"]).includes(b)
    || (c.firewall?.rule ?? []).some((r) => r.enabled !== false && r.action === "accept" && (r.from === a || r.from === "any") && (r.to === b || r.to === "any"));
  const out = [];
  for (const r of c.mdns?.reflect ?? []) {
    if (r.enabled === false || !r.name) continue;
    for (const net of [r.from, ...(r.to ?? [])]) {
      if (net && !takesMdns(zoneOf(net))) out.push(`${r.name}: network ${net} is in zone ${zoneOf(net)}, which must allow mdns (the router refuses the save).`);
    }
    for (const t of r.to ?? []) {
      const a = zoneOf(t), b = zoneOf(r.from);
      if (!opens(a, b)) out.push(`${r.name}: devices on ${r.from} become visible on ${t}, but zone ${a} may not open connections to zone ${b}: add it to "May open connections to" or add an accept rule.`);
    }
  }
  $("mdnswarn").replaceChildren(...out.map((m) => el("p", { className: "hint warn", textContent: m })));
}
export function renderMdnsStats() {
  const ms = st?.mdns ?? [];
  $("mdnsstats").replaceChildren(...(!ms.length ? [] : [
    el("tr", {}, ["Network", "Received", "Sent", "Filtered", "Duplicate", "Rate-limited", "Malformed", "Foreign", "Foreign address"].map((h, i) => el("th", { textContent: h, className: i ? "num" : "" }))),
    ...ms.map((m) => el("tr", {}, [el("td", { textContent: m.network }),
      ...["received", "sent", "filtered", "duplicate", "rate_limited", "malformed", "foreign", "foreign_addresses"].map((k) => el("td", { className: "num", textContent: n(m[k] ?? 0) }))])),
  ]));
}
$("addmdns").onclick = () => {
  const ms = readMdns(), nets = netNames();
  const from = nets.find((x) => x !== nets[0]) ?? nets[0];
  ms.push({ name: ms.some((m) => m.name === "printers") ? "" : "printers", from, to: [nets[0]].filter((x) => x !== from), services: ["_ipp._tcp", "_ipps._tcp"] });
  renderMdns(ms);
  [...$("mdns").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("mdns").addEventListener("input", mdnsPaths);

// ---- Browse over DNS (docs/mdns.md §9): [[mdns.proxy]], by name. "to"
// lists networks and, with WireGuard on, "wireguard" (its peers).
let mdnsProxyOrig = [];
// The domain a rule's services are browsed in, if its domain is empty.
function netDomain(c, net) {
  return ((c.network ?? []).find((x) => x.name === net)?.domain || c.dns?.domain || "home.arpa").toLowerCase();
}
export function renderMdnsProxy(list: MdnsProxy[]) {
  mdnsProxyOrig = list.map((r) => structuredClone(r));
  const nets = netNames();
  const c = cfgOrig ? { ...cfgOrig, network: [cfgOrig.network[0], ...(readNets() ?? cfgOrig.network.slice(1))] } : {};
  const t = $("mdnsproxy");
  t.replaceChildren(el("tr", {}, ["On", "Name", "Services on", "Browsable from", "Service types", "Domain", ""].map((h) => el("th", { textContent: h, style: "white-space:nowrap" }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const from = el("select", { dataset: { key: "from" } }, nets.map((x) => el("option", { value: x, textContent: x })));
    if (r.from && !nets.includes(r.from)) from.append(el("option", { value: r.from, textContent: r.from + " (gone)" }));
    from.value = r.from ?? nets[0];
    const to = el("td", {}, [multiSelect({ key: "to", items: netItems($("wgon").checked), chosen: r.to ?? [] })]);
    const [svc, preset] = serviceInput(r.services);
    const dom = el("input", { value: r.domain ?? "", size: 16, dataset: { key: "domain" } });
    const ph = () => { dom.placeholder = netDomain(c, from.value); };
    from.addEventListener("change", ph);
    ph();
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      el("td", {}, [el("input", { value: r.name ?? "", placeholder: "iot-dns", size: 12, dataset: { key: "name" } })]),
      el("td", {}, [from]), to, el("td", {}, [svc, " ", preset]), el("td", {}, [dom]),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  mdnsProxyPaths();
  renderMdnsProxyStats();
}
function mdnsProxyPaths() {
  for (const tr of [...$("mdnsproxy").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `mdns.proxy.${name}.${e.dataset.key}`;
  }
}
export function readMdnsProxy(): MdnsProxy[] {
  if (!$("mdnsproxy").rows.length) return cfgOrig?.mdns?.proxy ?? [];
  return [...$("mdnsproxy").rows].slice(1).map((tr) => {
    const o = structuredClone(mdnsProxyOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    o.from = v("from").value;
    o.to = [...v("to").querySelectorAll("input:checked")].map((b) => b.value);
    o.services = v("services").value.split(",").map((x) => x.trim()).filter((x) => x);
    const d = v("domain").value.trim();
    if (d) o.domain = d; else delete o.domain;
    return o;
  });
}
// Before saving: what the router refuses (the "from" zone without mdns,
// one domain for two networks) and what would not work (clients that
// cannot open connections to the devices found).
export function renderMdnsProxyWarn(c: Config) {
  const defs = c.zone ?? [];
  const zone = (zn) => defs.find((z) => z.name === zn) ?? (zn === "lan" ? { name: "lan", input: "accept", forward_to: ["wan"] } : null);
  const zoneOf = (net) => net === "wireguard" ? (c.wireguard?.zone ?? "lan") : (c.network ?? []).find((x) => x.name === net)?.zone ?? "lan";
  const takesMdns = (zn) => { const z = zone(zn); return !z || (z.input ?? "accept") === "accept" || (z.allow ?? []).includes("mdns"); };
  const opens = (a, b) => a === b || (zone(a)?.forward_to ?? ["wan"]).includes(b)
    || (c.firewall?.rule ?? []).some((r) => r.enabled !== false && r.action === "accept" && (r.from === a || r.from === "any") && (r.to === b || r.to === "any"));
  const out = [], owners = {}, blocked = new Map(); // "who\0from" -> [rule names, zone a, zone b]
  for (const r of c.mdns?.proxy ?? []) {
    if (r.enabled === false || !r.name) continue;
    if (r.from && !takesMdns(zoneOf(r.from))) out.push(`${r.name}: network ${r.from} is in zone ${zoneOf(r.from)}, which must allow mdns (the router refuses the save).`);
    const d = (r.domain || netDomain(c, r.from)).toLowerCase().replace(/\.$/, "");
    if (owners[d] && owners[d] !== r.from) out.push(`${r.name}: domain ${d} already holds the services of ${owners[d]}: give this rule a domain of its own (the router refuses the save).`);
    owners[d] ??= r.from;
    if ((r.to ?? []).includes("wireguard") && !c.wireguard) out.push(`${r.name}: WireGuard is off, so its peers cannot browse (the router refuses the save).`);
    for (const t of r.to ?? []) {
      const a = zoneOf(t), b = zoneOf(r.from);
      if (opens(a, b)) continue;
      const k = `${t}\0${r.from}`;
      if (!blocked.has(k)) blocked.set(k, [[], a, b]);
      blocked.get(k)[0].push(r.name);
    }
  }
  // One line per client network and source, naming every rule involved.
  for (const [k, [names, a, b]] of blocked) {
    const [t, from] = k.split("\0");
    const who = t === "wireguard" ? "WireGuard peers" : t;
    out.push(`${names.join(", ")}: ${who} can browse ${from}, but zone ${a} may not open connections to zone ${b}: add it to "May open connections to" or add an accept rule.`);
  }
  $("mdnsproxywarn").replaceChildren(...out.map((m) => el("p", { className: "hint warn", textContent: m })));
}
export function renderMdnsProxyStats() {
  const p = st?.mdns_proxy;
  $("mdnsproxystats").replaceChildren(...(!p ? [] : [
    el("tr", {}, ["Questions", "Answered", "No data", "Waited", "Asked on the network", "Records", "Dropped (gone)", "Dropped (foreign address)"].map((h) => el("th", { textContent: h, className: "num" }))),
    el("tr", {}, ["queries", "answered", "no_data", "held", "mdns_queries", "records", "purged", "foreign_addresses"].map((k) => el("td", { className: "num", textContent: n(p[k] ?? 0) }))),
  ]));
}
$("addmdnsproxy").onclick = () => {
  const ms = readMdnsProxy(), nets = netNames();
  const from = nets.find((x) => x !== nets[0]) ?? nets[0];
  const to = [nets[0], ...($("wgon").checked ? ["wireguard"] : [])].filter((x) => x !== from);
  ms.push({ name: ms.some((m) => m.name === "printers-dns") ? "" : "printers-dns", from, to, services: ["_ipp._tcp", "_ipps._tcp"] });
  renderMdnsProxy(ms);
  [...$("mdnsproxy").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("mdnsproxy").addEventListener("input", mdnsProxyPaths);
