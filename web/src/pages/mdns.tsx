// Firewall page, mDNS: reflect rules and browse over DNS ([[mdns.proxy]]), Preact lists.
import { render } from "preact";
import { Check, Choice, EditTable, List, Picks, Remove, Text, island, words } from "../components/edittable";
import type { Form, Row } from "../components/edittable";
import { cfgOrig, updatePending } from "../config";
import { $, n } from "../lib/util";
import { netItems, netNames, readNets } from "./networks";
import { status } from "../status";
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
// A rule's "Services on" network: the working copy's networks; one that is gone stays, marked.
const fromOpts = (v: string): (string | [string, string])[] => {
  const nets = netNames();
  return v && !nets.includes(v) ? [...nets, [v, v + " (gone)"]] : nets;
};
// A rule's service types: the text field and a menu of common devices that adds theirs.
function Services<T>({ list, r }: { list: List<T>; r: Row<T> }) {
  const add = (name: string) => {
    const p = MDNS_PRESETS.find(([x]) => x === name);
    if (!p) return;
    const have = words(r.f.services);
    list.update(r.id, "services", [...have, ...p[1].filter((x) => !have.includes(x))].join(", "));
    updatePending();
  };
  return <td>
    <Text k="services" placeholder="_ipp._tcp, _airplay._tcp" size={30} />{" "}
    <select title="Add the service types of a common device" value="" onChange={(e) => { const t = e.currentTarget as HTMLSelectElement; add(t.value); t.value = ""; }}>
      <option value="">Add…</option>
      {MDNS_PRESETS.map(([x]) => <option value={x}>{x}</option>)}
    </select>
  </td>;
}
const common = (r: MdnsReflect | MdnsProxy) => ({ enabled: r.enabled !== false, name: r.name ?? "", from: r.from ?? netNames()[0] ?? "",
  to: r.to ?? [], services: (r.services ?? []).join(", ") });
function commonOut(f: Form, o: MdnsReflect | MdnsProxy) {
  o.name = f.name.trim();
  if (f.enabled) delete o.enabled; else o.enabled = false;
  o.from = f.from;
  o.to = f.to;
  o.services = words(f.services);
}

const reflect = new List<MdnsReflect>(common, (f, o) => { commonOut(f, o); return o; });
reflect.draw = island(() => $("mdns"), () =>
  <EditTable list={reflect} head={["On", "Name", "Services on", "Discoverable on", "Service types", ""]} path={(r) => `mdns.reflect.${r.f.name.trim()}`}>
    {(r) => <>
      <td><Check k="enabled" /></td>
      <td><Text k="name" placeholder="iot-to-lan" size={12} /></td>
      <td><Choice k="from" opts={fromOpts(r.f.from)} /></td>
      <td><Picks k="to" items={netItems()} /></td>
      <Services list={reflect} r={r} />
      <td><Remove /></td>
    </>}
  </EditTable>);
export function renderMdns(list: MdnsReflect[]) { reflect.set(list); }
export function readMdns(): MdnsReflect[] {
  return reflect.loaded ? reflect.values() : cfgOrig?.mdns?.reflect ?? [];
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
  render(<>{out.map((m) => <p class="hint warn">{m}</p>)}</>, $("mdnswarn"));
}
// Counters per network, from each poll (the status signal).
function MdnsStats() {
  const ms = status.value?.mdns ?? [];
  if (!ms.length) return null;
  return <>
    <tr>{["Network", "Received", "Sent", "Filtered", "Duplicate", "Rate-limited", "Malformed", "Foreign", "Foreign address"].map((h, i) => <th class={i ? "num" : undefined}>{h}</th>)}</tr>
    {ms.map((m) => <tr><td>{m.network}</td>
      {["received", "sent", "filtered", "duplicate", "rate_limited", "malformed", "foreign", "foreign_addresses"].map((k) => <td class="num">{n(m[k] ?? 0)}</td>)}</tr>)}
  </>;
}
export const renderMdnsStats = island(() => $("mdnsstats"), () => <MdnsStats />);
$("addmdns").onclick = () => {
  const ms = readMdns(), nets = netNames();
  const from = nets.find((x) => x !== nets[0]) ?? nets[0];
  reflect.add({ name: ms.some((m) => m.name === "printers") ? "" : "printers", from, to: [nets[0]].filter((x) => x !== from), services: ["_ipp._tcp", "_ipps._tcp"] }, false);
  [...$("mdns").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};

// ---- Browse over DNS (docs/mdns.md §9): [[mdns.proxy]], by name. "to"
// lists networks and, with WireGuard on, "wireguard" (its peers).
// The domain a rule's services are browsed in, if its domain is empty.
function netDomain(c, net) {
  return ((c.network ?? []).find((x) => x.name === net)?.domain || c.dns?.domain || "home.arpa").toLowerCase();
}
const proxy = new List<MdnsProxy>(
  (r) => ({ ...common(r), domain: r.domain ?? "" }),
  (f, o) => { commonOut(f, o); const d = f.domain.trim(); if (d) o.domain = d; else delete o.domain; return o; });
proxy.draw = island(() => $("mdnsproxy"), () => {
  // The working copy's networks, for each rule's default domain (the placeholder).
  const c = cfgOrig ? { ...cfgOrig, network: [cfgOrig.network[0], ...(readNets() ?? cfgOrig.network.slice(1))] } : {};
  return <EditTable list={proxy} head={["On", "Name", "Services on", "Browsable from", "Service types", "Domain", ""]} path={(r) => `mdns.proxy.${r.f.name.trim()}`}>
    {(r) => <>
      <td><Check k="enabled" /></td>
      <td><Text k="name" placeholder="iot-dns" size={12} /></td>
      <td><Choice k="from" opts={fromOpts(r.f.from)} /></td>
      <td><Picks k="to" items={netItems($("wgon").checked)} /></td>
      <Services list={proxy} r={r} />
      <td><Text k="domain" size={16} placeholder={netDomain(c, r.f.from)} /></td>
      <td><Remove /></td>
    </>}
  </EditTable>;
});
export function renderMdnsProxy(list: MdnsProxy[]) { proxy.set(list); }
export function readMdnsProxy(): MdnsProxy[] {
  return proxy.loaded ? proxy.values() : cfgOrig?.mdns?.proxy ?? [];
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
  render(<>{out.map((m) => <p class="hint warn">{m}</p>)}</>, $("mdnsproxywarn"));
}
function ProxyStats() {
  const p = status.value?.mdns_proxy;
  if (!p) return null;
  return <>
    <tr>{["Questions", "Answered", "No data", "Waited", "Asked on the network", "Records", "Dropped (gone)", "Dropped (foreign address)"].map((h) => <th class="num">{h}</th>)}</tr>
    <tr>{["queries", "answered", "no_data", "held", "mdns_queries", "records", "purged", "foreign_addresses"].map((k) => <td class="num">{n(p[k] ?? 0)}</td>)}</tr>
  </>;
}
export const renderMdnsProxyStats = island(() => $("mdnsproxystats"), () => <ProxyStats />);
$("addmdnsproxy").onclick = () => {
  const ms = readMdnsProxy(), nets = netNames();
  const from = nets.find((x) => x !== nets[0]) ?? nets[0];
  const to = [nets[0], ...($("wgon").checked ? ["wireguard"] : [])].filter((x) => x !== from);
  proxy.add({ name: ms.some((m) => m.name === "printers-dns") ? "" : "printers-dns", from, to, services: ["_ipp._tcp", "_ipps._tcp"] }, false);
  [...$("mdnsproxy").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
