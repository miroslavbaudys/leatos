// Firewall page, mDNS: reflect rules and browse over DNS ([[mdns.proxy]]), Preact lists.
import { render } from "preact";
import type { ComponentChildren } from "preact";
import { Choice, FormFoot, List, OpenTable, Picks, Switch, Text, island, listText, openLast, openWith, words } from "../components/edittable";
import type { Form, Row } from "../components/edittable";
import { cfgOrig, updatePending } from "../config";
import { $, n } from "../lib/util";
import { netItems, netNames, readNets } from "./networks";
import { Tiles } from "./statuscards";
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
  return <label class="wide">Service types
    <span class="row svcrow">
      <Text k="services" placeholder="_ipp._tcp, _airplay._tcp" spellcheck={false} />
      <select title="Add the service types of a common device" value="" onChange={(e) => { const t = e.currentTarget as HTMLSelectElement; add(t.value); t.value = ""; }}>
        <option value="">Add a device's…</option>
        {MDNS_PRESETS.map(([x]) => <option value={x}>{x}</option>)}
      </select>
    </span></label>;
}
// A rule's service types in its summary row: the devices whose types it holds all, then the rest.
export function serviceText(services: string): string {
  const have = words(services), named: string[] = [], used = new Set<string>();
  for (const [name, types] of MDNS_PRESETS) {
    if (types.every((t) => have.includes(t))) { named.push(name); types.forEach((t) => used.add(t)); }
  }
  return [...named, ...have.filter((t) => !used.has(t))].join(", ");
}
const mdnsSummary = (r: Row<MdnsReflect | MdnsProxy>, extra?: ComponentChildren) => <>
  <td><Switch k="enabled" title="Rule on" /></td>
  <td class="oname">{r.f.name.trim() || <i class="muted">new rule</i>}</td>
  <td>{r.f.from || "–"} <span class="muted">→</span> {listText(r.f.to.map((x: string) => x === "wireguard" ? "WireGuard peers" : x), <span class="muted">nowhere</span>)}</td>
  <td>{serviceText(r.f.services) || <span class="muted">none</span>}</td>
  {extra}
</>;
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
const reflectPath = (r: Row<MdnsReflect>) => `mdns.reflect.${r.f.name.trim()}`;
reflect.draw = island(() => $("mdns"), () =>
  <OpenTable list={reflect} head={["On", "Rule", "Services on → discoverable on", "Service types"]} path={reflectPath} empty="No rules: each network keeps its mDNS to itself."
    summary={(r) => mdnsSummary(r)}
    form={(r) => <>
      <div class="form">
        <label>Name<Text k="name" placeholder="iot-to-lan" spellcheck={false} /></label>
        <label>Services on<Choice k="from" opts={fromOpts(r.f.from)} /></label>
        <label>Discoverable on<Picks k="to" items={netItems()} /></label>
        <Services list={reflect} r={r} />
      </div>
      <FormFoot what="rule" />
    </>} />);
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
    <h4>Counters per network <span class="hint">mDNS packets since boot</span></h4>
    <div class="tw"><table class="ctab">
      <tr>{["Network", "Received", "Sent", "Filtered", "Duplicate", "Rate-limited", "Malformed", "Foreign", "Foreign address"].map((h, i) => <th class={i ? "num" : undefined}>{h}</th>)}</tr>
      {ms.map((m) => <tr><td>{m.network}</td>
        {["received", "sent", "filtered", "duplicate", "rate_limited", "malformed", "foreign", "foreign_addresses"].map((k) => <td class="num">{n(m[k] ?? 0)}</td>)}</tr>)}
    </table></div>
  </>;
}
export const renderMdnsStats = island(() => $("mdnsstats"), () => <MdnsStats />);
$("addmdns").onclick = () => {
  const ms = readMdns(), nets = netNames();
  const from = nets.find((x) => x !== nets[0]) ?? nets[0];
  reflect.add({ name: ms.some((m) => m.name === "printers") ? "" : "printers", from, to: [nets[0]].filter((x) => x !== from), services: ["_ipp._tcp", "_ipps._tcp"] }, false);
  openLast(reflect, "mdns", "name");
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
const proxyPath = (r: Row<MdnsProxy>) => `mdns.proxy.${r.f.name.trim()}`;
proxy.draw = island(() => $("mdnsproxy"), () => {
  // The working copy's networks, for each rule's default domain (the placeholder).
  const c = cfgOrig ? { ...cfgOrig, network: readNets() ?? cfgOrig.network } : {};
  return <OpenTable list={proxy} head={["On", "Rule", "Services on → browsable from", "Service types", "Domain"]} path={proxyPath} empty="No rules."
    summary={(r) => mdnsSummary(r, <td class="mono">{r.f.domain.trim() || <span class="muted">{netDomain(c, r.f.from)}</span>}</td>)}
    form={(r) => <>
      <div class="form">
        <label>Name<Text k="name" placeholder="iot-dns" spellcheck={false} /></label>
        <label>Services on<Choice k="from" opts={fromOpts(r.f.from)} /></label>
        <label>Browsable from<Picks k="to" items={netItems($("wgon").checked)} /></label>
        <label>Domain<Text k="domain" placeholder={netDomain(c, r.f.from)} spellcheck={false} /></label>
        <Services list={proxy} r={r} />
      </div>
      <FormFoot what="rule" />
    </>} />;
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
  const t = (k: string, label: string): [string, string] => [n(p[k] ?? 0), label];
  return <>
    <h4>Counters <span class="hint">since boot</span></h4>
    <Tiles cls="four" tiles={[t("queries", "questions"), t("answered", "answered"), t("no_data", "no data"), t("held", "waited for an answer"),
      t("mdns_queries", "asked on the network"), t("records", "records held"), t("purged", "dropped: gone"), t("foreign_addresses", "dropped: foreign address"),
      ...(p.rate_limited ? [t("rate_limited", "dropped: too many")] : [])]} />
  </>;
}
export const renderMdnsProxyStats = island(() => $("mdnsproxystats"), () => <ProxyStats />);
$("addmdnsproxy").onclick = () => {
  const ms = readMdnsProxy(), nets = netNames();
  const from = nets.find((x) => x !== nets[0]) ?? nets[0];
  const to = [nets[0], ...($("wgon").checked ? ["wireguard"] : [])].filter((x) => x !== from);
  proxy.add({ name: ms.some((m) => m.name === "printers-dns") ? "" : "printers-dns", from, to, services: ["_ipp._tcp", "_ipps._tcp"] }, false);
  openLast(proxy, "mdnsproxy", "name");
  updatePending();
};

// The router refused a setting: its rule opens.
export function openMdnsIssues(paths: string[]) { openWith(reflect, reflectPath, paths); openWith(proxy, proxyPath, paths); }
