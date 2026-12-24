// Interfaces (NIC settings per port) and Networks (VLANs) pages, in Preact; the networks as
// multiSelect items.
import { render } from "preact";
import { Chevron, List, changedPaths, island } from "../components/edittable";
import type { Row } from "../components/edittable";
import type { Item } from "../components/multiselect";
import type { Status } from "../types/status";
import type { Network, StaticLease } from "../types/config";
import { cfgOrig, getp, updatePending } from "../config";
import { signal } from "@preact/signals";
import { $, n } from "../lib/util";
import { showLeases } from "./clients";
import { readBlocklists, renderBlocklists } from "./dns";
import { readZones } from "./firewall";
import { readMdns, readMdnsProxy, renderMdns, renderMdnsProxy } from "./mdns";
import { status } from "../status";

// ---- Network cards: a row per port name the router knows (/api/status port_names), present or
// not, so a stored value can always be changed; each says what the port's NIC does with it and
// what is in effect. A summary row per port opens its editor under it. Every editor is drawn
// (closed ones hidden): the inputs are read generically by their data-path (no data-key), drawn
// with their saved value once (defaultValue), then left to the form.
const nicOpen = signal<Set<string>>(new Set());
const underPath = (paths: string[], p: string) => paths.some((x) => x === p || x.startsWith(p + "."));
function NicPorts({ st }: { st: Status }) {
  const ifs = st.interfaces ?? [];
  const names = [...new Set([...(st.port_names ?? []), ...ifs.map((i) => i.name)])];
  const byName = Object.fromEntries(ifs.map((i) => [i.name, i]));
  const saved = (path: string) => (cfgOrig ? getp(cfgOrig, path) : undefined) ?? "";
  const inEffect = (name: string, dir: "rx" | "tx") => {
    const i = byName[name], us = i?.[`${dir}_moderation_us`];
    return !i ? "applies when a NIC appears" : us == null ? (dir === "rx" ? "not on this NIC: ignored" : "no own TX interrupt here: ignored")
      : `in effect: ${us ? us + " µs" : "off"}`;
  };
  const field = (name: string, dir: "rx" | "tx", label: string) =>
    <label>{label}
      <input type="number" min="0" max="8191" placeholder="0" data-path={`port.${name}.${dir}_moderation_us`} data-opt=""
        defaultValue={saved(`port.${name}.${dir}_moderation_us`)} />
      <span class="hint">{inEffect(name, dir)}</span></label>;
  // Ports by MAC: pin the port's name to a NIC (empty = PCI order).
  const pinState = (name: string) => {
    const i = byName[name], pinned = saved(`port.${name}.mac`);
    return !pinned ? "PCI order" : i?.mac === pinned ? "pinned to its NIC"
      : `pinned to ${pinned}: no NIC has it, so ${name} took the next NIC in PCI order (pins apply at boot)`;
  };
  const pin = (name: string) => {
    const i = byName[name];
    const take = (e: MouseEvent) => {
      const inp = (e.currentTarget as HTMLElement).closest("label").querySelector("input");
      inp.value = i?.mac ?? "";
      inp.dispatchEvent(new Event("change", { bubbles: true }));
    };
    return <label>Pinned to MAC (empty = PCI order)
      <span class="row svcrow">
        <input type="text" placeholder={i?.mac ?? "aa:bb:cc:dd:ee:ff"} spellcheck={false} data-path={`port.${name}.mac`} data-opt=""
          defaultValue={saved(`port.${name}.mac`)} />
        <button type="button" class="plain" title="Pin this port to the NIC it is on now" disabled={!i} onClick={take}>Use this NIC's</button>
      </span>
      <span class="hint">{pinState(name)}</span></label>;
  };
  const effect = (name: string) => {
    const i = byName[name];
    if (!i) return <span class="muted">–</span>;
    const v = (us: number | null) => us == null ? "–" : us ? `${us} µs` : "off";
    return <>{v(i.rx_moderation_us)} <span class="muted">/</span> {v(i.tx_moderation_us)}</>;
  };
  const open = nicOpen.value, changed = changedPaths.value, bad = issuePaths.value;
  const toggle = (name: string) => { const o = new Set(open); if (o.has(name)) o.delete(name); else o.add(name); nicOpen.value = o; };
  return <>
    <tr><th>Port</th><th>NIC</th><th>Pinned</th><th>Interrupt moderation RX / TX</th><th></th><th></th></tr>
    {names.map((name) => {
      const i = byName[name], on = open.has(name) || underPath(bad, `port.${name}`);
      const mk = underPath(bad, `port.${name}`) ? <i class="mk bad" title="The router refused a setting here"></i>
        : underPath(changed, `port.${name}`) ? <i class="mk" title="Unsaved changes"></i> : null;
      return <>
        <tr key={name} class={"orow" + (on ? " open" : "")} data-port={name}
          onClick={(e) => { if (!(e.target as Element).closest("button, input, a")) toggle(name); }}>
          <td class="oname">{name}</td>
          <td>{i ? <>{i.model} <span class="muted mono">{i.mac}</span></> : <span class="muted">none on this port now</span>}</td>
          <td class={saved(`port.${name}.mac`) && i?.mac !== saved(`port.${name}.mac`) ? "warn" : "muted"}>{pinState(name).split(":")[0]}</td>
          <td>{effect(name)}</td>
          <td class="mkc">{mk}</td>
          <td class="chevc"><Chevron open={on} label={name} onClick={() => toggle(name)} /></td>
        </tr>
        <tr key={name + "-edit"} class="oedit" hidden={!on}><td colSpan={6}>
          <div class="form">{pin(name)}{field(name, "rx", "RX interrupt moderation, µs (0 = off)")}{field(name, "tx", "TX-completion moderation, µs (0 = off)")}</div>
          <div class="row ofoot"><span class="grow"></span><button type="button" class="plain" onClick={() => toggle(name)}>Close</button></div>
        </td></tr>
      </>;
    })}
  </>;
}
// The first time: out with index.html's "Waiting…" row (inside the parser's own <tbody>, which
// Preact would keep).
let nicDrawn = false;
export function renderNicPorts(st: Status) {
  if (!nicDrawn) { $("nicports").replaceChildren(); nicDrawn = true; }
  render(<NicPorts st={st} />, $("nicports"));
}

// ---- Networks (docs/config-v2.md): every network, the first ("main", where the boot argument
// lan= applies) included. A list of summary rows on top picks the network the editor below shows
// (each network's editor is drawn, the others hidden: the pending-changes marks and the router's
// messages find their fields). Fields carry data-key (or data-skey: reservations, which Clients
// finds) and their config path. Networks keep their order: network i's unique local /64 is
// <ula>:<i>::/64.
export const SERVICES = ["dhcp", "dns", "ntp", "ping", "mgmt", "mdns", "unifi"];
export function zoneNames(zones = readZones()) {
  return ["lan", ...zones.map((z) => z.name).filter((n) => n && n !== "lan")];
}
// The LAN ports a network may use: those this router has (status), plus any a network names (the
// same config boots on machines with fewer).
function lanPorts(extra?: string) {
  const v = (status.value?.interfaces ?? []).map((i) => i.name).filter((n) => n.startsWith("lan"));
  if (!v.length) v.push("lan0");
  if (extra && !v.includes(extra)) v.push(extra);
  return v;
}
type Static = { mac: string; ip: string; hostname: string };
const nets = new List<Network>(
  (n) => {
    const d = n.dhcp ?? {};
    return { name: n.name ?? "", ports: (n.ports ?? ["lan0"])[0], vlan: n.vlan ? String(n.vlan) : "", ipv4: n.ipv4 ?? "", zone: n.zone ?? "lan",
      dhcp: d.enabled !== false, ipv6: n.ipv6 !== false, lo: d.range?.[0] ?? "", hi: d.range?.[1] ?? "",
      lease: d.lease_secs === undefined ? "" : String(+(d.lease_secs / 3600).toFixed(4)), domain: n.domain ?? "",
      statics: (d.static ?? []).map((x): Static => ({ mac: x.mac ?? "", ip: x.ip ?? "", hostname: x.hostname ?? "" })) };
  },
  (f, o) => {
    o.name = f.name.trim();
    const vlan = f.vlan.trim();
    if (vlan === "" || Number(vlan) === 0) delete o.vlan; else o.vlan = Number(vlan);
    o.ipv4 = f.ipv4.trim();
    // lan is the default zone: left out unless the network named one.
    if (f.zone === "lan" && o.zone === undefined) delete o.zone; else o.zone = f.zone;
    // lan0 is the default: left out unless the network named it.
    if (f.ports === "lan0" && !(o.ports ?? []).length) delete o.ports; else o.ports = [f.ports];
    o.dhcp = { ...(o.dhcp ?? {}) };
    if (f.dhcp) delete o.dhcp.enabled; else o.dhcp.enabled = false;
    if (f.ipv6) delete o.ipv6; else o.ipv6 = false;
    const lo = f.lo.trim(), hi = f.hi.trim(), lease = f.lease.trim(), domain = f.domain.trim();
    if (lo || hi) o.dhcp.range = [lo, hi]; else delete o.dhcp.range;
    if (lease) o.dhcp.lease_secs = Math.round(Number(lease) * 3600); else delete o.dhcp.lease_secs;
    if (domain) o.domain = domain; else delete o.domain;
    const sts = f.statics.map((x: Static) => {
      const y = {} as StaticLease;
      for (const k of ["mac", "ip", "hostname"]) { const v = String(x[k] ?? "").trim(); if (v) y[k] = v; }
      return y;
    }).filter((y: StaticLease) => Object.keys(y).length);
    if (sts.length) o.dhcp.static = sts; else delete o.dhcp.static;
    if (!Object.keys(o.dhcp).length) delete o.dhcp;
    return o;
  });
// The network shown in the editor (a row id; none or gone: the first).
const selected = signal<number | null>(null);
const pick = (id: number | null) => { selected.value = id; nets.draw(); };
const shownId = () => { const rs = nets.rows.value; return rs.some((r) => r.id === selected.value) ? selected.value : rs[0]?.id ?? null; };
// Config paths with unsaved changes, and those the router refused (the rows' dots).
const pendingPaths = signal<string[]>([]), issuePaths = signal<string[]>([]);
export function setNetPending(paths: string[]) { if (paths.join() !== pendingPaths.value.join()) pendingPaths.value = paths; }
// The router's messages: shown on the network they name, which opens unless the one shown has some.
export function setNetIssues(paths: string[]) {
  issuePaths.value = paths;
  const bad = nets.rows.value.filter((r, i) => hasPath(paths, r.f.name.trim(), i));
  if (bad.length && !bad.some((r) => r.id === shownId())) pick(bad[0].id);
}
const hasPath = (paths: string[], name: string, i: number) =>
  paths.some((x) => [`network.${name}`, `network[${i}]`].some((p) => x === p || x.startsWith(p + ".") || x.startsWith(p + "[")));
// The fields: an input, a check box or a menu for one form key, at an explicit config path.
type F = { r: Row<Network>; k: string; p: string };
const set = (r: Row<Network>, k: string, v: any) => nets.update(r.id, k, v);
const In = ({ r, k, p, ...a }: F & Record<string, any>) =>
  <input {...a} value={r.f[k] ?? ""} data-key={k} data-path={p} onInput={(e) => set(r, k, (e.currentTarget as HTMLInputElement).value)} />;
const Box = ({ r, k, p, ...a }: F & Record<string, any>) =>
  <input {...a} type="checkbox" checked={!!r.f[k]} data-key={k} data-path={p} onChange={(e) => set(r, k, (e.currentTarget as HTMLInputElement).checked)} />;
const Sel = ({ r, k, p, opts, ...a }: F & { opts: string[] } & Record<string, any>) =>
  <select {...a} value={r.f[k]} data-key={k} data-path={p} onChange={(e) => set(r, k, (e.currentTarget as HTMLSelectElement).value)}>
    {(opts.includes(r.f[k]) ? opts : [...opts, r.f[k]]).map((x) => <option value={x}>{x}</option>)}
  </select>;
const netStatus = (name: string) => (status.value?.networks ?? []).find((x) => x.name === name.trim());
function NetList() {
  const rs = nets.rows.value, cur = shownId();
  return <div class="tw"><table id="netlist">
    <tr><th>Network</th><th>Port</th><th>Address</th><th>Zone</th><th>DHCP</th><th>IPv6</th><th></th></tr>
    {rs.map((r, i) => {
      const f = r.f, name = f.name.trim(), ns = netStatus(name);
      const pend = !r.orig || hasPath(pendingPaths.value, name, i), bad = hasPath(issuePaths.value, name, i);
      return <tr class={r.id === cur ? "sel" : undefined} onClick={() => pick(r.id)}>
        <td><button type="button" class="netpick" aria-pressed={r.id === cur}>{name || <i class="muted">new network</i>}</button>{i === 0 ? <> <span class="pill acc">main</span></> : null}</td>
        <td class="muted">{f.ports} · {f.vlan ? `VLAN ${f.vlan}` : "untagged"}</td>
        <td class="mono">{f.ipv4}</td>
        <td class="muted">{f.zone}</td>
        <td class="muted">{!f.dhcp ? "off" : ns ? `on · ${n(ns.leases)} client${ns.leases === 1 ? "" : "s"}` : "on"}</td>
        <td class="muted">{f.ipv6 ? "on" : "off"}</td>
        <td>{bad ? <i class="mk bad" title="The router refused a setting here" aria-label="has an error"></i>
          : pend ? <i class="mk" title="Unsaved changes" aria-label="unsaved changes"></i> : null}</td>
      </tr>;
    })}
  </table></div>;
}
function NetEditor({ r, i }: { r: Row<Network>; i: number }) {
  const f = r.f, p = `network.${f.name.trim()}`, main = i === 0;
  // A network on a port this router lacks (the same config on another machine, a NIC gone):
  // kept, but not in use; the boot log says so too.
  const st = status.value, missing = st && !(st.interfaces ?? []).some((x) => x.name === f.ports);
  // Reservation edits start from the row as it is now, not as drawn (two removals before a redraw).
  const now = (): Static[] => nets.rows.value.find((x) => x.id === r.id)?.f.statics ?? [];
  const statics = (sts: Static[]) => set(r, "statics", sts);
  const editStatic = (i: number, k: string, v: string) => statics(now().map((x, j) => j === i ? { ...x, [k]: v } : x));
  const field = (k: string, text: string, path: string, a: Record<string, any> = {}) => <label>{text}<In r={r} k={k} p={`${p}.${path}`} {...a} /></label>;
  const v4 = f.ipv4.split("/")[0].split(".").slice(0, 3).join(".");
  return <div class="card netedit" hidden={r.id !== shownId()} data-net={f.name.trim()}>
    <h3>Editing <b>{f.name.trim() || "a new network"}</b>{main ? <> <span class="pill acc">main</span></> : null}</h3>
    {main ? <p class="hint">The main network: the boot argument <code>lan=</code> applies to it, and it cannot be removed. A new address boots as a trial: open the page at the new address and confirm, or the router goes back.</p> : null}
    <h4 class="sech">General</h4>
    <div class="form">
      {field("name", "Name", "name", { placeholder: "guest", spellcheck: false })}
      <label>Port<Sel r={r} k="ports" p={`${p}.ports`} opts={lanPorts(f.ports)} title="The LAN port this network is on (tagged with its VLAN, or untagged)" />
        {missing ? <span class="warn">no {f.ports} on this router: not in use</span> : null}</label>
      {field("vlan", "VLAN (empty = untagged)", "vlan", { type: "number", min: 1, max: 4094, placeholder: "untagged" })}
      <label>Firewall zone<Sel r={r} k="zone" p={`${p}.zone`} opts={zoneNames()} /></label>
    </div>
    <h4 class="sech">Addresses</h4>
    <div class="form">
      {field("ipv4", "Router address / prefix", "ipv4", { placeholder: main ? "192.168.1.1/24" : "10.20.0.1/24" })}
      <label class="check"><Box r={r} k="ipv6" p={`${p}.ipv6`} />IPv6 on this network (while IPv6 for all networks is on, under the list)</label>
    </div>
    <h4 class="sech">DHCP server</h4>
    <label class="check"><Box r={r} k="dhcp" p={`${p}.dhcp.enabled`} />Hand out addresses on this network</label>
    <div class="form">
      {field("lo", "Pool, first address", "dhcp.range[0]", { placeholder: v4 ? `automatic (${v4}.100)` : "automatic" })}
      {field("hi", "Pool, last address", "dhcp.range[1]", { placeholder: v4 ? `automatic (${v4}.199)` : "automatic" })}
      {field("lease", "Lease time, hours", "dhcp.lease_secs", { type: "number", min: 0.02, step: "any", placeholder: "12" })}
      {field("domain", "DNS domain (empty = the DNS page's local domain)", "domain", { placeholder: cfgOrig?.dns?.domain ?? "home.arpa", spellcheck: false })}
    </div>
    <h4 class="sech">Reservations <span class="hint">always the same address for a device</span></h4>
    <div class="tw"><table class="netstatics">
      <tr><th>MAC</th><th>IP address</th><th>Name</th><th></th></tr>
      {f.statics.map((x: Static, j: number) => <tr>
        {([["mac", "52:54:00:12:34:56"], ["ip", v4 ? `${v4}.10` : "10.20.0.10"], ["hostname", "name (optional)"]] as const).map(([k, ph]) =>
          <td><input value={x[k]} placeholder={ph} data-skey={k} data-path={`${p}.dhcp.static[${j}].${k}`} spellcheck={false}
            onInput={(e) => editStatic(j, k, (e.currentTarget as HTMLInputElement).value)} /></td>)}
        {/* The row's only button: Clients' × presses it. */}
        <td><button type="button" class="plain" onClick={() => { statics(now().filter((_, m) => m !== j)); updatePending(); showLeases(); }}>Remove</button></td>
      </tr>)}
      {f.statics.length ? null : <tr><td colSpan={4} class="muted">None.</td></tr>}
    </table></div>
    <div class="row"><button type="button" class="plain" onClick={() => { statics([...now(), { mac: "", ip: "", hostname: "" }]); updatePending(); }}>Add reservation</button>
      {main ? null : <button type="button" class="plain dangertext" onClick={() => { nets.remove(r.id); pick(null); showLeases(); }}>Remove network</button>}</div>
  </div>;
}
const drawList = island(() => $("netlisthost"), () => <NetList />);
const drawEditors = island(() => $("nets"), () => <>{nets.rows.value.map((r, i) => <NetEditor key={r.id} r={r} i={i} />)}</>);
// The /48 the networks' unique local /64s come from ("fd12:3456:789a::/48"), from a network's
// address in the status (`<prefix>:<index>::1/64`); null without one.
export function ula48(addrs: (string | null | undefined)[]): string | null {
  for (const a of addrs) {
    const ip = (a ?? "").split("/")[0].toLowerCase();
    if (!/^f[cd]/.test(ip)) continue;
    const [head, tail] = ip.split("::");
    const h = head ? head.split(":") : [], t = tail !== undefined && tail ? tail.split(":") : [];
    const all = tail === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
    if (all.length !== 8) continue;
    const [a1, a2, a3] = all.slice(0, 3).map((x) => parseInt(x, 16).toString(16));
    return `${a1}:${a2}:${a3}::/48`;
  }
  return null;
}
// The /48 field shows the one in use when it is left empty.
function ulaHint() {
  const u = ula48((status.value?.networks ?? []).map((x) => x.ipv6));
  const f = document.querySelector<HTMLInputElement>('[data-path="ipv6.ula_prefix"]');
  if (f) f.placeholder = u ? `automatic: ${u}` : "automatic (from the WAN MAC)";
}
nets.draw = () => { drawList(); drawEditors(); ulaHint(); };
export function renderNets(list: Network[]) { nets.set(list); }
export function readNets(): Network[] { return nets.loaded ? nets.values() : null; }
// The port menus, port notes and lease counts follow the status by themselves; kept for callers.
export const refreshPortMenus = () => nets.draw();
export const renderNetStatus = () => nets.draw();
// A reservation for a device on network `net` (Clients' Reserve): that network is shown. False if
// there is no such network.
export function addNetStatic(net: string, s: StaticLease): boolean {
  const r = nets.rows.value.find((x) => x.f.name.trim() === net);
  if (!r) return false;
  nets.update(r.id, "statics", [...r.f.statics, { mac: s.mac ?? "", ip: s.ip ?? "", hostname: s.hostname ?? "" }]);
  pick(r.id);
  return true;
}
$("addnet").onclick = addNet;
function addNet() {
  const used = new Set([...(cfgOrig?.network ?? []).map((n) => n.vlan), ...(readNets() ?? []).map((n) => n.vlan)]);
  let vid = 20; while (used.has(vid)) vid += 10;
  nets.add({ name: "", vlan: vid, ipv4: `10.${vid}.0.1/24`, zone: zoneNames().includes("guest") ? "guest" : "lan" }, false);
  pick(nets.rows.value.at(-1).id);
  requestAnimationFrame(() => ($("nets").querySelector('.netedit:not([hidden]) [data-key="name"]') as HTMLInputElement)?.focus());
  updatePending();
}
// A renamed network: the mDNS rules' and blocklists' network menus follow.
$("nets").addEventListener("change", (ev) => {
  if ((ev.target as HTMLElement).dataset.key === "name") { renderMdns(readMdns()); renderMdnsProxy(readMdnsProxy()); renderBlocklists(readBlocklists()); }
});

// The networks as multiSelect items: "iot (VLAN 2)", and with peers the
// WireGuard peers.
export function netItems(peers = false): Item[] {
  return [...(readNets() ?? cfgOrig?.network ?? [{ name: "lan" }]).filter((n) => n.name)
    .map((n): Item => [n.name, `${n.name} (${n.vlan ? `VLAN ${n.vlan}` : "untagged"})`, n.name]),
    ...(peers ? [["wireguard", "WireGuard peers", "WireGuard peers"] as Item] : [])];
}
export function netNames() {
  return (readNets() ?? cfgOrig?.network ?? [{ name: "lan" }]).map((n) => n.name).filter((n) => n);
}
