// Interfaces (NIC settings per port) and Networks (VLANs) pages, in Preact; the networks as
// multiSelect items.
import { render } from "preact";
import { List, Rows, island } from "../components/edittable";
import type { Row } from "../components/edittable";
import type { Item } from "../components/multiselect";
import type { Status } from "../types/status";
import type { Network, StaticLease } from "../types/config";
import { cfgOrig, getp, updatePending } from "../config";
import { $ } from "../lib/util";
import { showLeases } from "./clients";
import { readBlocklists, renderBlocklists } from "./dns";
import { readZones } from "./firewall";
import { readMdns, readMdnsProxy, renderMdns, renderMdnsProxy } from "./mdns";
import { status } from "../status";

// ---- Network cards: a row per port name the router knows (/api/status port_names), present or
// not, so a stored value can always be changed; each says what the port's NIC does with it and
// what is in effect. The inputs are read generically by their data-path (no data-key): drawn
// with their saved value once (defaultValue), then left to the form.
function NicPorts({ st }: { st: Status }) {
  const ifs = st.interfaces ?? [];
  const names = [...new Set([...(st.port_names ?? []), ...ifs.map((i) => i.name)])];
  const byName = Object.fromEntries(ifs.map((i) => [i.name, i]));
  const saved = (path: string) => (cfgOrig ? getp(cfgOrig, path) : undefined) ?? "";
  const field = (name: string, dir: "rx" | "tx") => {
    const i = byName[name], us = i?.[`${dir}_moderation_us`];
    return <td>
      <input type="number" min="0" max="8191" placeholder="0" style={{ width: "7em" }} data-path={`port.${name}.${dir}_moderation_us`} data-opt=""
        defaultValue={saved(`port.${name}.${dir}_moderation_us`)} aria-label={`${name} ${dir.toUpperCase()} interrupt moderation, µs`} />
      <div class="muted">{!i ? "applies when a NIC appears"
        : us == null ? (dir === "rx" ? "not on this NIC: ignored" : "no own TX interrupt here: ignored")
        : `in effect: ${us ? us + " µs" : "off"}`}</div>
    </td>;
  };
  // Ports by MAC: pin the port's name to a NIC (empty = PCI order).
  const pin = (name: string) => {
    const i = byName[name], pinned = saved(`port.${name}.mac`);
    const take = (e: MouseEvent) => {
      const inp = (e.currentTarget as HTMLElement).parentElement.querySelector("input");
      inp.value = i?.mac ?? "";
      inp.dispatchEvent(new Event("change", { bubbles: true }));
    };
    return <td style={{ whiteSpace: "nowrap" }}>
      <input type="text" placeholder={i?.mac ?? "aa:bb:cc:dd:ee:ff"} style={{ width: "11em" }} spellcheck={false} data-path={`port.${name}.mac`} data-opt=""
        defaultValue={saved(`port.${name}.mac`)} aria-label={`${name}: pin to the NIC with this MAC`} />
      {" "}<button type="button" title="Pin this port to the NIC it is on now" disabled={!i} onClick={take}>Pin</button>
      <div class="muted" style={{ whiteSpace: "normal", maxWidth: "17em" }}>{!pinned ? "PCI order" : i?.mac === pinned ? "on its NIC"
        : `no NIC has this MAC: ${name} took the next NIC in PCI order (pins apply at boot)`}</div>
    </td>;
  };
  return <>
    <tr>{["Port", "NIC", "Pinned to MAC", "RX interrupt moderation, µs", "TX-completion interrupt moderation, µs"].map((h) => <th>{h}</th>)}</tr>
    {names.map((n) => <tr key={n}>
      <td style={{ whiteSpace: "nowrap" }}><b>{n}</b></td>
      {byName[n] ? <td>{byName[n].model}<div class="muted" style={{ whiteSpace: "nowrap" }}>{byName[n].mac}</div></td> : <td class="muted">none on this port now</td>}
      {pin(n)}{field(n, "rx")}{field(n, "tx")}
    </tr>)}
  </>;
}
// The first time: out with index.html's "Waiting…" row (inside the parser's own <tbody>, which
// Preact would keep).
let nicDrawn = false;
export function renderNicPorts(st: Status) {
  if (!nicDrawn) { $("nicports").replaceChildren(); nicDrawn = true; }
  render(<NicPorts st={st} />, $("nicports"));
}

// ---- Networks (docs/config-v2.md): the extra networks, a row each and a DHCP panel under it
// ("DHCP…": pool, lease time, domain, reservations). The first network is the LAN page's, shown
// here read-only. Fields carry data-key (or data-skey: reservations, which Clients finds) and
// their config path.
export const SERVICES = ["dhcp", "dns", "ntp", "ping", "mgmt", "mdns"];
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
      statics: (d.static ?? []).map((x): Static => ({ mac: x.mac ?? "", ip: x.ip ?? "", hostname: x.hostname ?? "" })), open: false };
  },
  (f, o) => {
    o.name = f.name.trim();
    const vlan = f.vlan.trim();
    if (vlan === "" || Number(vlan) === 0) delete o.vlan; else o.vlan = Number(vlan);
    o.ipv4 = f.ipv4.trim();
    o.zone = f.zone;
    // lan0 is the default: left out unless the network named it.
    if (f.ports === "lan0" && !(o.ports ?? []).length) delete o.ports; else o.ports = [f.ports];
    o.dhcp = { ...(o.dhcp ?? {}) };
    if (f.dhcp) delete o.dhcp.enabled; else o.dhcp.enabled = false;
    if (f.ipv6) delete o.ipv6; else o.ipv6 = false;
    const lo = f.lo.trim(), hi = f.hi.trim(), lease = f.lease.trim(), domain = f.domain.trim();
    if (lo || hi) o.dhcp.range = [lo, hi]; else delete o.dhcp.range;
    if (lease) o.dhcp.lease_secs = Math.round(Number(lease) * 3600);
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
let first: Network | null = null;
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
function leasesOf(name: string) {
  const n = (status.value?.networks ?? []).find((x) => x.name === name.trim());
  return !n ? "–" : n.dhcp ? String(n.leases) : "no DHCP";
}
function NetRows(r: Row<Network>) {
  const f = r.f, p = `network.${f.name.trim()}`;
  // A network on a port this router lacks (the same config on another machine, a NIC gone):
  // kept, but not in use; the boot log says so too.
  const st = status.value, missing = st && !(st.interfaces ?? []).some((i) => i.name === f.ports);
  // Reservation edits start from the row as it is now, not as drawn (two removals before a redraw).
  const now = (): Static[] => nets.rows.value.find((x) => x.id === r.id)?.f.statics ?? [];
  const statics = (sts: Static[]) => set(r, "statics", sts);
  const editStatic = (i: number, k: string, v: string) => statics(now().map((x, j) => j === i ? { ...x, [k]: v } : x));
  const label = (k: string, text: string, path: string, a: Record<string, any> = {}) => <label>{text}<In r={r} k={k} p={`${p}.${path}`} {...a} /></label>;
  return <>
    <tr>
      <td><In r={r} k="name" p={`${p}.name`} placeholder="guest" size={10} /></td>
      <td><Sel r={r} k="ports" p={`${p}.ports`} opts={lanPorts(f.ports)} title="The LAN port this network is on (tagged with its VLAN, or untagged)" />
        <div class="warn">{missing ? `no ${f.ports} on this router: not in use` : ""}</div></td>
      <td><In r={r} k="vlan" p={`${p}.vlan`} type="number" min={1} max={4094} placeholder="20" size={5} /></td>
      <td><In r={r} k="ipv4" p={`${p}.ipv4`} placeholder="10.20.0.1/24" size={15} /></td>
      <td><Sel r={r} k="zone" p={`${p}.zone`} opts={zoneNames()} /></td>
      <td><Box r={r} k="dhcp" p={`${p}.dhcp.enabled`} /></td>
      <td><Box r={r} k="ipv6" p={`${p}.ipv6`} title="IPv6 on this network (its unique local and global /64s, router advertisements) while IPv6 is on under System; off = IPv4 only" /></td>
      <td class="num">{leasesOf(f.name)}</td>
      <td style={{ whiteSpace: "nowrap" }}>
        <button type="button" class="plain" title="Pool, lease time, reservations, DNS domain" onClick={() => set(r, "open", !f.open)}>DHCP…</button>{" "}
        <button type="button" class="plain" onClick={() => { nets.remove(r.id); showLeases(); }}>Remove</button>
      </td>
    </tr>
    <tr class="netdetail" hidden={!f.open} data-net={f.name.trim()}><td colSpan={9}>
      <div class="form">
        {label("lo", "Pool, first address (empty = automatic)", "dhcp.range[0]", { placeholder: "automatic" })}
        {label("hi", "Pool, last address", "dhcp.range[1]", { placeholder: "automatic" })}
        {label("lease", "Lease time, hours", "dhcp.lease_secs", { type: "number", min: 0.02, step: "any", placeholder: "12" })}
        {label("domain", "DNS domain (empty = the LAN page's)", "domain", { placeholder: cfgOrig?.dns?.domain ?? "home.arpa" })}
      </div>
      <div class="hint">Reservations: always the same address for a device.</div>
      <table class="netstatics">
        <tr><th>MAC</th><th>IP address</th><th>Name</th><th></th></tr>
        {f.statics.map((x: Static, i: number) => <tr>
          {([["mac", "52:54:00:12:34:56"], ["ip", "10.20.0.10"], ["hostname", "name (optional)"]] as const).map(([k, ph]) =>
            <td><input value={x[k]} placeholder={ph} data-skey={k} data-path={`${p}.dhcp.static[${i}].${k}`}
              onInput={(e) => editStatic(i, k, (e.currentTarget as HTMLInputElement).value)} /></td>)}
          {/* The row's only button: Clients' × presses it. */}
          <td><button type="button" class="plain" onClick={() => { statics(now().filter((_, j) => j !== i)); updatePending(); showLeases(); }}>Remove</button></td>
        </tr>)}
      </table>
      <div class="row"><button type="button" class="plain" onClick={() => { statics([...now(), { mac: "", ip: "", hostname: "" }]); updatePending(); }}>Add reservation</button></div>
    </td></tr>
  </>;
}
nets.draw = island(() => $("nets"), () => <>
  <tr>{["Name", "Port", "VLAN", "Router address / prefix", "Zone", "DHCP", "IPv6", "Clients", ""].map((h) => <th>{h}</th>)}</tr>
  {first ? <tr>
    <td>{first.name}</td><td>{(first.ports ?? ["lan0"]).join(", ")}</td><td>{first.vlan ? first.vlan : "untagged"}</td>
    <td>{first.ipv4}</td><td>{first.zone ?? "lan"}</td><td>{first.dhcp?.enabled === false ? "off" : "on"}</td>
    <td>{first.ipv6 === false ? "off" : "on"}</td><td class="num">{leasesOf(first.name)}</td><td><a href="#/lan">Edit</a></td>
  </tr> : null}
  <Rows list={nets} path={(r) => `network.${r.f.name.trim()}`}>{(r) => NetRows(r)}</Rows>
</>);
export function renderNets(list: Network[]) {
  first = list[0] ?? null;
  nets.set(list.slice(1));
}
export function readNets(): Network[] { return nets.loaded ? nets.values() : null; }
// The port menus, port notes and lease counts follow the status by themselves; kept for callers.
export const refreshPortMenus = () => nets.draw();
export const renderNetStatus = () => nets.draw();
// A reservation for a device on network `net` (Clients' Reserve): its DHCP panel opens. False if
// no such network is here (the first network's are on the LAN page).
export function addNetStatic(net: string, s: StaticLease): boolean {
  const r = nets.rows.value.find((x) => x.f.name.trim() === net);
  if (!r) return false;
  nets.update(r.id, "statics", [...r.f.statics, { mac: s.mac ?? "", ip: s.ip ?? "", hostname: s.hostname ?? "" }]);
  const now = nets.rows.value.find((x) => x.id === r.id);
  if (!now.f.open) nets.update(r.id, "open", true);
  return true;
}
$("addnet").onclick = () => {
  const used = new Set([...(cfgOrig?.network ?? []).map((n) => n.vlan), ...(readNets() ?? []).map((n) => n.vlan)]);
  let vid = 20; while (used.has(vid)) vid += 10;
  nets.add({ name: "", vlan: vid, ipv4: `10.${vid}.0.1/24`, zone: zoneNames().includes("guest") ? "guest" : "lan" }, false);
  [...$("nets").querySelectorAll('[data-key="name"]')].at(-1)?.focus();
  updatePending();
};
// A renamed network: the mDNS rules' and blocklists' network menus follow.
$("nets").addEventListener("change", (ev) => {
  if ((ev.target as HTMLElement).dataset.key === "name") { renderMdns(readMdns()); renderMdnsProxy(readMdnsProxy()); renderBlocklists(readBlocklists()); }
});

// The networks as multiSelect items: "iot (VLAN 2)", and with peers the
// WireGuard peers.
export function netItems(peers = false): Item[] {
  const rest = readNets() ?? (cfgOrig?.network ?? []).slice(1);
  const first = cfgOrig?.network?.[0];
  return [...[{ name: first?.name ?? "lan", vlan: first?.vlan }, ...rest].filter((n) => n.name)
    .map((n): Item => [n.name, `${n.name} (${n.vlan ? `VLAN ${n.vlan}` : "untagged"})`, n.name]),
    ...(peers ? [["wireguard", "WireGuard peers", "WireGuard peers"] as Item] : [])];
}
export function netNames() {
  const rest = readNets() ?? (cfgOrig?.network ?? []).slice(1);
  return [cfgOrig?.network?.[0]?.name ?? "lan", ...rest.map((n) => n.name)].filter((n) => n);
}
