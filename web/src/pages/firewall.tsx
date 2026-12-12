// Firewall page: zones, rules, port forwards, redirects (Preact lists), the zone matrix.
import { Check, Choice, EditTable, List, Move, Picks, Remove, Text, island } from "../components/edittable";
import type { Form } from "../components/edittable";
import { cfgOrig, updatePending } from "../config";
import { $, n } from "../lib/util";
import { readMdns, readMdnsProxy, renderMdns, renderMdnsProxy } from "./mdns";
import { SERVICES, readNets, refreshPortMenus, renderNets, zoneNames } from "./networks";
import { status } from "../status";
import type { Config, Forward, Redirect, Rule, Zone } from "../types/config";

// Optional text: trimmed, left out when empty.
const opt = (o: Form, k: string, v: string) => { v = String(v ?? "").trim(); if (v) o[k] = v; else delete o[k]; };
// A live counter from /api/status by name; "–" for entries not in effect yet.
const hits = (xs: { name: string; hits: number }[] | undefined, name: string) => {
  const x = (xs ?? []).find((r) => r.name === name.trim());
  return x ? n(x.hits) : "–";
};

// ---- Zones: the defined ones, editable; lan and wan are built in.
const zones = new List<Zone>(
  (z) => ({ name: z.name ?? "", input: z.input ?? "accept", allow: z.allow ?? [], forward_to: z.forward_to ?? ["wan"] }),
  (f, o) => {
    o.name = f.name.trim();
    o.input = f.input;
    if (f.allow.length) o.allow = f.allow; else delete o.allow;
    o.forward_to = f.forward_to;
    return o;
  });
zones.draw = island(() => $("zones"), () =>
  <EditTable list={zones} head={["Name", "To the router", "Still allowed", "May open connections to", ""]} path={(r) => `zone.${r.f.name.trim()}`}>
    {(r) => <>
      <td><Text k="name" size={10} placeholder="guest" /></td>
      <td><Choice k="input" opts={["accept", "drop", "reject"]} /></td>
      <td><Picks k="allow" items={SERVICES.map((s) => [s, s])} /></td>
      <td><Picks k="forward_to" items={["wan", ...zoneNames()].filter((z) => z !== r.f.name.trim()).map((z) => [z, z])} /></td>
      <td><Remove then={rezone} /></td>
    </>}
  </EditTable>);
export function renderZones(list: Zone[]) { zones.set(list); }
export function readZones(): Zone[] {
  return zones.loaded ? zones.values() : cfgOrig?.zone ?? [];
}
// Zone names changed: the pages still built by hand rebuild their zone menus (the Preact lists
// follow the zones by themselves).
function rezone() {
  const ns = readNets();
  if (ns) { renderNets([cfgOrig.network[0], ...ns]); refreshPortMenus(); }
  renderMdns(readMdns());
  renderMdnsProxy(readMdnsProxy());
  updatePending();
}
$("addzone").onclick = () => {
  zones.add({ name: readZones().some((z) => z.name === "guest") ? "" : "guest", input: "drop", allow: ["dhcp", "dns"], forward_to: ["wan"] });
  updatePending();
};
$("zones").addEventListener("change", (ev) => { if (ev.target.dataset.key === "name") rezone(); });

// ---- Rules: ordered; first match decides.
const PROTOS = ["any", "tcp", "udp", "tcp+udp", "icmp"];
const rules = new List<Rule>(
  (r) => ({ enabled: r.enabled !== false, name: r.name ?? "", from: r.from ?? "any", to: r.to ?? "any", proto: r.proto ?? "any",
    src: r.src ?? "", dst: r.dst ?? "", dst_iid: r.dst_iid ?? "", dst_port: r.dst_port ?? "", action: r.action ?? "accept" }),
  (f, o) => {
    o.name = f.name.trim();
    if (f.enabled) delete o.enabled; else o.enabled = false;
    for (const k of ["from", "to", "action"]) o[k] = f[k];
    if (f.proto === "any") delete o.proto; else o.proto = f.proto;
    for (const k of ["src", "dst", "dst_iid", "dst_port"]) opt(o, k, f[k]);
    return o;
  });
rules.draw = island(() => $("rules"), () => {
  const zs = ["wan", ...zoneNames()];
  return <EditTable list={rules} head={["On", "Name", "From", "To", "Protocol", "Source", "Destination", "IPv6 host ID", "Port", "Action", "Hits", ""]}
    path={(r) => `firewall.rule.${r.f.name.trim()}`}>
    {(r) => <>
      <td><Check k="enabled" /></td>
      <td><Text k="name" placeholder="allow-printer" size={10} /></td>
      <td><Choice k="from" opts={["any", ...zs]} /></td>
      <td><Choice k="to" opts={["any", "router", ...zs]} /></td>
      <td><Choice k="proto" opts={PROTOS} /></td>
      <td><Text k="src" placeholder="any" size={11} /></td>
      <td><Text k="dst" placeholder="any" size={11} /></td>
      <td><Text k="dst_iid" placeholder="any" size={10} title="IPv6 only: the destination's interface identifier (low 64 bits, e.g. ::5054:ff:fe00:10), under any prefix: a pinhole that survives renumbering" /></td>
      <td><Text k="dst_port" placeholder="any" size={6} /></td>
      <td><Choice k="action" opts={["accept", "drop", "reject"]} /></td>
      <td class="num">{hits(status.value?.rules, r.f.name)}</td>
      <td><Move d={-1} /><Move d={1} /><Remove text="✕" title="Remove" /></td>
    </>}
  </EditTable>;
});
export function renderRules(list: Rule[]) { rules.set(list); }
export function readRules(): Rule[] {
  return rules.loaded ? rules.values() : cfgOrig?.firewall?.rule ?? [];
}
// The last row's field `k`, focused (a row just added).
const focusLast = (table: string, k: string) => [...$(table).rows].at(-1).querySelector(`[data-key="${k}"]`).focus();
$("addrule").onclick = () => {
  rules.add({ name: "", from: zoneNames().includes("guest") ? "guest" : "lan", to: "router", proto: "tcp", dst_port: "80", action: "accept" });
  focusLast("rules", "name");
  updatePending();
};

// ---- Port forwards.
const fwds = new List<Forward>(
  (f) => ({ enabled: f.enabled !== false, name: f.name ?? "", proto: f.proto ?? "tcp", wan_port: f.wan_port ?? "", to: f.to ?? "",
    src: f.src ?? "", hairpin: f.hairpin !== false }),
  (f, o) => {
    o.name = f.name.trim();
    for (const k of ["enabled", "hairpin"]) { if (f[k]) delete o[k]; else o[k] = false; }
    if (f.proto === "tcp") delete o.proto; else o.proto = f.proto;
    o.wan_port = f.wan_port.trim();
    o.to = f.to.trim();
    opt(o, "src", f.src);
    return o;
  });
fwds.draw = island(() => $("fwds"), () =>
  <EditTable list={fwds} head={["On", "Name", "Protocol", "WAN port", "To", "Only from", "Hairpin", "Connections", ""]}
    path={(r) => `firewall.forward.${r.f.name.trim()}`}>
    {(r) => <>
      <td><Check k="enabled" /></td>
      <td><Text k="name" placeholder="nas-https" size={12} /></td>
      <td><Choice k="proto" opts={["tcp", "udp", "tcp+udp"]} /></td>
      <td><Text k="wan_port" placeholder="8443 or 8000-8010" size={12} /></td>
      <td><Text k="to" placeholder="192.168.1.10:443" size={18} /></td>
      <td><Text k="src" placeholder="anyone" size={14} /></td>
      <td><Check k="hairpin" /></td>
      <td class="num">{hits(status.value?.forwards, r.f.name)}</td>
      <td><Remove /></td>
    </>}
  </EditTable>);
export function renderFwds(list: Forward[]) { fwds.set(list); }
export function readFwds(): Forward[] {
  return fwds.loaded ? fwds.values() : cfgOrig?.firewall?.forward ?? [];
}
$("addfwd").onclick = () => {
  fwds.add({ name: "", wan_port: "", to: "" });
  focusLast("fwds", "name");
  updatePending();
};

// ---- Redirects: connections to outside servers, to a device inside.
const redirs = new List<Redirect>(
  (r) => ({ enabled: r.enabled !== false, name: r.name ?? "", from: r.from ?? "any", proto: r.proto ?? "udp", dst_port: r.dst_port ?? "", to: r.to ?? "" }),
  (f, o) => {
    o.name = f.name.trim();
    if (f.enabled) delete o.enabled; else o.enabled = false;
    o.from = f.from;
    if (f.proto === "udp") delete o.proto; else o.proto = f.proto;
    o.dst_port = f.dst_port.trim();
    o.to = f.to.trim();
    return o;
  });
redirs.draw = island(() => $("redirs"), () =>
  <EditTable list={redirs} head={["On", "Name", "From zone", "Protocol", "Port", "To", "Connections", ""]}
    path={(r) => `firewall.redirect.${r.f.name.trim()}`}>
    {(r) => <>
      <td><Check k="enabled" /></td>
      <td><Text k="name" placeholder="ntp" size={12} /></td>
      <td><Choice k="from" opts={["any", ...zoneNames()]} /></td>
      <td><Choice k="proto" opts={["udp", "tcp", "tcp+udp"]} /></td>
      <td><Text k="dst_port" placeholder="123" size={9} /></td>
      {/* "To": suggests router (the router's NTP server), else an address. */}
      <td><Text k="to" placeholder="router or 192.168.1.200" size={18} list="redirto" /></td>
      <td class="num">{hits(status.value?.redirects, r.f.name)}</td>
      <td><Remove /></td>
    </>}
  </EditTable>);
export function renderRedirs(list: Redirect[]) { redirs.set(list); }
export function readRedirs(): Redirect[] {
  return redirs.loaded ? redirs.values() : cfgOrig?.firewall?.redirect ?? [];
}
$("addredir").onclick = () => {
  const first = !readRedirs().length;
  redirs.add({ name: first ? "ntp" : "", from: "any", dst_port: "123", to: first ? "router" : "" });
  focusLast("redirs", "to");
  updatePending();
};

// Zone matrix of the working copy: who may open connections to whom.
function Matrix({ c }: { c: Config }) {
  const defs = c.zone ?? [];
  const zone = (n: string): Zone => n === "wan" ? { name: "wan", input: "drop", forward_to: [] }
    : defs.find((z) => z.name === n) ?? (n === "lan" ? { name: "lan", input: "accept", forward_to: ["wan"] } : null);
  const names = ["wan", ...zoneNames(defs)];
  const used = (n: string) => n === "wan" || (c.network ?? []).some((x) => (x.zone ?? "lan") === n);
  return <>
    <tr><th>From \ to</th>{names.map((n) => <th>{n}</th>)}<th>Router itself</th></tr>
    {names.map((from) => {
      const z: Partial<Zone> = zone(from) ?? { forward_to: [] };
      const inp = from === "wan" ? "replies to the router's own clients"
        : (z.input ?? "accept") === "accept" ? "everything" : (z.allow?.length ? "only " + z.allow.join(", ") : "nothing");
      const nets = (c.network ?? []).filter((x) => (x.zone ?? "lan") === from).map((x) => x.name);
      return <tr class={used(from) ? "" : "muted"}>
        <th>{from + (nets.length ? ` (${nets.join(", ")})` : from === "wan" ? "" : " (no network)")}</th>
        {names.map((to) => {
          if (from === to) return <td class="muted">{from === "wan" ? "–" : "same zone"}</td>;
          const ok = (z.forward_to ?? ["wan"]).includes(to);
          return <td><span class={"pill " + (ok ? "ok" : "bad")}>{ok ? "allow" : "drop"}</span>{to === "wan" && ok ? " NAT" : ""}</td>;
        })}
        <td>{inp}</td>
      </tr>;
    })}
  </>;
}
export function renderMatrix(c: Config) { island(() => $("zmatrix"), () => <Matrix c={c} />)(); }
