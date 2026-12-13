// Firewall page: zones, rules, port forwards, redirects (Preact lists), the zone matrix.
import { Check, Choice, FormFoot, List, Move, OpenTable, Picks, Seg, Switch, Text, island, listText, openLast, openWith } from "../components/edittable";
import type { Form, Row } from "../components/edittable";
import { cfgOrig, updatePending } from "../config";
import { $, n } from "../lib/util";
import { openMdnsIssues, readMdns, readMdnsProxy, renderMdns, renderMdnsProxy } from "./mdns";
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
// The networks in a zone (the working copy's; lan for those without one).
const netsIn = (z: string) => (readNets() ?? cfgOrig?.network ?? []).filter((x) => (x.zone ?? "lan") === z).map((x) => x.name);
const zonePath = (r: Row<Zone>) => `zone.${r.f.name.trim()}`;
zones.draw = island(() => $("zones"), () =>
  <OpenTable list={zones} head={["Zone", "To the router", "May open connections to", "Networks"]} path={zonePath}
    empty="None defined: every network is in the built-in zone lan."
    summary={(r) => <>
      <td class="oname">{r.f.name.trim() || <i class="muted">new zone</i>}</td>
      <td class="nowrap"><span class={"act " + r.f.input}>{r.f.input}</span>
        {r.f.input !== "accept" && r.f.allow.length ? <span class="muted"> except {r.f.allow.join(", ")}</span> : null}</td>
      <td>{listText(r.f.forward_to, <span class="muted">nothing</span>)}</td>
      <td>{listText(netsIn(r.f.name.trim()), <span class="muted">none yet</span>)}</td>
    </>}
    form={(r) => <>
      <div class="form">
        <label>Name<Text k="name" placeholder="guest" spellcheck={false} /></label>
        <label>Still allowed to the router<Picks k="allow" items={SERVICES.map((s) => [s, s])} /></label>
        <label>May open connections to<Picks k="forward_to" items={["wan", ...zoneNames()].filter((z) => z !== r.f.name.trim()).map((z) => [z, z])} /></label>
      </div>
      <FormFoot what="zone" then={rezone}><span class="olabel">To the router</span><Seg k="input" opts={["accept", "drop", "reject"]} /></FormFoot>
    </>} />);
export function renderZones(list: Zone[]) { zones.set(list); }
export function readZones(): Zone[] {
  return zones.loaded ? zones.values() : cfgOrig?.zone ?? [];
}
// Zone names changed: the pages still built by hand rebuild their zone menus (the Preact lists
// follow the zones by themselves).
function rezone() {
  const ns = readNets();
  if (ns) { renderNets(ns); refreshPortMenus(); }
  renderMdns(readMdns());
  renderMdnsProxy(readMdnsProxy());
  updatePending();
}
$("addzone").onclick = () => {
  zones.add({ name: readZones().some((z) => z.name === "guest") ? "" : "guest", input: "drop", allow: ["dhcp", "dns"], forward_to: ["wan"] });
  openLast(zones, "zones", "name");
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
// A rule's match as a short sentence: what is not "any".
function Matches({ f }: { f: Form }) {
  const t = (k: string) => String(f[k] ?? "").trim();
  const parts = [f.proto !== "any" ? <b>{f.proto}</b> : null,
    t("src") ? <span>from <b class="mono">{t("src")}</b></span> : null,
    t("dst") ? <span>to <b class="mono">{t("dst")}</b></span> : null,
    t("dst_iid") ? <span>host <b class="mono">{t("dst_iid")}</b></span> : null,
    t("dst_port") ? <span>port <b>{t("dst_port")}</b></span> : null].filter((x) => x);
  return <span class="match">{parts.length ? parts : <span>everything</span>}</span>;
}
const rulePath = (r: Row<Rule>) => `firewall.rule.${r.f.name.trim()}`;
rules.draw = island(() => $("rules"), () => {
  const zs = ["wan", ...zoneNames()];
  return <OpenTable list={rules} head={["On", "Rule", "From → To", "Matches", "Action", "Hits", ""]} num={["Hits"]} path={rulePath}
    summary={(r) => <>
      <td><Switch k="enabled" title="Rule on" /></td>
      <td class="oname">{r.f.name.trim() || <i class="muted">new rule</i>}</td>
      <td class="nowrap">{r.f.from} <span class="muted">→</span> {r.f.to}</td>
      <td><Matches f={r.f} /></td>
      <td><span class={"act " + r.f.action}>{r.f.action}</span></td>
      <td class="num">{hits(status.value?.rules, r.f.name)}</td>
      <td class="nowrap"><Move d={-1} /><Move d={1} /></td>
    </>}
    form={() => <>
      <div class="form">
        <label>Name<Text k="name" placeholder="allow-printer" spellcheck={false} /></label>
        <label>From<Choice k="from" opts={["any", ...zs]} /></label>
        <label>To<Choice k="to" opts={["any", "router", ...zs]} /></label>
        <label>Protocol<Choice k="proto" opts={PROTOS} /></label>
        <label>Source address<Text k="src" placeholder="any" spellcheck={false} /></label>
        <label>Destination address<Text k="dst" placeholder="any" spellcheck={false} /></label>
        <label title="IPv6 only: the destination's interface identifier (low 64 bits, e.g. ::5054:ff:fe00:10), under any prefix: a pinhole that survives renumbering">IPv6 host ID<Text k="dst_iid" placeholder="any" spellcheck={false} /></label>
        <label>Port<Text k="dst_port" placeholder="any" /></label>
      </div>
      <FormFoot what="rule"><span class="olabel">Action</span><Seg k="action" opts={["accept", "reject", "drop"]} /></FormFoot>
    </>} />;
});
export function renderRules(list: Rule[]) { rules.set(list); }
export function readRules(): Rule[] {
  return rules.loaded ? rules.values() : cfgOrig?.firewall?.rule ?? [];
}
$("addrule").onclick = () => {
  rules.add({ name: "", from: zoneNames().includes("guest") ? "guest" : "lan", to: "router", proto: "tcp", dst_port: "80", action: "accept" });
  openLast(rules, "rules", "name");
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
const fwdPath = (r: Row<Forward>) => `firewall.forward.${r.f.name.trim()}`;
fwds.draw = island(() => $("fwds"), () =>
  <OpenTable list={fwds} head={["On", "Port forward", "WAN port", "To", "Only from", "Connections"]} num={["Connections"]} path={fwdPath}
    summary={(r) => <>
      <td><Switch k="enabled" title="Port forward on" /></td>
      <td class="oname">{r.f.name.trim() || <i class="muted">new port forward</i>}</td>
      <td class="nowrap">{r.f.proto} <b>{r.f.wan_port.trim() || "–"}</b></td>
      <td class="mono">{r.f.to.trim() || "–"}</td>
      <td class="muted">{r.f.src.trim() || "anyone"}</td>
      <td class="num">{hits(status.value?.forwards, r.f.name)}</td>
    </>}
    form={() => <>
      <div class="form">
        <label>Name<Text k="name" placeholder="nas-https" spellcheck={false} /></label>
        <label>Protocol<Choice k="proto" opts={["tcp", "udp", "tcp+udp"]} /></label>
        <label>WAN port<Text k="wan_port" placeholder="8443 or 8000-8010" /></label>
        <label>To (address:port)<Text k="to" placeholder="192.168.1.10:443" spellcheck={false} /></label>
        <label>Only from<Text k="src" placeholder="anyone" spellcheck={false} /></label>
        <label class="check" title="Devices inside reach it at the WAN address too">Hairpin<Check k="hairpin" /></label>
      </div>
      <FormFoot what="port forward" />
    </>} />);
export function renderFwds(list: Forward[]) { fwds.set(list); }
export function readFwds(): Forward[] {
  return fwds.loaded ? fwds.values() : cfgOrig?.firewall?.forward ?? [];
}
$("addfwd").onclick = () => {
  fwds.add({ name: "", wan_port: "", to: "" });
  openLast(fwds, "fwds", "name");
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
const redirPath = (r: Row<Redirect>) => `firewall.redirect.${r.f.name.trim()}`;
redirs.draw = island(() => $("redirs"), () =>
  <OpenTable list={redirs} head={["On", "Redirect", "From zone", "Port", "To", "Connections"]} num={["Connections"]} path={redirPath}
    summary={(r) => <>
      <td><Switch k="enabled" title="Redirect on" /></td>
      <td class="oname">{r.f.name.trim() || <i class="muted">new redirect</i>}</td>
      <td>{r.f.from}</td>
      <td class="nowrap">{r.f.proto} <b>{r.f.dst_port.trim() || "–"}</b></td>
      <td class="mono">{r.f.to.trim() || "–"}</td>
      <td class="num">{hits(status.value?.redirects, r.f.name)}</td>
    </>}
    form={() => <>
      <div class="form">
        <label>Name<Text k="name" placeholder="ntp" spellcheck={false} /></label>
        <label>From zone<Choice k="from" opts={["any", ...zoneNames()]} /></label>
        <label>Protocol<Choice k="proto" opts={["udp", "tcp", "tcp+udp"]} /></label>
        <label>Port<Text k="dst_port" placeholder="123" /></label>
        {/* "To": suggests router (the router's NTP server), else an address. */}
        <label>To<Text k="to" placeholder="router or 192.168.1.200" list="redirto" spellcheck={false} /></label>
      </div>
      <FormFoot what="redirect" />
    </>} />);
export function renderRedirs(list: Redirect[]) { redirs.set(list); }
export function readRedirs(): Redirect[] {
  return redirs.loaded ? redirs.values() : cfgOrig?.firewall?.redirect ?? [];
}
$("addredir").onclick = () => {
  const first = !readRedirs().length;
  redirs.add({ name: first ? "ntp" : "", from: "any", dst_port: "123", to: first ? "router" : "" });
  openLast(redirs, "redirs", "to");
  updatePending();
};

// The router refused a setting: its rule, forward or redirect opens.
export function openFirewallIssues(paths: string[]) {
  openWith(zones, zonePath, paths); openWith(rules, rulePath, paths); openWith(fwds, fwdPath, paths); openWith(redirs, redirPath, paths);
  openMdnsIssues(paths);
}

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
