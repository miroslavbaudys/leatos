// Interfaces (NIC settings per port) and Networks (VLANs) pages; the networks
// as multiSelect items.
import type { Item } from "../components/multiselect";
import type { Status } from "../types/status";
import type { Network } from "../types/config";
import { cfgOrig, getp, updatePending } from "../config";
import { $, el } from "../lib/util";
import { showLeases } from "./clients";
import { readBlocklists, renderBlocklists } from "./dns";
import { readZones } from "./firewall";
import { readMdns, readMdnsProxy, renderMdns, renderMdnsProxy } from "./mdns";
import { st } from "../status";

// ---- Network cards: a row per port name the router knows (/api/status
// port_names), present or not, so a stored value can always be changed;
// each says what the port's NIC does with it and what is in effect.
let nicKey = "";
export function renderNicPorts(st: Status) {
  const ifs = st.interfaces ?? [];
  const names = [...new Set([...(st.port_names ?? []), ...ifs.map((i) => i.name)])];
  const byName = Object.fromEntries(ifs.map((i) => [i.name, i]));
  const key = names.map((n) => { const i = byName[n]; return i ? `${n}/${i.model}/${i.mac}/${i.rx_moderation_us == null}/${i.tx_moderation_us == null}` : n; }).join(",");
  if (key !== nicKey) {
    nicKey = key;
    const field = (name, dir) => {
      const path = `port.${name}.${dir}_moderation_us`;
      const inp = el("input", { type: "number", min: "0", max: "8191", placeholder: "0", style: "width:7em" });
      inp.dataset.path = path;
      inp.setAttribute("data-opt", "");
      const v = cfgOrig ? getp(cfgOrig, path) : undefined;
      inp.value = v ?? "";
      inp.setAttribute("aria-label", `${name} ${dir.toUpperCase()} interrupt moderation, µs`);
      return el("td", {}, [inp, el("div", { className: "muted", dataset: { nicEffect: `${name}/${dir}` } })]);
    };
    // Ports by MAC: pin the port's name to a NIC (empty = PCI order).
    const pin = (name) => {
      const path = `port.${name}.mac`;
      const inp = el("input", { type: "text", placeholder: byName[name]?.mac ?? "aa:bb:cc:dd:ee:ff", style: "width:11em", spellcheck: false });
      inp.dataset.path = path;
      inp.setAttribute("data-opt", "");
      inp.value = (cfgOrig ? getp(cfgOrig, path) : undefined) ?? "";
      inp.setAttribute("aria-label", `${name}: pin to the NIC with this MAC`);
      const btn = el("button", { type: "button", textContent: "Pin", title: "Pin this port to the NIC it is on now", disabled: !byName[name] });
      btn.addEventListener("click", () => { inp.value = byName[name]?.mac ?? ""; inp.dispatchEvent(new Event("change", { bubbles: true })); });
      return el("td", { style: "white-space:nowrap" }, [inp, " ", btn, el("div", { className: "muted", style: "white-space:normal;max-width:17em", dataset: { nicPin: name } })]);
    };
    $("nicports").replaceChildren(
      el("tr", {}, ["Port", "NIC", "Pinned to MAC", "RX interrupt moderation, µs", "TX-completion interrupt moderation, µs"].map((h) => el("th", { textContent: h }))),
      ...names.map((n) => el("tr", {}, [
        el("td", { style: "white-space:nowrap" }, [el("b", { textContent: n })]),
        el("td", { className: byName[n] ? "" : "muted" }, byName[n] ? [byName[n].model, el("div", { className: "muted", style: "white-space:nowrap", textContent: byName[n].mac })] : ["none on this port now"]),
        pin(n),
        field(n, "rx"),
        field(n, "tx"),
      ])));
  }
  for (const n of names) {
    const i = byName[n];
    const pinned = cfgOrig ? getp(cfgOrig, `port.${n}.mac`) : undefined;
    const ps = document.querySelector(`[data-nic-pin="${n}"]`);
    if (ps) ps.textContent = !pinned ? "PCI order"
      : i?.mac === pinned ? "on its NIC"
      : `no NIC has this MAC: ${n} took the next NIC in PCI order (pins apply at boot)`;
    for (const dir of ["rx", "tx"]) {
      const s = document.querySelector(`[data-nic-effect="${n}/${dir}"]`);
      if (!s) continue;
      const us = i?.[`${dir}_moderation_us`];
      s.textContent = !i ? "applies when a NIC appears"
        : us == null ? (dir === "rx" ? "not on this NIC: ignored" : "no own TX interrupt here: ignored")
        : `in effect: ${us ? us + " µs" : "off"}`;
    }
  }
}
// ---- Networks (docs/config-v2.md): the extra networks, one row each. The
// first network is the LAN page's. Row inputs carry data-key (not read
// generically) and a data-path for validation highlights.
export const SERVICES = ["dhcp", "dns", "ntp", "ping", "mgmt", "mdns"];
let netOrig = [];   // per row: the network as loaded (fields the page does not edit)
export function zoneNames(zones = readZones()) {
  const v = ["lan", ...zones.map((z) => z.name).filter((n) => n && n !== "lan")];
  return v;
}
// The LAN ports a network may use: those this router has (status), plus
// any a network names (the same config boots on machines with fewer).
function lanPorts(extra?) {
  const v = (st?.interfaces ?? []).map((i) => i.name).filter((n) => n.startsWith("lan"));
  if (!v.length) v.push("lan0");
  if (extra && !v.includes(extra)) v.push(extra);
  return v;
}
// The networks' port menus are built with the config, which may arrive
// before the first /api/status: then they hold only lan0 and their own
// port. Refill them in place when the LAN ports change, keeping each
// choice (also an unsaved one).
let portMenuKey = "";
export function refreshPortMenus() {
  const key = lanPorts().join(",");
  if (key !== portMenuKey) {
    portMenuKey = key;
    for (const sel of document.querySelectorAll<HTMLSelectElement>('#nets select[data-key="ports"]')) {
      const cur = sel.value;
      sel.replaceChildren(...lanPorts(cur).map((p) => el("option", { value: p, textContent: p })));
      sel.value = cur;
    }
  }
  // A network on a port this router lacks (the same config on another
  // machine, a NIC gone): kept, but not in use; the boot log says so too.
  const present = new Set((st?.interfaces ?? []).map((i) => i.name));
  for (const sel of document.querySelectorAll<HTMLSelectElement>('#nets select[data-key="ports"]')) {
    const note = sel.parentElement?.querySelector("[data-port-note]");
    if (note) note.textContent = st && !present.has(sel.value) ? `no ${sel.value} on this router: not in use` : "";
  }
}
export function renderNets(list: Network[]) {
  const t = $("nets");
  t.replaceChildren(el("tr", {}, ["Name", "Port", "VLAN", "Router address / prefix", "Zone", "DHCP", "IPv6", "Clients", ""].map((h) => el("th", { textContent: h }))));
  const first = list[0];
  if (first) {
    t.append(el("tr", {}, [el("td", { textContent: first.name }), el("td", { textContent: (first.ports ?? ["lan0"]).join(", ") }), el("td", { textContent: first.vlan ? first.vlan : "untagged" }),
      el("td", { textContent: first.ipv4 }), el("td", { textContent: first.zone ?? "lan" }), el("td", { textContent: first.dhcp?.enabled === false ? "off" : "on" }),
      el("td", { textContent: first.ipv6 === false ? "off" : "on" }), el("td", { className: "num", dataset: { leases: first.name } }), el("td", {}, [el("a", { href: "#/lan", textContent: "Edit" })])]));
  }
  netOrig = list.slice(1).map((n) => structuredClone(n));
  list.slice(1).forEach((n, i) => netRow(n, i));
  renderNetStatus();
}
function netRow(n: any = {}, i = netOrig.length) {
  const tr = el("tr", { dataset: { orig: String(i) } });
  const inp = (key, props) => el("td", {}, [el("input", { value: n[key] ?? "", ...props, dataset: { key } })]);
  const zone = el("select", { dataset: { key: "zone" } });
  for (const z of zoneNames()) zone.append(el("option", { value: z, textContent: z }));
  if (n.zone && !zoneNames().includes(n.zone)) zone.append(el("option", { value: n.zone, textContent: n.zone }));
  zone.value = n.zone ?? "lan";
  // Routed ports: a network is on one LAN port (untagged or tagged there).
  const cur = (n.ports ?? ["lan0"])[0];
  const port = el("select", { dataset: { key: "ports" }, title: "The LAN port this network is on (tagged with its VLAN, or untagged)" });
  for (const p of lanPorts(cur)) port.append(el("option", { value: p, textContent: p }));
  port.value = cur;
  portMenuKey = "";
  const dhcp = el("input", { type: "checkbox", checked: n.dhcp?.enabled !== false, dataset: { key: "dhcp" } });
  const ipv6 = el("input", { type: "checkbox", checked: n.ipv6 !== false, dataset: { key: "ipv6" },
    title: "IPv6 on this network (its unique local and global /64s, router advertisements) while IPv6 is on under System; off = IPv4 only" });
  const detail = netDetail(n);
  const more = el("button", { type: "button", className: "plain", textContent: "DHCP…", title: "Pool, lease time, reservations, DNS domain",
    onclick: () => { detail.hidden = !detail.hidden; } });
  const rm = el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); detail.remove(); netPaths(); updatePending(); showLeases(); } });
  tr.append(inp("name", { placeholder: "guest", size: 10 }), el("td", {}, [port, el("div", { className: "warn", dataset: { portNote: "" } })]), inp("vlan", { type: "number", min: 1, max: 4094, placeholder: "20", size: 5 }),
    inp("ipv4", { placeholder: "10.20.0.1/24", size: 15 }), el("td", {}, [zone]), el("td", {}, [dhcp]), el("td", {}, [ipv6]),
    el("td", { className: "num", dataset: { leases: n.name ?? "" } }), el("td", {}, [more, rm]));
  $("nets").append(tr, detail);
  netPaths();
}
// A network's DHCP settings: pool, lease time, reservations (a row under
// the network's row, hidden until "DHCP…").
function netDetail(n) {
  const d = n.dhcp ?? {};
  const field = (dkey, label, v, props = {}) => el("label", {}, [label, el("input", { value: v ?? "", ...props, dataset: { dkey } })]);
  const statics = el("table", { className: "netstatics" });
  const head = el("tr", {}, ["MAC", "IP address", "Name", ""].map((h) => el("th", { textContent: h })));
  statics.append(head);
  const box = el("td", { colSpan: 9 }, [
    el("div", { className: "form" }, [
      field("lo", "Pool, first address (empty = automatic)", d.range?.[0], { placeholder: "automatic" }),
      field("hi", "Pool, last address", d.range?.[1], { placeholder: "automatic" }),
      field("lease", "Lease time, hours", d.lease_secs === undefined ? "" : +(d.lease_secs / 3600).toFixed(4), { type: "number", min: 0.02, step: "any", placeholder: "12" }),
      field("domain", "DNS domain (empty = the LAN page's)", n.domain, { placeholder: cfgOrig?.dns?.domain ?? "home.arpa" })]),
    el("div", { className: "hint", textContent: "Reservations: always the same address for a device." }), statics,
    el("div", { className: "row" }, [el("button", { type: "button", className: "plain", textContent: "Add reservation",
      onclick: () => { netStaticRow(statics, {}); netPaths(); updatePending(); } })])]);
  const tr = el("tr", { className: "netdetail", hidden: true }, [box]);
  (d.static ?? []).forEach((x) => netStaticRow(statics, x));
  return tr;
}
export function netStaticRow(table, s) {
  const tr = el("tr");
  for (const [k, ph] of [["mac", "52:54:00:12:34:56"], ["ip", "10.20.0.10"], ["hostname", "name (optional)"]]) {
    tr.append(el("td", {}, [el("input", { value: s[k] ?? "", placeholder: ph, dataset: { skey: k } })]));
  }
  tr.append(el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); netPaths(); updatePending(); showLeases(); } })]));
  table.append(tr);
}
export const netMainRows = () => [...$("nets").rows].slice(2).filter((tr) => tr.dataset.orig !== undefined);
export function netPaths() {
  for (const tr of netMainRows()) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `network.${name}.${e.dataset.key === "dhcp" ? "dhcp.enabled" : e.dataset.key}`;
    const det = tr.nextElementSibling;
    if (!det?.classList.contains("netdetail")) continue;
    const dp = { lo: "dhcp.range[0]", hi: "dhcp.range[1]", lease: "dhcp.lease_secs", domain: "domain" };
    for (const e of det.querySelectorAll("[data-dkey]")) e.dataset.path = `network.${name}.${dp[e.dataset.dkey]}`;
    [...det.querySelectorAll(".netstatics tr")].slice(1).forEach((r, i) =>
      r.querySelectorAll("[data-skey]").forEach((e) => { e.dataset.path = `network.${name}.dhcp.static[${i}].${e.dataset.skey}`; }));
  }
}
export function readNets(): Network[] {
  if (!$("nets").rows.length) return null;
  return netMainRows().map((tr) => {
    const o = structuredClone(netOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    const vlan = v("vlan").value.trim();
    if (vlan === "" || Number(vlan) === 0) delete o.vlan; else o.vlan = Number(vlan);
    o.ipv4 = v("ipv4").value.trim();
    o.zone = v("zone").value;
    // lan0 is the default: left out unless the network named it.
    const port = v("ports").value;
    if (port === "lan0" && !(o.ports ?? []).length) delete o.ports; else o.ports = [port];
    o.dhcp = { ...(o.dhcp ?? {}) };
    if (v("dhcp").checked) delete o.dhcp.enabled; else o.dhcp.enabled = false;
    if (v("ipv6").checked) delete o.ipv6; else o.ipv6 = false;
    const det = tr.nextElementSibling;
    if (det?.classList.contains("netdetail")) {
      const dv = (k) => det.querySelector(`[data-dkey="${k}"]`).value.trim();
      if (dv("lo") || dv("hi")) o.dhcp.range = [dv("lo"), dv("hi")]; else delete o.dhcp.range;
      if (dv("lease")) o.dhcp.lease_secs = Math.round(Number(dv("lease")) * 3600);
      if (dv("domain")) o.domain = dv("domain"); else delete o.domain;
      const sts = [...det.querySelectorAll(".netstatics tr")].slice(1).map((r) => {
        const x = {};
        r.querySelectorAll("[data-skey]").forEach((e) => { if (e.value.trim()) x[e.dataset.skey] = e.value.trim(); });
        return x;
      }).filter((x) => Object.keys(x).length);
      if (sts.length) o.dhcp.static = sts; else delete o.dhcp.static;
    }
    if (!Object.keys(o.dhcp).length) delete o.dhcp;
    return o;
  });
}
export function renderNetStatus() {
  const by = Object.fromEntries((st?.networks ?? []).map((n) => [n.name, n]));
  for (const td of document.querySelectorAll<HTMLElement>("#nets [data-leases]")) {
    const n = by[td.dataset.leases];
    td.textContent = !n ? "–" : n.dhcp ? String(n.leases) : "no DHCP";
  }
}
$("addnet").onclick = () => {
  const used = new Set([...(cfgOrig?.network ?? []).map((n) => n.vlan), ...(readNets() ?? []).map((n) => n.vlan)]);
  let vid = 20; while (used.has(vid)) vid += 10;
  netRow({ name: "", vlan: vid, ipv4: `10.${vid}.0.1/24`, zone: zoneNames().includes("guest") ? "guest" : "lan" });
  $("nets").rows[$("nets").rows.length - 1].querySelector('[data-key="name"]').focus();
  updatePending();
};
$("nets").addEventListener("input", netPaths);
$("nets").addEventListener("change", (ev) => {
  if (ev.target.dataset.key === "name") { renderMdns(readMdns()); renderMdnsProxy(readMdnsProxy()); renderBlocklists(readBlocklists()); }
  if (ev.target.dataset.key === "ports") refreshPortMenus();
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
