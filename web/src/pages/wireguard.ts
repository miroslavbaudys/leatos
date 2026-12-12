// WireGuard page: server, peers as cards, a new peer's keys and config.
import { ask } from "../components/dialogs";
import { multiSelect } from "../components/multiselect";
import { cfgOrig, updatePending } from "../config";
import { qrSvg } from "../lib/qr";
import { $, bytes, el, esc, n, rows } from "../lib/util";
import { wgKeyPair } from "../lib/x25519";
import { readBlocklists, renderBlocklists } from "./dns";
import { readMdnsProxy, renderMdnsProxy } from "./mdns";
import { netItems, zoneNames } from "./networks";
import { st } from "../status";
import type { WgPeer, Wireguard } from "../types/config";

// ================= WireGuard (docs/wireguard.md §7) =================
let wgOrig = null;   // [wireguard] as loaded (secrets left out by the router)
let wgPeerOrig = []; // per row: the peer as loaded
function wgZoneMenu(cur) {
  const zs = zoneNames();
  if (cur && !zs.includes(cur)) zs.push(cur);
  $("wgzone").replaceChildren(...zs.map((z) => el("option", { value: z, textContent: z })));
  $("wgzone").value = cur ?? "lan";
}
$("wgzone").addEventListener("focus", () => wgZoneMenu($("wgzone").value));
function wgVisibility() { $("wgfields").hidden = $("wgpeerform").hidden = !$("wgon").checked; }
export function renderWg(w: Wireguard) {
  wgOrig = w ? structuredClone(w) : null;
  $("wgon").checked = !!w;
  $("wgport").value = w?.listen_port ?? "";
  $("wgaddr").value = w?.address ?? "";
  $("wgaddr6").value = w?.address6 ?? "";
  $("wgmtu").value = w?.mtu ?? "";
  $("wgnewkey").checked = false;
  wgZoneMenu(w?.zone ?? "lan");
  wgVisibility();
  renderWgPeers(w?.peer ?? []);
}
$("wgon").addEventListener("change", () => {
  if ($("wgon").checked && !$("wgaddr").value) { $("wgport").value = 51820; $("wgaddr").value = "10.99.0.1/24"; }
  wgVisibility(); renderMdnsProxy(readMdnsProxy()); renderBlocklists(readBlocklists()); updatePending();
});
// A peer: a card of its fields, each with its label, and its state with
// Remove on the last line.
function wgPeerRow(p, i) {
  const card = el("div", { className: "peer", dataset: { orig: String(i) } });
  const input = (key, v, ph, extra = {}) => el("input", { value: v ?? "", placeholder: ph, dataset: { key }, ...extra });
  const field = (cls, label, ctl) => el("label", { className: cls }, [label, ctl]);
  card.append(
    el("div", { className: "fields" }, [
      field("f-name", "Name", input("name", p.name, "phone")),
      field("f-key", "Public key", input("public_key", p.public_key, "base64, 44 characters", { spellcheck: false })),
      field("f-ips", "Allowed IPs", input("allowed_ips", (p.allowed_ips ?? []).join(", "), "10.99.0.2")),
      field("f-ep", "Endpoint (optional)", input("endpoint", p.endpoint ?? "", "host:port")),
      field("f-ka", "Keepalive (s)", input("keepalive", p.keepalive || "", "0", { type: "number", min: 0, max: 65535 })),
      field("f-zone", "Firewall zone", wgPeerZoneMenu(p.zone ?? "")),
      ...wgUplink(p),
      field("f-psk", "Pre-shared key", input("preshared_key", "", wgPeerOrig[i] ? "empty = keep" : "optional", { type: "password", autocomplete: "new-password" }))]),
    el("div", { className: "pstate" }, [el("span", { dataset: { wgstate: p.name ?? "" } }),
      el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { card.remove(); wgEmpty(); updatePending(); } })]));
  return card;
}
const wgCards = () => [...$("wgpeers").querySelectorAll(":scope > .peer")];
function wgEmpty() {
  const none = !wgCards().length, note = $("wgpeers").querySelector(".nopeers");
  if (none && !note) $("wgpeers").append(el("p", { className: "nopeers", textContent: "No peers yet. Add peer… makes one." }));
  if (!none) note?.remove();
}
// The uplink (docs/wireguard-uplink.md): the networks' internet through
// this peer; its networks, none ticked = all (also ones added later). Two
// fields: the switch, and the networks (greyed out while the switch is off).
function wgUplink(p) {
  const on = el("input", { type: "checkbox", checked: !!p.uplink, dataset: { key: "uplink" } });
  const pick = multiSelect({ key: "uplink_networks", items: netItems(), chosen: p.uplink_networks ?? [], empty: "All networks", all: "All networks" });
  const sync = () => pick.msel.disable(!on.checked);
  on.addEventListener("change", sync);
  sync();
  return [el("div", { className: "f-up" }, ["Uplink", el("label", { className: "check upl" }, [on, "internet through this peer"])]),
    el("div", { className: "f-upn" }, ["Uplink networks", pick])];
}
// A peer's zone: empty = the server's ("Zone of the peers").
function wgPeerZoneMenu(cur) {
  const s = el("select", { dataset: { key: "zone" } });
  const fill = () => {
    const v = s.value || cur, zs = zoneNames();
    if (v && !zs.includes(v)) zs.push(v);
    s.replaceChildren(el("option", { value: "", textContent: `as the server (${$("wgzone").value || "lan"})` }),
      ...zs.map((z) => el("option", { value: z, textContent: z })));
    s.value = v;
  };
  fill();
  s.addEventListener("focus", fill);
  return s;
}
function renderWgPeers(list: WgPeer[]) {
  wgPeerOrig = list.map((p) => structuredClone(p));
  $("wgpeers").replaceChildren(...list.map((p, i) => wgPeerRow(p, i)));
  wgEmpty();
  wgPeerPaths();
  renderWgStatus();
}
function wgPeerPaths() {
  for (const tb of wgCards()) {
    const name = tb.querySelector('[data-key="name"]').value.trim();
    for (const e of tb.querySelectorAll("[data-key]")) e.dataset.path = `wireguard.peer.${name}.${e.dataset.key}`;
  }
}
$("wgpeers").addEventListener("input", wgPeerPaths);
function readWgPeers(): WgPeer[] {
  return wgCards().map((tr) => {
    const o = structuredClone(wgPeerOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`).value.trim();
    o.name = v("name");
    o.public_key = v("public_key");
    o.allowed_ips = v("allowed_ips").split(",").map((x) => x.trim()).filter((x) => x);
    if (Number(v("keepalive"))) o.keepalive = Number(v("keepalive")); else delete o.keepalive;
    if (v("endpoint")) o.endpoint = v("endpoint"); else delete o.endpoint;
    if (v("zone")) o.zone = v("zone"); else delete o.zone;
    if (tr.querySelector('[data-key="uplink"]').checked) {
      o.uplink = true;
      const ns = [...tr.querySelectorAll('[data-key="uplink_networks"] input[type=checkbox]:checked')].map((e) => e.value);
      if (ns.length) o.uplink_networks = ns; else delete o.uplink_networks;
    } else {
      delete o.uplink;
      delete o.uplink_networks;
    }
    const psk = tr.querySelector('[data-key="preshared_key"]').value;
    if (psk) o.preshared_key = psk; else delete o.preshared_key; // left out: the router keeps it
    return o;
  });
}
export function readWg(): Wireguard {
  if (!$("wgon").checked) return undefined;
  const w = structuredClone(wgOrig ?? {});
  const port = $("wgport").value.trim();
  w.listen_port = port === "" ? 51820 : Number(port);
  w.address = $("wgaddr").value.trim();
  if ($("wgaddr6").value.trim()) w.address6 = $("wgaddr6").value.trim(); else delete w.address6;
  w.zone = $("wgzone").value || "lan";
  if ($("wgmtu").value.trim()) w.mtu = Number($("wgmtu").value); else delete w.mtu;
  // Left out, the router keeps its key; empty, it makes a new one.
  if ($("wgnewkey").checked) w.private_key = ""; else delete w.private_key;
  const ps = readWgPeers();
  if (ps.length) w.peer = ps; else delete w.peer;
  return w;
}
const wgWan = () => (st?.wan_lease?.addr ?? "").split("/")[0];
export function renderWgStatus() {
  const w = st?.wg;
  $("wgst").innerHTML = !w ? rows([["WireGuard", st ? "off" : "–"]]) : rows([
    ["Listening", `UDP ${w.port} on the WAN${wgWan() ? ` (${esc(wgWan())}:${w.port})` : ""}`],
    ["Router public key", w.public_key ? `<code>${esc(w.public_key)}</code>` : "–"],
    ["Tunnel", `${esc(w.address ?? "–")}, MTU ${w.mtu}`],
    ["Peers", `${w.peers.length}, ${w.peers.filter((p) => p.session).length} with a session`],
    ...w.peers.filter((p) => p.uplink).map((p) => ["Uplink", `${esc(p.name)}: ${p.session ? "up, the networks' internet goes through it" : "<b>down</b>: its networks have no internet until it is back"}`]),
    ["Handshake messages", `${n(w.handshakes)}, ${n(w.cookies)} cookie replies (under load)`],
    ["Dropped", `${n(w.bad)} malformed, ${n(w.decrypt)} undecryptable, ${n(w.replay)} replayed, ${n(w.src)} from outside allowed IPs, ${n(w.unknown)} unknown session; to peers: ${n(w.no_peer + w.no_key + w.no_endpoint)}`],
  ]);
  const by = Object.fromEntries((w?.peers ?? []).map((p) => [p.name, p]));
  for (const td of document.querySelectorAll<HTMLElement>("#wgpeers [data-wgstate]")) {
    const p = by[td.dataset.wgstate];
    // An endpoint by name: the address it resolved to (or "resolving").
    const via = p?.endpoint_name ? ` (${p.endpoint_name}${p.endpoint ? "" : ", resolving"})` : "";
    const since = (x) => x == null ? "never" : x < 60 ? `${x} s ago` : x < 3600 ? `${Math.floor(x / 60)} min ago`
      : x < 86400 ? `${Math.floor(x / 3600)} h ${Math.floor(x % 3600 / 60)} min ago` : `${Math.floor(x / 86400)} days ago`;
    const dot = el("i", { className: "dot" + (p?.session ? " up" : p?.uplink ? " down" : "") });
    const parts = !p ? ["not in effect yet (shown once saved)"]
      : p.session ? [`last handshake ${since(p.handshake_s)}`, `from ${p.endpoint ?? "?"}${via}`, `received ${bytes(p.rx_bytes)}`, `sent ${bytes(p.tx_bytes)}`]
      : [`last handshake ${since(p.handshake_s)}`, ...(via ? [`endpoint${via}`] : [])];
    td.replaceChildren(dot, el("b", { textContent: !p ? "New" : p.uplink ? (p.session ? "Uplink connected" : "Uplink down") : p.session ? "Connected" : "Not connected" }),
      " · " + parts.join(" · "));
  }
}
// ---- A new peer: keys made here, the config shown once.
const ip4n = (s) => s.split(".").reduce((a, b) => a * 256 + Number(b), 0);
const n4ip = (x) => [24, 16, 8, 0].map((s) => Math.floor(x / 2 ** s) % 256).join(".");
function wgFreeAddr() {
  const [a, l] = ($("wgaddr").value.trim() || "10.99.0.1/24").split("/");
  const size = 2 ** (32 - Number(l)), net = ip4n(a) - ip4n(a) % size;
  const used = new Set([ip4n(a), ...readWgPeers().flatMap((p) => p.allowed_ips).map((x) => x.split("/")[0]).filter((x) => !x.includes(":")).map(ip4n)]);
  for (let h = net + 1; h < net + size - 1; h++) if (!used.has(h)) return n4ip(h);
  return "";
}
// IPv6 addresses as BigInts (the tunnel's address6, the peers' /128s).
function ip6n(s) {
  s = String(s).trim().toLowerCase();
  if (!/^[0-9a-f:]+$/.test(s) || s.split("::").length > 2) return null;
  const part = (x) => x ? x.split(":") : [];
  const [h, t] = s.split("::");
  const a = part(h), b = s.includes("::") ? part(t) : [];
  const fill = 8 - a.length - b.length;
  if (s.includes("::") ? fill < 1 : fill !== 0) return null;
  const g = [...a, ...Array(fill).fill("0"), ...b];
  if (g.some((x) => x === "" || x.length > 4)) return null;
  return g.reduce((x, y) => (x << 16n) | BigInt(parseInt(y, 16)), 0n);
}
function n6ip(x) {
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(((x >> BigInt(16 * i)) & 0xffffn).toString(16));
  let best = [-1, 1]; // the longest run of zero groups, two or more
  for (let i = 0; i < 8;) {
    if (g[i] !== "0") { i++; continue; }
    let j = i; while (j < 8 && g[j] === "0") j++;
    if (j - i > best[1]) best = [i, j - i];
    i = j;
  }
  return best[0] < 0 ? g.join(":") : `${g.slice(0, best[0]).join(":")}::${g.slice(best[0] + best[1]).join(":")}`;
}
const mask6 = (l) => ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - l)) - 1n);
// "addr/len" → its prefix "net/len" (null if not IPv6).
function net6(cidr) {
  const [a, l] = String(cidr).split("/"), x = ip6n(a), n = Number(l);
  return x === null || !(n >= 0 && n <= 128) ? null : `${n6ip(x & mask6(n))}/${n}`;
}
// The peer's IPv6 address beside `v4`: the same host number in address6's
// prefix (10.99.0.5 → fd00:99::5) if free, else the first free one.
function wgFreeAddr6(v4) {
  const c = $("wgaddr6").value.trim();
  if (!c) return "";
  const [a, l] = c.split("/"), r = ip6n(a), n = Number(l);
  if (r === null || !(n >= 48 && n <= 126)) return "";
  const net = r & mask6(n), size = 1n << BigInt(128 - n);
  const used = new Set([r, ...readWgPeers().flatMap((p) => p.allowed_ips).map((x) => ip6n(x.split("/")[0])).filter((x) => x !== null)]);
  const [a4, l4] = ($("wgaddr").value.trim() || "10.99.0.1/24").split("/");
  const host = BigInt(ip4n(v4 || "0.0.0.0") - (ip4n(a4) - ip4n(a4) % 2 ** (32 - Number(l4))));
  if (host > 0n && host < size - 1n && !used.has(net + host)) return n6ip(net + host);
  for (let h = 1n; h < size - 1n && h < 65536n; h++) if (!used.has(net + h)) return n6ip(net + h);
  return "";
}
$("addwgpeer").onclick = async () => {
  if (!st?.wg?.public_key || !wgOrig) {
    await ask("Save WireGuard first", "The router makes its key when WireGuard is first saved; a peer's config needs it. Turn WireGuard on, save, then add peers.");
    return;
  }
  const names = new Set(readWgPeers().map((p) => p.name));
  let k = 1; while (names.has(k === 1 ? "phone" : `phone${k}`)) k++;
  $("wgnname").value = k === 1 ? "phone" : `phone${k}`;
  $("wgnaddr").value = wgFreeAddr();
  $("wgnaddr6l").hidden = !$("wgaddr6").value.trim();
  $("wgnaddr6").value = wgFreeAddr6($("wgnaddr").value);
  $("wgnhost").value = $("wgnhost").value || wgWan();
  $("wgnmsg").textContent = "";
  $("wgnew").hidden = false; $("wgout").hidden = true;
  $("wgdlg").showModal();
};
$("wgncancel").onclick = () => $("wgdlg").close();
$("wgdone").onclick = () => $("wgdlg").close();
$("wgnew").onsubmit = (ev) => {
  ev.preventDefault();
  const name = $("wgnname").value.trim(), addr = $("wgnaddr").value.trim(), host = $("wgnhost").value.trim();
  const say = (t) => { $("wgnmsg").textContent = t; };
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(name)) return say("Name: 1–32 of a-z, 0-9, '-', starting with a letter.");
  if (readWgPeers().some((p) => p.name === name)) return say(`"${name}" is already a peer.`);
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(addr)) return say("Address: an IPv4 address in the tunnel subnet.");
  const tun6 = $("wgaddr6").value.trim(), addr6 = tun6 ? $("wgnaddr6").value.trim() : "";
  if (addr6 && (ip6n(addr6) === null || net6(`${addr6}/${tun6.split("/")[1]}`) !== net6(tun6) || ip6n(addr6) === ip6n(tun6.split("/")[0])))
    return say(`IPv6 address: one in the tunnel's ${net6(tun6) ?? tun6} other than the router's, or empty.`);
  if (!host) return say("The router's address or name as the device will reach it.");
  const kp = wgKeyPair();
  const w = st.wg;
  // Home networks only: the tunnel subnet and every network's subnet.
  const sub = (cidr) => { const [a, l] = cidr.split("/"); const size = 2 ** (32 - Number(l)); return `${n4ip(ip4n(a) - ip4n(a) % size)}/${l}`; };
  const home = [sub($("wgaddr").value.trim()), ...(cfgOrig?.network ?? []).map((x) => sub(x.ipv4))];
  // With an IPv6 address: the tunnel's IPv6 prefix and the networks' ULA /64s.
  if (addr6) home.push(net6(tun6), ...(st?.networks ?? []).map((x) => x.ipv6 && net6(x.ipv6)).filter((x) => x));
  const allowed = $("wgnroute").value === "all" ? "0.0.0.0/0, ::/0" : home.join(", ");
  const dns = [$("wgaddr").value.trim().split("/")[0], ...(addr6 ? [tun6.split("/")[0]] : [])].join(", ");
  const conf = `[Interface]\nPrivateKey = ${kp.priv}\nAddress = ${addr}/32${addr6 ? `, ${addr6}/128` : ""}\nDNS = ${dns}\n${w.mtu ? `MTU = ${w.mtu}\n` : ""}` +
    `\n[Peer]\nPublicKey = ${w.public_key}\nEndpoint = ${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${w.port}\nAllowedIPs = ${allowed}\n` +
    ($("wgnka").checked ? "PersistentKeepalive = 25\n" : "");
  // The peer's row: its public key and address (the router needs no more).
  const rs = readWgPeers();
  rs.push({ name, public_key: kp.pub, allowed_ips: addr6 ? [addr, `${addr6}/128`] : [addr] });
  const keep = wgPeerOrig;
  renderWgPeers(rs);
  wgPeerOrig = keep;
  // Not stored yet: nothing to keep.
  wgCards().at(-1).querySelector('[data-key="preshared_key"]').placeholder = "optional";
  $("wgconf").textContent = conf;
  try { $("wgqr").innerHTML = qrSvg(conf, 3); } catch (e) { $("wgqr").textContent = e.message; }
  $("wgdl").onclick = () => {
    const a = el("a", { href: URL.createObjectURL(new Blob([conf], { type: "text/plain" })), download: `${name}.conf` });
    a.click(); URL.revokeObjectURL(a.href);
  };
  $("wgnew").hidden = true; $("wgout").hidden = false;
  updatePending();
};
