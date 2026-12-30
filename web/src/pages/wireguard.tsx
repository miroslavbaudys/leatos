// WireGuard page: status, server, peers as rows that open (Preact), a new peer's keys and config.
import { render } from "preact";
import { ask } from "../components/dialogs";
import { Check, Choice, FormFoot, List, OpenTable, Picks, Text, island, openWith, words } from "../components/edittable";
import type { Row } from "../components/edittable";
import { Kv } from "../components/statusline";
import { cfgOrig, updatePending } from "../config";
import { qrSvg } from "../lib/qr";
import { $, bytes, el, n } from "../lib/util";
import { wgKeyPair } from "../lib/x25519";
import { readBlocklists, renderBlocklists } from "./dns";
import { readMdnsProxy, renderMdnsProxy } from "./mdns";
import { netItems, zoneNames } from "./networks";
import { st, status } from "../status";
import type { WgPeer, Wireguard } from "../types/config";

// ================= WireGuard (docs/wireguard.md §7) =================
let wgOrig = null;   // [wireguard] as loaded (secrets left out by the router)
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
// ---- Peers: a row each (state, name, addresses, handshake, traffic); a click opens its form.
const peers = new List<WgPeer>(
  (p) => ({ name: p.name ?? "", public_key: p.public_key ?? "", allowed_ips: (p.allowed_ips ?? []).join(", "), endpoint: p.endpoint ?? "",
    keepalive: p.keepalive || "", zone: p.zone ?? "", address: p.address ?? "", uplink: !!p.uplink, uplink_networks: p.uplink_networks ?? [], preshared_key: "" }),
  (f, o) => {
    o.name = f.name.trim();
    o.public_key = f.public_key.trim();
    o.allowed_ips = words(f.allowed_ips);
    if (Number(f.keepalive)) o.keepalive = Number(f.keepalive); else delete o.keepalive;
    if (f.endpoint.trim()) o.endpoint = f.endpoint.trim(); else delete o.endpoint;
    if (f.zone) o.zone = f.zone; else delete o.zone;
    // Our address on a VPN server's network (docs/wireguard-client.md); as its config file has
    // it, "172.16.0.10/24", too.
    const ours = f.address.trim().replace(/\/\d+$/, "");
    if (ours) o.address = ours; else delete o.address;
    // The uplink (docs/wireguard-uplink.md): the networks' internet through this peer; its
    // networks, none ticked = all (also ones added later).
    if (f.uplink) {
      o.uplink = true;
      if (f.uplink_networks.length) o.uplink_networks = f.uplink_networks; else delete o.uplink_networks;
    } else {
      delete o.uplink;
      delete o.uplink_networks;
    }
    if (f.preshared_key) o.preshared_key = f.preshared_key; else delete o.preshared_key; // left out: the router keeps it
    return o;
  });
const peerPath = (r: Row<WgPeer>) => `wireguard.peer.${r.f.name.trim()}`;
const peerSt = (name: string) => (status.value?.wg?.peers ?? []).find((x) => x.name === name.trim());
peers.draw = island(() => $("wgpeers"), () => {
  // A peer's zone: empty = the server's ("Zone of the peers").
  const zones: [string, string][] = [["", `as the server (${$("wgzone").value || "lan"})`], ...zoneNames().map((z): [string, string] => [z, z])];
  return <OpenTable list={peers} head={["", "Peer", "Allowed IPs", "Endpoint", "Last handshake", "Traffic"]} path={peerPath}
    empty="No peers yet. Add peer… makes one."
    summary={(r) => {
      const p = peerSt(r.f.name);
      return <>
        <td title={!p ? "not in effect yet" : p.session ? "connected" : "not connected"}><i class={"dot" + (p?.session ? " up" : p?.uplink ? " down" : "")}></i></td>
        <td class="oname">{r.f.name.trim() || <i class="muted">new peer</i>}{r.f.uplink ? <> <span class="pill">uplink</span></> : r.f.address.trim() ? <> <span class="pill">client</span></> : null}</td>
        <td class="mono">{words(r.f.allowed_ips).join(", ") || "–"}</td>
        <td class="mono muted">{p?.endpoint ?? (r.f.endpoint.trim() || "–")}</td>
        <td class="muted nowrap">{p ? since(p.handshake_s) : "–"}</td>
        <td class="muted nowrap">{p?.session ? `↓ ${bytes(p.rx_bytes)} ↑ ${bytes(p.tx_bytes)}` : "–"}</td>
      </>;
    }}
    form={(r) => <>
      <div class="form">
        <label>Name<Text k="name" placeholder="phone" spellcheck={false} /></label>
        <label class="wide">Public key<Text k="public_key" placeholder="base64, 44 characters" spellcheck={false} /></label>
        <label>Allowed IPs<Text k="allowed_ips" placeholder="10.99.0.2" spellcheck={false} /></label>
        <label>Endpoint (optional)<Text k="endpoint" placeholder="host:port" spellcheck={false} /></label>
        <label>Our address there (optional)<Text k="address" placeholder="as a VPN client" spellcheck={false} /></label>
        <label>Keepalive (s)<Text k="keepalive" placeholder="0" type="number" min={0} max={65535} /></label>
        <label>Firewall zone<Choice k="zone" opts={zones} /></label>
        <label>Pre-shared key<Text k="preshared_key" placeholder={r.orig ? "empty = keep" : "optional"} type="password" autocomplete="new-password" /></label>
        {/* The switch, and the networks (greyed out while the switch is off). */}
        <label class="check upl"><Check k="uplink" />Uplink: internet through this peer</label>
        <div class="f-upn">Uplink networks<Picks k="uplink_networks" items={netItems()} empty="All networks" all="All networks" disabled={!r.f.uplink} /></div>
      </div>
      <p class="pstate"><PeerState name={r.f.name} /></p>
      <FormFoot what="peer" />
    </>} />;
});
// The label of "as the server" follows the server's zone.
$("wgzone").addEventListener("change", () => peers.draw());
function renderWgPeers(list: WgPeer[]) { peers.set(list); }
export function openWgIssues(paths: string[]) { openWith(peers, peerPath, paths); }
const readWgPeers = (): WgPeer[] => peers.values();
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
// The Status card.
export function renderWgStatus() {
  const w = st?.wg;
  render(<Kv rows={!w ? [["WireGuard", st ? "off" : "–"]] : [
    ["Listening", `UDP ${w.port} on the WAN${wgWan() ? ` (${wgWan()}:${w.port})` : ""}`],
    ["Router public key", w.public_key ? <code>{w.public_key}</code> : "–"],
    ["Tunnel", `${w.address ?? "–"}, MTU ${w.mtu}`],
    ["Peers", `${w.peers.length}, ${w.peers.filter((p) => p.session).length} with a session`],
    ...w.peers.filter((p) => p.uplink).map((p): [string, any] => ["Uplink", p.session ? `${p.name}: up, the networks' internet goes through it`
      : <>{p.name}: <b>down</b>: its networks have no internet until it is back</>]),
    ["Handshake messages", `${n(w.handshakes)}, ${n(w.cookies)} cookie replies (under load)`],
    ["Dropped", `${n(w.bad)} malformed, ${n(w.decrypt)} undecryptable, ${n(w.replay)} replayed, ${n(w.src)} from outside allowed IPs, ${n(w.unknown)} unknown session; to peers: ${n(w.no_peer + w.no_key + w.no_endpoint)}`],
  ]} />, $("wgst"));
}
// A peer's state in its form, live from /api/status.
const since = (x) => x == null ? "never" : x < 60 ? `${x} s ago` : x < 3600 ? `${Math.floor(x / 60)} min ago`
  : x < 86400 ? `${Math.floor(x / 3600)} h ${Math.floor(x % 3600 / 60)} min ago` : `${Math.floor(x / 86400)} days ago`;
function PeerState({ name }: { name: string }) {
  const p = (status.value?.wg?.peers ?? []).find((x) => x.name === name.trim());
  // An endpoint by name: the address it resolved to (or "resolving").
  const via = p?.endpoint_name ? ` (${p.endpoint_name}${p.endpoint ? "" : ", resolving"})` : "";
  const parts = !p ? ["not in effect yet (shown once saved)"]
    : p.session ? [`last handshake ${since(p.handshake_s)}`, `from ${p.endpoint ?? "?"}${via}`, `received ${bytes(p.rx_bytes)}`, `sent ${bytes(p.tx_bytes)}`]
    : [`last handshake ${since(p.handshake_s)}`, ...(via ? [`endpoint${via}`] : [])];
  return <span><i class={"dot" + (p?.session ? " up" : p?.uplink ? " down" : "")}></i>
    <b>{!p ? "New" : p.uplink ? (p.session ? "Uplink connected" : "Uplink down") : p.session ? "Connected" : "Not connected"}</b>
    {" · " + parts.join(" · ")}</span>;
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
  // Not stored yet: nothing to keep (its pre-shared key field says "optional").
  peers.add({ name, public_key: kp.pub, allowed_ips: addr6 ? [addr, `${addr6}/128`] : [addr] }, false);
  $("wgconf").textContent = conf;
  try { $("wgqr").innerHTML = qrSvg(conf, 3); } catch (e) { $("wgqr").textContent = e.message; }
  $("wgdl").onclick = () => {
    const a = el("a", { href: URL.createObjectURL(new Blob([conf], { type: "text/plain" })), download: `${name}.conf` });
    a.click(); URL.revokeObjectURL(a.href);
  };
  $("wgnew").hidden = true; $("wgout").hidden = false;
  updatePending();
};
