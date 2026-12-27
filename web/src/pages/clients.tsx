// Clients: DHCP leases, sort, filter, reservations. The table in Preact.
import { copyText } from "../lib/copy";
import { updatePending } from "../config";
import { route } from "../nav";
import { render } from "preact";
import { $, dur, store } from "../lib/util";
import { addNetStatic, readNets } from "./networks";
import { st } from "../status";
import { Unnamed, guess } from "../lib/makers";
import type { Lease } from "../types/status";

// ================= Clients =================
// MACs compared without separators or case (aa:bb:… and AA-BB-… alike).
const macKey = (m) => (m ?? "").toLowerCase().replace(/[^0-9a-f]/g, "");
// Sortable columns: a key per column; devices without a name sort last
// either way, ties by IPv4 address so rows stay put between polls.
const ip4 = (a) => (a ?? "").split(".").reduce((n, o) => n * 256 + (+o || 0), 0);
// A UniFi device that tells no name by DHCP (a UK Ultra does not) told it to the router.
const unifi = (mac: string) => st?.unifi?.devices.find((u) => u.mac === mac) ?? st?.unifi?.waiting.find((u) => u.mac === mac);
export const unifiName = (mac: string) => { const u = unifi(mac); return u?.hostname || u?.model || undefined; };
const nameOf = (d: Lease) => d.hostname || unifiName(d.mac);
const LEASE_COLS = [
  { k: "name", label: "Name", key: (d) => nameOf(d)?.toLowerCase() ?? null },
  { k: "ip", label: "IP address", key: (d) => ip4(d.ip) },
  { k: "net", label: "Network", key: (d) => d.network ?? "" },
  { k: "mac", label: "MAC", key: (d) => macKey(d.mac) },
  { k: "state", label: "State", key: (d) => d.bound ? 0 : 1 },
  { k: "exp", label: "Expires in", key: (d) => d.expires_in_s, desc: true },
];
let leaseSort = (() => {
  const [k, dir] = (store.get("clients.sort") ?? "").split(":");
  return LEASE_COLS.some((c) => c.k === k) ? { k, dir: +dir === -1 ? -1 : 1 } : { k: "ip", dir: 1 };
})();
let leaseCopied = { text: null, until: 0 };
// The reservation rows (every network's editor on the Networks page) for a MAC.
const reservationRows = (mac) => [...document.querySelectorAll<HTMLInputElement>('.netstatics input[data-skey="mac"]')]
  .filter((i) => macKey(i.value) === macKey(mac)).map((i) => i.closest("tr"));
// The leases a filter keeps: in network `net` (all with ""), and with `q` (lower case) in the
// name, an address or the MAC.
export const filterLeases = (ls: Lease[], q: string, net: string) => ls.filter((d) => (!net || d.network === net)
  && (!q || [nameOf(d) || guess(d.mac), d.ip, d.mac, ...(d.ipv6 ?? [])].some((v) => (v ?? "").toLowerCase().includes(q))));
// The network buttons: All, then every network with a lease; rebuilt only when that set changes
// (the 2 s redraw keeps their focus). A network that is gone falls back to All.
let netFilter = "", netKey = null;
function netButtons(names: string[]) {
  if (!names.includes(netFilter)) netFilter = "";
  const key = names.join("\n");
  if (key !== netKey) {
    netKey = key;
    render(<>{["", ...names].map((x) => <button type="button" data-net={x}>{x || "All"}</button>)}</>, $("clientnets"));
  }
  $("clientnets").hidden = names.length < 2;
  for (const b of $("clientnets").children) b.setAttribute("aria-pressed", String(b.dataset.net === netFilter));
}
export function showLeases() {
  if (!st) return;
  const q = $("clientq").value.trim().toLowerCase();
  netButtons([...new Set(st.dhcp_leases.map((d) => d.network ?? ""))].filter(Boolean).sort());
  const reserved = new Set([...(readNets() ?? []).flatMap((x) => x.dhcp?.static ?? [])].map((s) => macKey(s.mac)));
  const c = LEASE_COLS.find((x) => x.k === leaseSort.k);
  const ls = filterLeases(st.dhcp_leases, q, netFilter)
    .map((d) => [c.key(d), ip4(d.ip), d])
    .sort(([a, ta], [b, tb]) => a === b ? ta - tb : a === null ? 1 : b === null ? -1 : (a < b ? -1 : 1) * leaseSort.dir)
    .map((x) => x[2]);
  const copy = (a: string) => {
    const done = leaseCopied.text === a && Date.now() < leaseCopied.until;
    return <button class={"copy" + (done ? " done" : "")} data-copy={a} title={`Copy ${a}`} aria-label={`Copy ${a}`}>{done ? "Copied" : "⧉"}</button>;
  };
  // IPv6: the addresses the device's MAC was seen at in neighbor
  // discovery (global first, then unique local "ULA"; the last 30 min).
  const v6 = (d) => (d.ipv6 ?? []).map((a) => <><br /><span class="addr"><small class="v6">{a}{/^f[cd]/i.test(a) ? " (ULA)" : ""}</small>{copy(a)}</span></>);
  const focus = document.activeElement?.closest?.("#leases") && (document.activeElement as HTMLElement).dataset.sort;
  $("clientcount").textContent = !st.dhcp_leases.length ? "" : q || netFilter ? `${ls.length} of ${st.dhcp_leases.length}` : `${ls.length} clients`;
  render(st.dhcp_leases.length ? <>
    <tr>{LEASE_COLS.map((x) => <th class={x.desc ? "num" : undefined} aria-sort={x.k === leaseSort.k ? (leaseSort.dir > 0 ? "ascending" : "descending") : undefined}>
      <button class="sort" data-sort={x.k}>{x.label}</button></th>)}<th></th></tr>
    {ls.map((d) => <tr>
      <td>{nameOf(d) ? !d.hostname && st.unifi?.devices.some((u) => u.mac === d.mac) ? <a href={`#/unifi/device/${d.mac}`}>{nameOf(d)}</a> : nameOf(d) : <Unnamed mac={d.mac} none="–" />}</td>
      <td><span class="addr">{d.ip}{copy(d.ip)}</span>{v6(d)}</td>
      <td>{d.network ? <span class="pill">{d.network}</span> : null}</td>
      <td class="mono">{d.mac}</td>
      <td>{d.bound ? <span class="pill ok"><i class="dot up"></i>bound</span> : <span class="pill">offered</span>}</td>
      {/* Restored after a restart, not renewed since: the router's expiry
          is an upper bound (a full lease time from the restart). */}
      {d.restored
        ? <td class="num" title="Restored after the router restarted; not renewed since. The device's own lease ends earlier and it renews at half its lease time.">≤ {dur(d.expires_in_s)} <span class="muted">(restored)</span></td>
        : <td class="num">{dur(d.expires_in_s)}</td>}
      <td>{reserved.has(macKey(d.mac))
        ? <span class="resv"><span>Reserved</span><button class="plain" data-unreserve={d.mac} title="Remove the reservation" aria-label={`Remove the reservation for ${d.mac}`}>×</button></span>
        : <button class="plain" data-reserve={d.mac}>Reserve</button>}</td>
    </tr>)}
  </> : <tr><th>Leases</th><td>none</td></tr>, $("leases"));
  // Keep keyboard focus on a column heading across the 2 s redraw.
  if (focus) $("leases").querySelector(`[data-sort="${focus}"]`)?.focus();
}
/** Only this device (its name, or an address), on any network: the field's × shows all again. */
export function findClient(q: string) {
  $("clientq").value = q;
  netFilter = "";
  showLeases();
}
$("clientq").oninput = showLeases;
$("clientnets").onclick = (ev) => {
  const b = (ev.target as HTMLElement).closest<HTMLElement>("button[data-net]");
  if (b) { netFilter = b.dataset.net; showLeases(); }
};
$("leases").onclick = async (ev) => {
  const s = ev.target.closest("[data-sort]");
  if (s) {
    const k = s.dataset.sort;
    leaseSort = k === leaseSort.k ? { k, dir: -leaseSort.dir } : { k, dir: LEASE_COLS.find((x) => x.k === k).desc ? -1 : 1 };
    store.set("clients.sort", `${leaseSort.k}:${leaseSort.dir}`);
    showLeases();
    $("leases").querySelector(`[data-sort="${k}"]`)?.focus();
    return;
  }
  const cp = ev.target.closest("[data-copy]");
  if (cp) {
    if (await copyText(cp.dataset.copy)) {
      leaseCopied = { text: cp.dataset.copy, until: Date.now() + 1500 };
      showLeases();
      setTimeout(showLeases, 1600);
    }
    return;
  }
  // Removing goes through the reservation row's own Remove button, so it
  // is a pending change like any other (renumbered, shown in the bar).
  const un = ev.target.closest("[data-unreserve]");
  if (un) {
    reservationRows(un.dataset.unreserve).forEach((tr) => tr.querySelector("button")?.click());
    return;
  }
  const mac = ev.target.dataset?.reserve;
  const d = mac && st.dhcp_leases.find((x) => x.mac === mac);
  if (!d) return;
  const lease = { mac: d.mac, ip: d.ip, hostname: d.hostname ?? "" };
  // On the Networks page, in the network's editor (the first network's without a name).
  const net = d.network ?? readNets()?.[0]?.name;
  if (!addNetStatic(net, lease)) return;
  updatePending(); showLeases();
  location.hash = "#/networks";
  route(); // now, not at hashchange: that would scroll back to the top after the line below
  // The new row, once the editor is drawn.
  requestAnimationFrame(() => $("nets").querySelector(".netedit:not([hidden]) .netstatics tr:last-child")?.scrollIntoView({ block: "center" }));
};
