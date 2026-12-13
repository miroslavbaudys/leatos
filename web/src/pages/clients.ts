// Clients: DHCP leases, sort, filter, reservations.
import { lanName, updatePending } from "../config";
import { $, dur, esc, rows, store } from "../lib/util";
import { readStatics, staticRow } from "./lan";
import { netMainRows, netPaths, netStaticRow, readNets } from "./networks";
import { st } from "../status";
import type { Lease } from "../types/status";

// ================= Clients =================
// MACs compared without separators or case (aa:bb:… and AA-BB-… alike).
const macKey = (m) => (m ?? "").toLowerCase().replace(/[^0-9a-f]/g, "");
// Sortable columns: a key per column; devices without a name sort last
// either way, ties by IPv4 address so rows stay put between polls.
const ip4 = (a) => (a ?? "").split(".").reduce((n, o) => n * 256 + (+o || 0), 0);
const LEASE_COLS = [
  { k: "name", label: "Name", key: (d) => d.hostname?.toLowerCase() ?? null },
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
// The page is plain http://, where navigator.clipboard is missing (secure
// contexts only): fall back to a selected textarea and execCommand.
let leaseCopied = { text: null, until: 0 };
async function copyText(text) {
  try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; } } catch {}
  const ta = Object.assign(document.createElement("textarea"), { value: text, readOnly: true });
  ta.style.cssText = "position:fixed; top:0; left:0; opacity:0";
  document.body.append(ta); ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch {}
  ta.remove();
  return ok;
}
// The reservation rows (LAN page and every network's DHCP panel) for a MAC.
const reservationRows = (mac) => [...document.querySelectorAll<HTMLInputElement>('#statics input[data-key="mac"], .netstatics input[data-skey="mac"]')]
  .filter((i) => macKey(i.value) === macKey(mac)).map((i) => i.closest("tr"));
// The leases a filter keeps: in network `net` (all with ""), and with `q` (lower case) in the
// name, an address or the MAC.
export const filterLeases = (ls: Lease[], q: string, net: string) => ls.filter((d) => (!net || d.network === net)
  && (!q || [d.hostname, d.ip, d.mac, ...(d.ipv6 ?? [])].some((v) => (v ?? "").toLowerCase().includes(q))));
// The network buttons: All, then every network with a lease; rebuilt only when that set changes
// (the 2 s redraw keeps their focus). A network that is gone falls back to All.
let netFilter = "", netKey = null;
function netButtons(names: string[]) {
  if (!names.includes(netFilter)) netFilter = "";
  const key = names.join("\n");
  if (key !== netKey) {
    netKey = key;
    $("clientnets").innerHTML = ["", ...names].map((x) => `<button type="button" data-net="${esc(x)}">${x ? esc(x) : "All"}</button>`).join("");
  }
  $("clientnets").hidden = names.length < 2;
  for (const b of $("clientnets").children) b.setAttribute("aria-pressed", String(b.dataset.net === netFilter));
}
export function showLeases() {
  if (!st) return;
  const q = $("clientq").value.trim().toLowerCase();
  netButtons([...new Set(st.dhcp_leases.map((d) => d.network ?? ""))].filter(Boolean).sort());
  const reserved = new Set([...readStatics(), ...(readNets() ?? []).flatMap((x) => x.dhcp?.static ?? [])].map((s) => macKey(s.mac)));
  const c = LEASE_COLS.find((x) => x.k === leaseSort.k);
  const ls = filterLeases(st.dhcp_leases, q, netFilter)
    .map((d) => [c.key(d), ip4(d.ip), d])
    .sort(([a, ta], [b, tb]) => a === b ? ta - tb : a === null ? 1 : b === null ? -1 : (a < b ? -1 : 1) * leaseSort.dir)
    .map((x) => x[2]);
  const copy = (a) => {
    const done = leaseCopied.text === a && Date.now() < leaseCopied.until;
    return `<button class="copy${done ? " done" : ""}" data-copy="${esc(a)}" title="Copy ${esc(a)}" aria-label="Copy ${esc(a)}">${done ? "Copied" : "⧉"}</button>`;
  };
  // IPv6: the addresses the device's MAC was seen at in neighbor
  // discovery (global first, then unique local "ULA"; the last 30 min).
  const v6 = (d) => (d.ipv6 ?? []).map((a) => `<br><span class="addr"><small class="v6">${esc(a)}${/^f[cd]/i.test(a) ? " (ULA)" : ""}</small>${copy(a)}</span>`).join("");
  const head = LEASE_COLS.map((x) => `<th${x.desc ? ' class="num"' : ""}${x.k === leaseSort.k ? ` aria-sort="${leaseSort.dir > 0 ? "ascending" : "descending"}"` : ""}><button class="sort" data-sort="${x.k}">${x.label}</button></th>`).join("");
  const focus = document.activeElement?.closest?.("#leases") && (document.activeElement as HTMLElement).dataset.sort;
  $("clientcount").textContent = !st.dhcp_leases.length ? "" : q || netFilter ? `${ls.length} of ${st.dhcp_leases.length}` : `${ls.length} clients`;
  $("leases").innerHTML = st.dhcp_leases.length
    ? `<tr>${head}<th></th></tr>` + ls.map((d) =>
        `<tr><td>${d.hostname ? esc(d.hostname) : '<span class="muted">–</span>'}</td><td><span class="addr">${esc(d.ip)}${copy(d.ip)}</span>${v6(d)}</td><td>${d.network ? `<span class="pill">${esc(d.network)}</span>` : ""}</td><td class="mono">${esc(d.mac)}</td><td>${d.bound ? '<span class="pill ok"><i class="dot up"></i>bound</span>' : '<span class="pill">offered</span>'}</td>` +
        // Restored after a restart, not renewed since: the router's expiry
        // is an upper bound (a full lease time from the restart).
        (d.restored ? `<td class="num" title="Restored after the router restarted; not renewed since. The device's own lease ends earlier and it renews at half its lease time.">≤ ${dur(d.expires_in_s)} <span class="muted">(restored)</span></td>` : `<td class="num">${dur(d.expires_in_s)}</td>`) +
        `<td>${reserved.has(macKey(d.mac))
          ? `<span class="resv"><span>Reserved</span><button class="plain" data-unreserve="${esc(d.mac)}" title="Remove the reservation" aria-label="Remove the reservation for ${esc(d.mac)}">×</button></span>`
          : `<button class="plain" data-reserve="${esc(d.mac)}">Reserve</button>`}</td></tr>`).join("")
    : rows([["Leases", "none"]]);
  // Keep keyboard focus on a column heading across the 2 s redraw.
  if (focus) $("leases").querySelector(`[data-sort="${focus}"]`)?.focus();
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
  // The first network's reservations are on the LAN page; the others' in
  // their DHCP panel on the Networks page.
  const row = (d.network ?? lanName) === lanName ? null
    : netMainRows().find((tr) => tr.querySelector('[data-key="name"]').value.trim() === d.network);
  if (row) {
    const det = row.nextElementSibling;
    netStaticRow(det.querySelector(".netstatics"), lease);
    det.hidden = false;
    netPaths(); updatePending(); showLeases();
    location.hash = "#/networks";
    det.scrollIntoView({ block: "center" });
  } else {
    staticRow(lease);
    updatePending(); showLeases();
    location.hash = "#/lan";
    $("reservations").scrollIntoView({ block: "start" });
  }
};
