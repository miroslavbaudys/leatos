// /api/status as api.ts delivers it (subscribe, every 2 s): hands each part to its page.
import { signal } from "@preact/signals";
import { setAuthAvailable, showLogin, subscribe } from "./api";
import { changes, loadConfig, pSay, showOverrides, updatePending } from "./config";
import { $, bits, dur, el, n } from "./lib/util";
import { page } from "./nav";
import { showLeases } from "./pages/clients";
import { showData, showDisk } from "./pages/disk";
import { blockStatus, renderDnsStatus } from "./pages/dns";
import { renderMdnsProxyStats, renderMdnsStats } from "./pages/mdns";
import { refreshPortMenus, renderNetStatus, renderNicPorts } from "./pages/networks";
import { drawOverview, drawRate, ifRates, setPrevIfs, showCpu, showMem, showTemp, trackOverview, trackRates } from "./pages/overview";
import { renderRouteTable } from "./pages/routes";
import { renderWgStatus } from "./pages/wireguard";
import { renderStatusCards } from "./pages/statuscards";
import type { Status } from "./types/status";

// ================= Status (every 2 s, from api.ts subscribe) =================
export let savedReboot = false;
export const setSavedReboot = (v) => { savedReboot = v; };
export let st: Status = null, lastUptime = null;
// The same, as a signal: cards drawn by Preact that show live counters (a rule's hits, a peer's
// handshake) read it and redraw by themselves after each poll.
export const status = signal<Status>(null);
// The page this tab runs (`/api/status` `page`, a hash the kernel computes):
// a different one after an upgrade means this tab's code is stale.
let pageId = null;
// Polled by api.ts (subscribe): each status hands its parts to the pages.
subscribe("offline", (off) => { if (off) { $("offline").hidden = false; $("up").textContent = "offline"; } });
subscribe("status", show);
function show(j: Status) {
  st = j;
  status.value = j;
  $("offline").hidden = true;
  if (st.page) {
    pageId ??= st.page;
    if (st.page !== pageId) {
      // Stale code against a new API: reload, unless that would lose edits.
      if (!changes().length) { location.reload(); return; }
      $("newbuild").textContent = st.build ?? "?";
      $("newpage").hidden = false;
    }
  }
  trackRates(st);
  trackOverview(st);
  if (st.cpu) showCpu(st.cpu);
  showTemp(st.temp);
  showDisk(st.disk_health);
  showData(st.data);
  showMem(st.memory, st.heap, st.pool);
  if (page === "") { drawRate(); drawOverview(); }
  setAuthAvailable(!!st.mgmt.auth); showLogin();
  $("ver").textContent = `v${st.version} · ${st.build ?? "?"} · ${st.arch}`;
  $("up").textContent = "up " + dur(st.uptime_s);
  $("wanwarn").textContent = st.mgmt.on_wan ? "management open on the WAN" : "";
  const l = st.wan_lease, p = st.pppoe, wan = st.interfaces[0];
  const wanUp = !!l && (!wan?.link || wan.link.up);
  $("wanstate").replaceChildren(el("i", { className: `dot ${wanUp ? "up" : "down"}` }), `WAN ${wanUp ? l.addr : "down"}`);

  // Overview tiles
  $("t-wan").replaceChildren(el("span", { className: wanUp ? "up" : "down", textContent: wanUp ? "Online" : "Offline" }));
  // One short line each: the IPv4 address (no /32, the gateway on hover and on the WAN page) and
  // IPv6: the prefix from the ISP, else the WAN's own address, else how far it got (none while off).
  const v4 = l ? `${l.addr.replace(/\/32$/, "")}${p ? " · PPPoE" : ""}` : (p ? "PPPoE: " + p.state : "no lease");
  const w6 = st.wan_ipv6, a6 = w6?.prefix ?? w6?.addr;
  const v6 = !w6 ? "" : a6 ?? (w6.state ? `IPv6: ${w6.state}` : "");
  // A line too long for the tile wraps: an address only after a colon, never inside a group.
  const line = (t: string, title: string) =>
    el("span", { className: "line", title }, t.split(":").flatMap((x, i) => i ? [":", el("wbr"), x] : [x]));
  $("t-wan2").replaceChildren(line(v4, l ? `${l.addr}${l.gateway ? " via " + l.gateway : ""}${p ? " · PPPoE" : ""}` : v4),
    ...(v6 ? [line(v6, a6 ? `IPv6 ${a6}${w6.prefix && w6.addr ? " · WAN " + w6.addr : ""}` : v6)] : []));
  const wr = wan && ifRates[wan.name];
  $("t-down").textContent = wr ? bits(wr.rx) : "–";
  $("t-upl").textContent = wr ? bits(wr.tx) : "–";
  const sh = st.interfaces.map((i) => i.qdisc.shaped_kbit);
  const down = st.ingress ? st.ingress.shaped_kbit : st.interfaces[1]?.qdisc.shaped_kbit;
  $("t-down2").textContent = "WAN receive" + (down ? ` · shaped ${bits(down * 1000)}` : "");
  $("t-upl2").textContent = "WAN send" + (sh[0] ? ` · shaped ${bits(sh[0] * 1000)}` : "");
  // Bound leases: counted per network (the lease list comes only while the Clients page is open).
  $("t-clients").textContent = n((st.networks ?? []).reduce((a, x) => a + x.leases, 0));
  $("t-conns").textContent = n(st.conntrack);
  $("t-fwd").textContent = `${n(st.forwarded)} forwarded, ${n(st.dropped)} dropped` + (st.early_drops ? `, ${n(st.early_drops)} early-dropped` : "");
  $("t-time").textContent = st.time?.utc ? st.time.utc.slice(11, 19) : "not synced";
  $("t-time2").textContent = st.time?.utc ? st.time.utc.slice(0, 10) + ` · NTP stratum ${st.time.stratum}` : (st.time?.servers?.length ? "NTP: " + st.time.servers.join(", ") : "no NTP servers");

  renderStatusCards(st);
  renderDnsStatus(st);
  blockStatus(st.dns?.block);

  const fr = st.fragments;
  $("fragst").textContent = fr ? `IP fragments: ${n(fr.forwarded)} forwarded after their first one · ${n(fr.parked)} arrived before it (held) · ${n(fr.park_drops)} held and dropped · ${n(fr.split ?? 0)} packets split for a smaller MTU` + (fr.split_drops ? ` (${n(fr.split_drops)} lost: no buffer)` : "") : "";

  $("persist").disabled = !st.mgmt.persist;
  if (!st.mgmt.persist) $("persist").checked = false;

  renderNicPorts(st);
  refreshPortMenus();
  showOverrides(st.overrides ?? {});
  $("trialbar").hidden = !st.trial;
  if (st.trial) $("trialleft").textContent = st.trial.remaining_s;
  const kt = st.image?.trial;
  $("ktrialbar").hidden = !kt;
  if (kt) { $("ktrialleft").textContent = kt.remaining_s; $("ksrc").textContent = st.image.source; }
  updatePending();
  // A reboot (uptime went back): reload the forms, unless edits are pending.
  // After a save that rebooted, the saved config is what the router runs.
  if (lastUptime !== null && st.uptime_s < lastUptime) {
    if (savedReboot || !changes().length) { savedReboot = false; loadConfig(); if (!$("pmsg").className.includes("err")) pSay(""); }
    setPrevIfs(null);
  }
  lastUptime = st.uptime_s;
  showLeases();
  renderNetStatus();
  renderRouteTable();
  renderWgStatus();
  renderMdnsStats();
  renderMdnsProxyStats();
}
