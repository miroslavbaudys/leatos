// /api/status, polled every 2 s (refresh): hands each part to its page.
import { api, locked, setAuthAvailable, showLogin } from "./api";
import { cfgOrig, changes, loadConfig, pSay, showOverrides, updatePending } from "./config";
import { $, bits, bytes, dur, esc, n, rows } from "./lib/util";
import { page } from "./nav";
import { showLeases } from "./pages/clients";
import { showData, showDisk } from "./pages/disk";
import { blockStatus, dnsCache, renderHostHits } from "./pages/dns";
import { renderRuleHits } from "./pages/firewall";
import { renderMdnsProxyStats, renderMdnsStats } from "./pages/mdns";
import { refreshPortMenus, renderNetStatus, renderNicPorts } from "./pages/networks";
import { drawRate, ifRates, setPrevIfs, showCpu, showMem, showTemp, trackRates } from "./pages/overview";
import { renderRouteTable } from "./pages/routes";
import { renderWgStatus } from "./pages/wireguard";
import type { Queue, Status } from "./types/status";

// ================= Status (polled every 2 s) =================
const DROP_TEXT = {
  "firewall": "new connection not allowed by the policy (e.g. unsolicited from the WAN)",
  "invalid": "new TCP connection without SYN, or an ICMP error for no connection",
  "not-for-us": "addressed to another MAC address",
  "malformed": "broken Ethernet or IPv4 header",
  "fragment": "IP fragment whose first fragment was not seen in time, was refused, or too short (or overlapping TCP flags)",
  "no-route": "no route to the destination",
  "table-full": "connection table full",
  "hairpin": "would leave through the port it came in on (no hairpin NAT yet)",
  "icmp-ratelimit": "ICMP error not sent: rate limit (50/s)",
  "unsupported": "new flow with a protocol other than TCP, UDP or ICMP",
  "too-big": "larger than the outgoing MTU and not split (IP options, or splitting off with fw_split=0)",
  "input": "to the router, refused by the zone's input policy",
  "spoofed": "forged source: from the WAN one of our networks' or loopback, from a network one outside it",
  "martian": "an address that must not be forwarded: IPv4 0/8, 127/8, 169.254/16, 240/4 or a multicast source, unicast sent as a link-layer broadcast; IPv6 a unique local address at the WAN, :: or IPv4-mapped",
  "host-limit": "new connection from a host already holding its limit of answered connections (conn_per_host)",
  "neighbor": "waiting for the next hop's address (ARP / neighbor discovery): more than 3 queued, or never answered",
  "clash": "new connection whose addresses and ports a tracked one already uses (or a fragmented datagram whose IP ID another one already uses through NAT)",
};
export let savedReboot = false;
export const setSavedReboot = (v) => { savedReboot = v; };
export let st: Status = null, lastUptime = null, failures = 0;
// The page this tab runs (`/api/status` `page`, a hash the kernel computes):
// a different one after an upgrade means this tab's code is stale.
let pageId = null;
export async function refresh() {
  if (locked()) return;
  try {
    const { r, j } = await api("GET", "/api/status");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    st = j;
  } catch (e) {
    // The router serves few connections at once: one failed poll (e.g.
    // while the page loads) is retried soon; offline after two in a row.
    if (++failures >= 2) { $("offline").hidden = false; $("up").textContent = "offline"; }
    else setTimeout(refresh, 700);
    return;
  }
  failures = 0;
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
  if (st.cpu) showCpu(st.cpu);
  showTemp(st.temp);
  showDisk(st.disk_health);
  showData(st.data);
  showMem(st.memory, st.heap, st.pool);
  if (page === "") drawRate();
  setAuthAvailable(!!st.mgmt.auth); showLogin();
  $("ver").textContent = `v${st.version} · ${st.build ?? "?"} · ${st.arch}`;
  $("up").textContent = "up " + dur(st.uptime_s);
  $("wanwarn").textContent = st.mgmt.on_wan ? "management open on the WAN" : "";
  const l = st.wan_lease, p = st.pppoe, wan = st.interfaces[0];
  const wanUp = !!l && (!wan?.link || wan.link.up);
  $("wanstate").innerHTML = `<i class="dot ${wanUp ? "up" : "down"}"></i>WAN ${wanUp ? esc(l.addr) : "down"}`;

  // Overview tiles
  $("t-wan").innerHTML = wanUp ? '<span class="up">online</span>' : '<span class="down">offline</span>';
  $("t-wan2").textContent = l ? `${l.addr}${l.gateway ? " via " + l.gateway : ""}${p ? " · PPPoE" : ""}` : (p ? "PPPoE: " + p.state : "no lease");
  const wr = wan && ifRates[wan.name];
  $("t-down").textContent = wr ? bits(wr.rx) : "–";
  $("t-upl").textContent = wr ? bits(wr.tx) : "–";
  const sh = st.interfaces.map((i) => i.qdisc.shaped_kbit);
  const down = st.ingress ? st.ingress.shaped_kbit : st.interfaces[1]?.qdisc.shaped_kbit;
  $("t-down2").textContent = "WAN receive" + (down ? ` · shaped ${bits(down * 1000)}` : "");
  $("t-upl2").textContent = "WAN send" + (sh[0] ? ` · shaped ${bits(sh[0] * 1000)}` : "");
  $("t-clients").textContent = n(st.dhcp_leases.filter((d) => d.bound).length);
  $("t-conns").textContent = n(st.conntrack);
  $("t-fwd").textContent = `${n(st.forwarded)} forwarded, ${n(st.dropped)} dropped` + (st.early_drops ? `, ${n(st.early_drops)} early-dropped` : "");
  $("t-time").textContent = st.time?.utc ? st.time.utc.slice(11, 19) : "not synced";
  $("t-time2").textContent = st.time?.utc ? st.time.utc.slice(0, 10) + ` · NTP stratum ${st.time.stratum}` : (st.time?.servers?.length ? "NTP: " + st.time.servers.join(", ") : "no NTP servers");

  // Interfaces
  $("ifs").innerHTML = "<tr><th>Port</th><th>NIC</th><th>MAC</th><th>Link</th><th>Addresses</th><th class=num>RX</th><th class=num>TX</th><th class=num>Now in / out</th></tr>" +
    st.interfaces.map((i) => { const r = ifRates[i.name]; return `<tr><td><b>${esc(i.name)}</b>${i.vlan ? `<br><span class="muted">VLAN ${i.vlan.id}, PCP ${i.vlan.pcp}</span>` : ""}</td><td>${esc(i.model)}</td><td>${esc(i.mac)}</td>` +
      `<td>${i.link === null ? "–" : i.link.up ? `<span class="up">up ${i.link.mbps} Mbit/s${i.link.full_duplex ? "" : " half"}</span>` : '<span class="down">down</span>'}</td>` +
      `<td>${i.addrs.map(esc).join("<br>") || "–"}</td><td class=num>${n(i.rx_packets)} pkts<br><span class="muted">${bytes(i.rx_bytes)}</span>${i.rx_no_buf ? `<br><span class="warn">${n(i.rx_no_buf)} no buffer</span>` : ""}${i.rx_missed ? `<br><span class="warn">${n(i.rx_missed)} missed (NIC)</span>` : ""}</td>` +
      `<td class=num>${n(i.tx_packets)} pkts<br><span class="muted">${bytes(i.tx_bytes)}</span></td><td class=num>${r ? bits(r.rx) + "<br>" + bits(r.tx) : "–"}</td></tr>`; }).join("");
  // The download is shaped where it arrives (WAN ingress stage); lan0's
  // egress is then unshaped, so traffic between networks is not capped.
  const qrow = (name, what, q) => `<tr><td>${esc(name)} <span class="muted">(${what})</span></td><td>${q.shaped_kbit === null ? "unshaped" : n(q.shaped_kbit) + " kbit/s"}${q.limit_bytes === undefined ? "" : `<br><span class="muted">limit ${bytes(q.limit_bytes)}${q.shaped_kbit ? `, ${Math.round(q.limit_bytes * 8 / q.shaped_kbit)} ms` : ""}</span>`}</td>` +
    `<td class=num>${n(q.sent)}</td><td class=num>${n(q.dropped)}${q.ack_drops ? `<br><span class="muted">${n(q.ack_drops)} redundant ACKs</span>` : ""}${q.overflow_drops ? `<br><span class="muted" title="dropped because the queue was full (the rest: the AQM)">${n(q.overflow_drops)} queue full</span>` : ""}</td><td class=num>${n(q.ecn_marked)}</td><td class=num>${n(q.backlog_packets)} pkts</td></tr>`;
  const qrows = "<tr><th>Queue</th><th>Shaper</th><th class=num>Sent</th><th class=num>Dropped</th><th class=num>ECN marked</th><th class=num>Queued now</th></tr>" +
    st.interfaces.map((i) => qrow(i.name + " egress", i === st.interfaces[0] ? "upload" : st.ingress ? "to the LAN, unshaped" : "download", i.qdisc)).join("") +
    (st.ingress ? qrow("wan0 ingress", "download", st.ingress) : "");
  $("qdiscs").innerHTML = qrows; $("qdiscs2").innerHTML = qrows;

  // WAN + DNS status
  const ppp = p ? [["PPPoE", esc(p.state) + (p.sessions ? ` · ${n(p.sessions)} session(s)` : "") + (p.last_error ? ` · last: ${esc(p.last_error)}` : "")]] : [];
  const vl = wan?.vlan ? [["VLAN", `${wan.vlan.id} (PCP ${wan.vlan.pcp})` + (st.vlan_drops ? ` · ${n(st.vlan_drops)} frames with the wrong tag` : "")]] : [];
  $("wan").innerHTML = rows([["Port", wan ? esc(wan.name) + (wan.link ? (wan.link.up ? ` · up ${wan.link.mbps} Mbit/s` : " · link down") : "") : "–"], ...vl,
    ...(l ? [["Address", esc(l.addr)], ["Gateway", esc(l.gateway ?? "–")], ["DNS servers", l.dns.map(esc).join(", ") || "–"],
      ...(l.via ? [["Link", `${esc(l.via)}, MTU ${l.mtu}`]] : [])] : [["Lease", "none"]]), ...ppp,
    ...(st.pppoe_drops ? [["PPPoE drops", n(st.pppoe_drops)]] : []),
    ...(st.wan_ipv6 ? [["IPv6", st.wan_ipv6.source === "dhcpv6-pd"
      ? `prefix ${esc(st.wan_ipv6.prefix ?? "none")} (DHCPv6-PD ${esc(st.wan_ipv6.state)}${st.wan_ipv6.prefix ? `, valid ${st.wan_ipv6.valid} s` : ""})${st.wan_ipv6.addr ? ` · address ${esc(st.wan_ipv6.addr)}` : ""} · router ${esc(st.wan_ipv6.gateway ?? "none")}${st.wan_ipv6.router_from ? ` (${st.wan_ipv6.router_from === "ra" ? "from its RA" : "the PPPoE peer: no RA"})` : ""}${(st.wan_ipv6.dns || []).length ? ` · DNS ${st.wan_ipv6.dns.map(esc).join(", ")}` : ""}`
      : `${esc(st.wan_ipv6.addr ?? "")} · router ${esc(st.wan_ipv6.gateway)} (static)`]] : []),
    ...(p?.ipv6cp_offered ? [["IPv6", `offered by the access concentrator (${n(p.ipv6cp_offered)} IPv6CP request(s)), not used: IPv6 is off`]] : [])]);
  const d = st.dns;
  const ups = d ? (d.upstreams.length ? d.upstreams.map(esc).join(", ") + ` <span class=hint>(${esc(d.source)})</span>` : "none" + (d.source === "WAN lease" ? " (no WAN lease)" : ""))
    : (l?.dns?.length ? l.dns.map(esc).join(", ") : "none (no WAN lease)");
  const tls = (d?.tls ?? []).map((t) => [`TLS ${esc(t.server)}`, esc(t.state) + (t.tls ? ` · ${esc(t.tls)}` : "")
    + ` · ${n(t.queries)} queries, ${n(t.answers)} answers, ${n(t.connects)} connects` + (t.failures ? `, ${n(t.failures)} failures` : "")
    + (t.dropped ? `, ${n(t.dropped)} dropped while failing` : "") + (t.error ? ` · last error: ${esc(t.error)}` : "")]);
  const views = cfgOrig?.dns?.views === "firewall" ? "by the firewall" : "all networks see all";
  $("dnsst").innerHTML = rows([["Upstream", ups], ...tls,
    ["Local names", `DHCP host names, reservations and ${n((cfgOrig?.dns?.host ?? []).length)} record(s), as <i>name</i>.${esc(cfgOrig?.dns?.domain ?? "home.arpa")}; ${views}`],
    ...(d ? [["Answers", `${n(d.local)} local · ${n(d.hidden ?? 0)} hidden from the asking network · ${n(d.special ?? 0)} special-use names · ${n(d.cached_failures ?? 0)} recent failures answered from the cache · ${n(d.cache_hits)} from the cache · ${n(d.forwarded)} forwarded`],
      ...(d.cache ? [["Cache", dnsCache(d)]] : []),
      ["Over TCP", d.tcp ? `${n(d.tcp.queries)} queries · ${n(d.tcp.accepted)} connections (${n(d.tcp.open)} open${d.tcp.evicted ? `, ${n(d.tcp.evicted)} cut to free a slot` : ""})` : "off"],
      ...(d.upstream_tcp ? [["Truncated upstream answers", `${n(d.upstream_tcp.retries)} asked again over TCP · ${n(d.upstream_tcp.answers)} whole`
        + (d.upstream_tcp.fallbacks ? ` · ${n(d.upstream_tcp.fallbacks)} given truncated (TCP failed)` : "")]] : [])] : [])]);

  blockStatus(d?.block);

  // Firewall
  const dr = st.drop_reasons ?? {};
  // Outside the forwarder: a full queue (per queue), no buffer while
  // splitting, a NIC refusing a packet; "other" is whatever is left of
  // the total (a full queue can drop more than one packet per arrival).
  const queues: [string, Queue & { ack_drops?: number }][] = [...st.interfaces.map((i): [string, Queue] => [i.name + " egress", i.qdisc]), ...(st.ingress ? [["wan0 ingress", st.ingress] as [string, Queue]] : [])];
  const extra = [
    ...queues.filter(([, q]) => q.overflow_drops).map(([name, q]) => [`queue full · ${name}`, q.overflow_drops, "the queue was at its packet or byte limit: dropped from the biggest flow"]),
    ...(st.fragments?.split_drops ? [["no buffer", st.fragments.split_drops, "packet pool empty while splitting a packet for a smaller MTU"]] : []),
    ...(st.tx_failed ? [["send failed", st.tx_failed, "the NIC refused a packet"]] : []),
  ];
  const all = [...Object.entries(dr).map(([k, v]) => [k, v, DROP_TEXT[k] ?? ""]), ...extra].sort((a, b) => b[1] - a[1]);
  const rest = st.dropped - all.reduce((a, [, v]) => a + v, 0);
  if (rest > 0) all.push(["other", rest, "not counted by a reason above"]);
  // Dropped by design inside the queues, on the way out: not in the total.
  const aqm = queues.flatMap(([name, q]) => [
    ...(q.aqm_drops ? [[`AQM · ${name}`, q.aqm_drops, "CAKE dropped it to keep the queue's delay low, so the sender slows down: normal under load" + (q.blue_drops ? ` (${n(q.blue_drops)} by BLUE, for flows that ignore it)` : "")]] : []),
    ...(q.ack_drops ? [[`ACK filter · ${name}`, q.ack_drops, "a TCP ACK made redundant by a newer one in the queue"]] : []),
  ]).sort((a, b) => (b[1] as number) - (a[1] as number));
  const drow = ([k, v, t]) => `<tr><td>${esc(k)}</td><td class=num>${n(v)}</td><td class="muted">${esc(t)}</td></tr>`;
  $("drops").innerHTML = "<tr><th>Reason</th><th class=num>Packets</th><th>Meaning</th></tr>" + all.map(drow).join("") +
    (aqm.length ? `<tr><th colspan=3>Shaping: dropped in the queues on purpose (not in the total above)</th></tr>` + aqm.map(drow).join("") : "");
  const fr = st.fragments;
  $("fragst").textContent = fr ? `IP fragments: ${n(fr.forwarded)} forwarded after their first one · ${n(fr.parked)} arrived before it (held) · ${n(fr.park_drops)} held and dropped · ${n(fr.split ?? 0)} packets split for a smaller MTU` + (fr.split_drops ? ` (${n(fr.split_drops)} lost: no buffer)` : "") : "";

  // System
  $("sys").innerHTML = rows([
    ["Version", esc(`${st.version} (${st.build ?? "?"}, ${st.arch})`)], ["Uptime", dur(st.uptime_s)],
    ["Kernel", esc(st.image?.source ?? "–")],
    ["Config", esc(st.config) + (st.store ? "" : ' · <span class="warn">no store: changes cannot be saved</span>')],
    ["Command line", esc(st.cmdline || "–")],
    ["Time (UTC)", st.time?.utc ? `${esc(st.time.utc.replace("T", " ").replace("Z", ""))}<br><span class="muted">NTP ${esc(st.time.server ?? "?")}, stratum ${st.time.stratum}, delay ${st.time.delay_ms} ms, every ${dur(st.time.poll_s)}${st.time.rate_ppm != null ? `, counter ${st.time.rate_ppm > 0 ? "+" : ""}${st.time.rate_ppm} ppm` : ""}${st.time.serve ? `<br>serving the networks: ${st.time.served} answered` : ""}</span>`
      : `not synced${st.time?.servers?.length ? " (NTP: " + st.time.servers.map(esc).join(", ") + ")" : " (no NTP servers)"}`],
    ["Watchdog", !st.watchdog ? "–" : !st.watchdog.enabled ? "off (watchdog=0)"
      : (st.watchdog.hardware ? `${esc(st.watchdog.hardware)} ${st.watchdog.hw_secs} s` : "software only") + " + cross-core check" +
        (st.watchdog.last_reset_by_watchdog ? ' · <span class="warn">last reset by the watchdog</span>' : "")],
    ["Packet pool", `${n(st.pool.free)} free of ${n(st.pool.capacity)}` + (st.pool.alloc_failures ? `, ${n(st.pool.alloc_failures)} failures` : "")],
    ["Heap", `${n(Math.round(st.heap.used / 1024))} KiB used, ${n(Math.round(st.heap.free / 1048576))} MiB free`],
    ["Password", { "boot argument": "from the boot argument mgmt_pass= (wins over the configured one)", config: "configured (stored as a hash)", none: "none: changes are disabled (serial CLI: config set mgmt.password = \"…\")" }[st.mgmt.password] ?? "–"],
    ["Randomness", esc(st.entropy ?? "–")],
    ["Upgrade", !st.mgmt.auth ? "disabled (no password)" : st.mgmt.upgrade ? (st.mgmt.persist ? "in RAM or stored" : "in RAM only (no store)") : "unavailable"]]);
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
  const nets = st.networks ?? [];
  $("ifnets").innerHTML = nets.length ? "<tr><th>Network</th><th>Port</th><th>VLAN</th><th>Address</th><th>Zone</th><th class=num>Clients</th></tr>" +
    nets.map((n) => `<tr><td>${esc(n.name)}</td><td>${esc(n.port ?? "lan0")}</td><td>${n.vlan || "untagged"}</td><td>${esc(n.ipv4)}${n.ipv6 ? `<br><span class="muted">${esc(n.ipv6)}${n.ra ? ` · ${n.ra.sent} RAs` : ""}</span>` : ""}</td><td>${esc(n.zone)}</td><td class=num>${n.dhcp ? n.leases : "no DHCP"}</td></tr>`).join("")
    : rows([["Networks", "none"]]);
  renderNetStatus();
  renderRuleHits();
  renderRouteTable();
  renderWgStatus();
  renderHostHits();
  renderMdnsStats();
  renderMdnsProxyStats();
}
