// The status tables several pages show (Interfaces, Shaping, WAN, Firewall, System), drawn in
// Preact from each /api/status: values are elements and text, never HTML strings.
import { render } from "preact";
import type { ComponentChildren } from "preact";
import { Kv } from "../components/statusline";
import { $, bits, bytes, dur, n } from "../lib/util";
import { ifRates } from "./overview";
import type { Queue, Status } from "../types/status";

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
type Row = [string, ComponentChildren];
const muted = (t: ComponentChildren) => <span class="muted">{t}</span>;
// Lines of text with <br> between them.
const lines = (xs: ComponentChildren[]) => xs.map((x, i) => <>{i ? <br /> : null}{x}</>);

function Interfaces({ st }: { st: Status }) {
  return <>
    <tr><th>Port</th><th>NIC</th><th>MAC</th><th>Link</th><th>Addresses</th><th class="num">RX</th><th class="num">TX</th><th class="num">Now in / out</th></tr>
    {st.interfaces.map((i) => {
      const r = ifRates[i.name];
      return <tr>
        <td><b>{i.name}</b>{i.vlan ? <><br />{muted(`VLAN ${i.vlan.id}, PCP ${i.vlan.pcp}`)}</> : null}</td>
        <td>{i.model}</td><td>{i.mac}</td>
        <td>{i.link === null ? "–" : i.link.up ? <span class="up">up {i.link.mbps} Mbit/s{i.link.full_duplex ? "" : " half"}</span> : <span class="down">down</span>}</td>
        <td>{i.addrs.length ? lines(i.addrs) : "–"}</td>
        <td class="num">{n(i.rx_packets)} pkts<br />{muted(bytes(i.rx_bytes))}
          {i.rx_no_buf ? <><br /><span class="warn">{n(i.rx_no_buf)} no buffer</span></> : null}
          {i.rx_missed ? <><br /><span class="warn">{n(i.rx_missed)} missed (NIC)</span></> : null}</td>
        <td class="num">{n(i.tx_packets)} pkts<br />{muted(bytes(i.tx_bytes))}</td>
        <td class="num">{r ? <>{bits(r.rx)}<br />{bits(r.tx)}</> : "–"}</td>
      </tr>;
    })}
  </>;
}

// The download is shaped where it arrives (WAN ingress stage); lan0's egress is then unshaped,
// so traffic between networks is not capped.
function Queues({ st }: { st: Status }) {
  const row = (name: string, what: string, q: Queue & { ack_drops?: number }) => <tr>
    <td>{name} {muted(`(${what})`)}</td>
    <td>{q.shaped_kbit === null ? "unshaped" : n(q.shaped_kbit) + " kbit/s"}
      {q.limit_bytes === undefined ? null : <><br />{muted(`limit ${bytes(q.limit_bytes)}${q.shaped_kbit ? `, ${Math.round(q.limit_bytes * 8 / q.shaped_kbit)} ms` : ""}`)}</>}</td>
    <td class="num">{n(q.sent)}</td>
    <td class="num">{n(q.dropped)}
      {q.ack_drops ? <><br />{muted(`${n(q.ack_drops)} redundant ACKs`)}</> : null}
      {q.overflow_drops ? <><br /><span class="muted" title="dropped because the queue was full (the rest: the AQM)">{n(q.overflow_drops)} queue full</span></> : null}</td>
    <td class="num">{n(q.ecn_marked)}</td>
    <td class="num">{n(q.backlog_packets)} pkts</td>
  </tr>;
  return <>
    <tr><th>Queue</th><th>Shaper</th><th class="num">Sent</th><th class="num">Dropped</th><th class="num">ECN marked</th><th class="num">Queued now</th></tr>
    {st.interfaces.map((i) => row(i.name + " egress", i === st.interfaces[0] ? "upload" : st.ingress ? "to the LAN, unshaped" : "download", i.qdisc))}
    {st.ingress ? row("wan0 ingress", "download", st.ingress) : null}
  </>;
}

function wanRows(st: Status): Row[] {
  const l = st.wan_lease, p = st.pppoe, wan = st.interfaces[0], v6 = st.wan_ipv6;
  const r: Row[] = [["Port", wan ? wan.name + (wan.link ? (wan.link.up ? ` · up ${wan.link.mbps} Mbit/s` : " · link down") : "") : "–"]];
  if (wan?.vlan) r.push(["VLAN", `${wan.vlan.id} (PCP ${wan.vlan.pcp})` + (st.vlan_drops ? ` · ${n(st.vlan_drops)} frames with the wrong tag` : "")]);
  if (l) {
    r.push(["Address", l.addr], ["Gateway", l.gateway ?? "–"], ["DNS servers", l.dns.join(", ") || "–"]);
    if (l.via) r.push(["Link", `${l.via}, MTU ${l.mtu}`]);
  } else r.push(["Lease", "none"]);
  if (p) r.push(["PPPoE", p.state + (p.sessions ? ` · ${n(p.sessions)} session(s)` : "") + (p.last_error ? ` · last: ${p.last_error}` : "")]);
  if (st.pppoe_drops) r.push(["PPPoE drops", n(st.pppoe_drops)]);
  if (v6) r.push(["IPv6", v6.source === "dhcpv6-pd"
    ? `prefix ${v6.prefix ?? "none"} (DHCPv6-PD ${v6.state}${v6.prefix ? `, valid ${v6.valid} s` : ""})${v6.addr ? ` · address ${v6.addr}` : ""} · router ${v6.gateway ?? "none"}` +
      `${v6.router_from ? ` (${v6.router_from === "ra" ? "from its RA" : "the PPPoE peer: no RA"})` : ""}${(v6.dns || []).length ? ` · DNS ${v6.dns.join(", ")}` : ""}`
    : `${v6.addr ?? ""} · router ${v6.gateway} (static)`]);
  if (p?.ipv6cp_offered) r.push(["IPv6", `offered by the access concentrator (${n(p.ipv6cp_offered)} IPv6CP request(s)), not used: IPv6 is off`]);
  return r;
}

function Drops({ st }: { st: Status }) {
  const dr = st.drop_reasons ?? {};
  // Outside the forwarder: a full queue (per queue), no buffer while splitting, a NIC refusing a
  // packet; "other" is whatever is left of the total (a full queue can drop more than one packet
  // per arrival).
  const queues: [string, Queue & { ack_drops?: number }][] = [...st.interfaces.map((i): [string, Queue] => [i.name + " egress", i.qdisc]),
    ...(st.ingress ? [["wan0 ingress", st.ingress] as [string, Queue]] : [])];
  const all: [string, number, string][] = [
    ...Object.entries(dr).map(([k, v]): [string, number, string] => [k, v as number, DROP_TEXT[k] ?? ""]),
    ...queues.filter(([, q]) => q.overflow_drops).map(([name, q]): [string, number, string] => [`queue full · ${name}`, q.overflow_drops, "the queue was at its packet or byte limit: dropped from the biggest flow"]),
    ...(st.fragments?.split_drops ? [["no buffer", st.fragments.split_drops, "packet pool empty while splitting a packet for a smaller MTU"] as [string, number, string]] : []),
    ...(st.tx_failed ? [["send failed", st.tx_failed as number, "the NIC refused a packet"] as [string, number, string]] : []),
  ].sort((a, b) => b[1] - a[1]);
  const rest = st.dropped - all.reduce((a, [, v]) => a + v, 0);
  if (rest > 0) all.push(["other", rest, "not counted by a reason above"]);
  // Dropped by design inside the queues, on the way out: not in the total.
  const aqm = queues.flatMap(([name, q]): [string, number, string][] => [
    ...(q.aqm_drops ? [[`AQM · ${name}`, q.aqm_drops, "CAKE dropped it to keep the queue's delay low, so the sender slows down: normal under load" + (q.blue_drops ? ` (${n(q.blue_drops)} by BLUE, for flows that ignore it)` : "")] as [string, number, string]] : []),
    ...(q.ack_drops ? [[`ACK filter · ${name}`, q.ack_drops, "a TCP ACK made redundant by a newer one in the queue"] as [string, number, string]] : []),
  ]).sort((a, b) => b[1] - a[1]);
  const row = ([k, v, t]: [string, number, string]) => <tr><td>{k}</td><td class="num">{n(v)}</td><td class="muted">{t}</td></tr>;
  return <>
    <tr><th>Reason</th><th class="num">Packets</th><th>Meaning</th></tr>
    {all.map(row)}
    {aqm.length ? <><tr><th colSpan={3}>Shaping: dropped in the queues on purpose (not in the total above)</th></tr>{aqm.map(row)}</> : null}
  </>;
}

const PASSWORD = { "boot argument": "from the boot argument mgmt_pass= (wins over the configured one)", config: "configured (stored as a hash)",
  none: "none: changes are disabled (serial CLI: config set mgmt.password = \"…\")" };
function sysRows(st: Status): Row[] {
  const t = st.time, w = st.watchdog;
  return [
    ["Version", `${st.version} (${st.build ?? "?"}, ${st.arch})`], ["Uptime", dur(st.uptime_s)],
    ["Kernel", st.image?.source ?? "–"],
    ["Config", <>{st.config}{st.store ? null : <> · <span class="warn">no store: changes cannot be saved</span></>}</>],
    ["Command line", st.cmdline || "–"],
    ["Time (UTC)", t?.utc
      ? <>{t.utc.replace("T", " ").replace("Z", "")}<br />{muted(<>
          NTP {t.server ?? "?"}, stratum {t.stratum}, delay {t.delay_ms} ms, every {dur(t.poll_s)}
          {t.rate_ppm != null ? `, counter ${t.rate_ppm > 0 ? "+" : ""}${t.rate_ppm} ppm` : ""}
          {t.serve ? <><br />serving the networks: {t.served} answered</> : null}</>)}</>
      : `not synced${t?.servers?.length ? " (NTP: " + t.servers.join(", ") + ")" : " (no NTP servers)"}`],
    ["Watchdog", !w ? "–" : !w.enabled ? "off (watchdog=0)"
      : <>{(w.hardware ? `${w.hardware} ${w.hw_secs} s` : "software only") + " + cross-core check"}{w.last_reset_by_watchdog ? <> · <span class="warn">last reset by the watchdog</span></> : null}</>],
    ["Packet pool", `${n(st.pool.free)} free of ${n(st.pool.capacity)}` + (st.pool.alloc_failures ? `, ${n(st.pool.alloc_failures)} failures` : "")],
    ["Heap", `${n(Math.round(st.heap.used / 1024))} KiB used, ${n(Math.round(st.heap.free / 1048576))} MiB free`],
    ["Password", PASSWORD[st.mgmt.password] ?? "–"],
    ["Randomness", st.entropy ?? "–"],
    ["Upgrade", !st.mgmt.auth ? "disabled (no password)" : st.mgmt.upgrade ? (st.mgmt.persist ? "in RAM or stored" : "in RAM only (no store)") : "unavailable"],
  ];
}

function Networks({ st }: { st: Status }) {
  const nets = st.networks ?? [];
  if (!nets.length) return <Kv rows={[["Networks", "none"]]} />;
  return <>
    <tr><th>Network</th><th>Port</th><th>VLAN</th><th>Address</th><th>Zone</th><th class="num">Clients</th></tr>
    {nets.map((x) => <tr>
      <td>{x.name}</td><td>{x.port ?? "lan0"}</td><td>{x.vlan || "untagged"}</td>
      <td>{x.ipv4}{x.ipv6 ? <><br />{muted(`${x.ipv6}${x.ra ? ` · ${x.ra.sent} RAs` : ""}`)}</> : null}</td>
      <td>{x.zone}</td><td class="num">{x.dhcp ? x.leases : "no DHCP"}</td>
    </tr>)}
  </>;
}

// Each poll: every table, whether its page is shown or not (they are small).
export function renderStatusCards(st: Status) {
  render(<Interfaces st={st} />, $("ifs"));
  render(<Queues st={st} />, $("qdiscs"));
  render(<Queues st={st} />, $("qdiscs2"));
  render(<Kv rows={wanRows(st)} />, $("wan"));
  render(<Drops st={st} />, $("drops"));
  render(<Kv rows={sysRows(st)} />, $("sys"));
  render(<Networks st={st} />, $("ifnets"));
}
