// The status tables several pages show (Interfaces, Shaping, WAN, Firewall, System), drawn in
// Preact from each /api/status: values are elements and text, never HTML strings.
import { render } from "preact";
import type { ComponentChildren } from "preact";
import { Kv } from "../components/statusline";
import { cfgOrig } from "../config";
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
        <td>{i.model}</td><td class="mono">{i.mac}</td>
        <td>{i.link === null ? "–" : i.link.up ? <span class="pill ok">{i.link.mbps} Mbit/s{i.link.full_duplex ? "" : " half"}</span> : <span class="pill bad">down</span>}</td>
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

// Number tiles (.stats): a value, its label, an optional line under it.
type Tile = [ComponentChildren, string, ComponentChildren?];
export const Tiles = ({ tiles, cls = "" }: { tiles: Tile[]; cls?: string }) =>
  <div class={"stats " + cls}>{tiles.map(([v, label, sub]) => <div><b>{v}</b><span>{label}{sub ? <><br />{sub}</> : null}</span></div>)}</div>;

// An address that wraps only after a colon or a dot, never inside a group.
const addr = (t: string) => t.split(/(?<=[:.])/).map((x, i) => <>{i ? <wbr /> : null}{x}</>);

// WAN: state, addresses and port as tiles; the details as rows under them.
function WanStatus({ st }: { st: Status }) {
  const l = st.wan_lease, p = st.pppoe, wan = st.interfaces[0], v6 = st.wan_ipv6, d = st.wan_dhcp;
  const up = !!l && (!wan?.link || wan.link.up);
  const mode = cfgOrig?.wan?.mode ?? (p ? "pppoe" : "dhcp");
  const how = { dhcp: "DHCP", pppoe: "PPPoE", static: "static address" }[mode] ?? mode;
  const tiles: Tile[] = [
    [<span class={up ? "up" : "down"}>{up ? "Online" : "Offline"}</span>, how,
      p ? `session ${p.state}` : !l ? (d ? `DHCP ${d.state}` : "no address") : undefined],
    [l ? addr(l.addr.replace(/\/32$/, "")) : "–", "IPv4 address", l?.gateway ? `gateway ${l.gateway}` : undefined],
  ];
  if (v6) tiles.push([addr(v6.prefix ?? v6.addr ?? "–"), v6.prefix ? "IPv6 prefix" : "IPv6 address",
    v6.source === "dhcpv6-pd" ? `DHCPv6-PD ${v6.state}` : "static"]);
  tiles.push([wan ? wan.name : "–", "Port",
    wan?.link ? (wan.link.up ? `up ${wan.link.mbps} Mbit/s${wan.link.full_duplex ? "" : " half"}` : "link down") : undefined]);
  const r: Row[] = [];
  if (l) {
    r.push(["DNS servers", l.dns.join(", ") || "–"]);
    if (l.via) r.push(["Link", `${l.via}, MTU ${l.mtu}`]);
  }
  if (p) r.push(["PPPoE", <>{p.state}{p.sessions ? ` · ${n(p.sessions)} session(s) since boot` : ""}
    {p.last_error ? <> · <span class="warn">last error: {p.last_error}</span></> : null}</>]);
  if (st.pppoe_drops) r.push(["PPPoE drops", n(st.pppoe_drops)]);
  if (mode === "dhcp" && d) r.push(["DHCP client", `${d.state} · ${n(d.sent)} sent, ${n(d.received)} received`
    + (d.naks ? `, ${n(d.naks)} NAK` : "") + (d.ignored ? `, ${n(d.ignored)} ignored` : "")]);
  if (wan?.vlan) r.push(["VLAN", `${wan.vlan.id} (PCP ${wan.vlan.pcp})` + (st.vlan_drops ? ` · ${n(st.vlan_drops)} frames with the wrong tag` : "")]);
  if (v6) r.push(["IPv6", v6.source === "dhcpv6-pd"
    ? <>{v6.prefix ? `prefix ${v6.prefix}, valid ${dur(v6.valid)}` : "no prefix yet"}{v6.addr ? ` · WAN address ${v6.addr}` : ""}
        <br />{muted(`router ${v6.gateway ?? "none"}${v6.router_from ? ` (${v6.router_from === "ra" ? "from its RA" : "the PPPoE peer: no RA"})` : ""}`
          + ((v6.dns || []).length ? ` · DNS ${v6.dns.join(", ")}` : ""))}</>
    : `${v6.addr ?? ""} · router ${v6.gateway} (static)`]);
  if (p?.ipv6cp_offered && !v6) r.push(["IPv6", `offered by the access concentrator (${n(p.ipv6cp_offered)} IPv6CP request(s)), not used: IPv6 is off`]);
  return <>
    <Tiles tiles={tiles} cls="addrs" />
    {r.length ? <table class="kv"><Kv rows={r} /></table> : null}
  </>;
}

// Dropped packets: totals as tiles; the reasons that happened as rows (meaning under the name, a
// bar for the share, biggest first); those still at zero on one line; shaping and fragments
// in sections of their own.
type Reason = [string, number, string];
function ReasonRows({ list }: { list: Reason[] }) {
  const top = Math.max(1, ...list.map(([, v]) => v));
  return <div class="tw"><table class="ctab reasons">
    {list.map(([k, v, t]) => <tr>
      <td><b>{k}</b>{t ? <div class="muted">{t}</div> : null}</td>
      <td class="share"><div class="fill"><i class="live" style={{ width: `${(100 * v / top).toFixed(1)}%` }}></i></div></td>
      <td class="num">{n(v)}</td>
    </tr>)}
  </table></div>;
}
function Drops({ st }: { st: Status }) {
  const dr = st.drop_reasons ?? {};
  // Outside the forwarder: a full queue (per queue), no buffer while splitting, a NIC refusing a
  // packet; "other" is whatever is left of the total (a full queue can drop more than one packet
  // per arrival).
  const queues: [string, Queue & { ack_drops?: number }][] = [...st.interfaces.map((i): [string, Queue] => [i.name + " egress", i.qdisc]),
    ...(st.ingress ? [["wan0 ingress", st.ingress] as [string, Queue]] : [])];
  const all: Reason[] = [
    ...Object.entries(dr).map(([k, v]): Reason => [k, v as number, DROP_TEXT[k] ?? ""]),
    ...queues.filter(([, q]) => q.overflow_drops).map(([name, q]): Reason => [`queue full · ${name}`, q.overflow_drops, "the queue was at its packet or byte limit: dropped from the biggest flow"]),
    ...(st.fragments?.split_drops ? [["no buffer", st.fragments.split_drops, "packet pool empty while splitting a packet for a smaller MTU"] as Reason] : []),
    ...(st.tx_failed ? [["send failed", st.tx_failed as number, "the NIC refused a packet"] as Reason] : []),
  ].sort((a, b) => b[1] - a[1]);
  const rest = st.dropped - all.reduce((a, [, v]) => a + v, 0);
  if (rest > 0) all.push(["other", rest, "not counted by a reason above"]);
  // Dropped by design inside the queues, on the way out: not in the total.
  const aqm = queues.flatMap(([name, q]): Reason[] => [
    ...(q.aqm_drops ? [[`AQM · ${name}`, q.aqm_drops, "CAKE dropped it to keep the queue's delay low, so the sender slows down: normal under load" + (q.blue_drops ? ` (${n(q.blue_drops)} by BLUE, for flows that ignore it)` : "")] as Reason] : []),
    ...(q.ack_drops ? [[`ACK filter · ${name}`, q.ack_drops, "a TCP ACK made redundant by a newer one in the queue"] as Reason] : []),
  ]).sort((a, b) => b[1] - a[1]);
  const seen = all.filter(([, v]) => v > 0), zero = all.filter(([, v]) => v === 0);
  const total = st.forwarded + st.dropped, onPurpose = aqm.reduce((a, [, v]) => a + v, 0), fr = st.fragments;
  return <>
    <Tiles tiles={[
      [n(st.forwarded), "forwarded"],
      [n(st.dropped), "dropped", total ? `${(100 * st.dropped / total).toFixed(2)} % of all` : undefined],
      [n(onPurpose), "dropped on purpose by shaping", "not in the dropped total"],
    ]} />
    {seen.length ? <ReasonRows list={seen} /> : <p class="hint">No packet dropped yet.</p>}
    {zero.length ? <p class="hint">None yet: {zero.map(([k, , t], i) => <>{i ? ", " : ""}<span title={t} class="tipword">{k}</span></>)}.</p> : null}
    {aqm.length ? <><h4>Shaping <span class="hint">dropped in the queues on purpose, so senders slow down</span></h4><ReasonRows list={aqm} /></> : null}
    {fr ? <><h4>IP fragments</h4>
      <Tiles tiles={[[n(fr.forwarded), "forwarded after their first"], [n(fr.parked), "arrived before it (held)"],
        [n(fr.park_drops), "held and dropped"], [n(fr.split ?? 0), "split for a smaller MTU", fr.split_drops ? `${n(fr.split_drops)} lost: no buffer` : undefined]]} /></> : null}
  </>;
}

const PASSWORD = { "boot argument": "from the boot argument mgmt_pass= (wins over the configured one)", config: "configured (stored as a hash)",
  none: "none: changes are disabled (serial CLI: config set mgmt.password = \"…\")" };
// System: version, uptime, time and kernel as tiles; the rest as rows.
function SysStatus({ st }: { st: Status }) {
  const t = st.time, w = st.watchdog;
  const tiles: Tile[] = [
    ["v" + st.version, "Version", `${st.build ?? "?"} · ${st.arch}`],
    [dur(st.uptime_s), "Uptime"],
    [t?.utc ? t.utc.slice(11, 19) : "not synced", "Time (UTC)", t?.utc ? t.utc.slice(0, 10) : undefined],
    [st.image?.source ?? "–", "Kernel", st.image?.trial ? <span class="warn">trial</span> : undefined],
  ];
  const r: Row[] = [
    ["Config", <>{st.config}{st.store ? null : <> · <span class="warn">no store: changes cannot be saved</span></>}</>],
    ["Command line", st.cmdline ? <span class="mono">{st.cmdline}</span> : "–"],
    ["NTP", t?.utc
      ? <>{t.server ?? "?"}, stratum {t.stratum}, delay {t.delay_ms} ms, every {dur(t.poll_s)}
          {t.rate_ppm != null ? `, counter ${t.rate_ppm > 0 ? "+" : ""}${t.rate_ppm} ppm` : ""}
          {t.serve ? <><br />{muted(`serving the networks: ${n(t.served)} answered`)}</> : null}</>
      : `not synced${t?.servers?.length ? " (NTP: " + t.servers.join(", ") + ")" : " (no NTP servers)"}`],
    ["Watchdog", !w ? "–" : !w.enabled ? "off (watchdog=0)"
      : <>{(w.hardware ? `${w.hardware} ${w.hw_secs} s` : "software only") + " + cross-core check"}{w.last_reset_by_watchdog ? <> · <span class="warn">last reset by the watchdog</span></> : null}</>],
    ["Packet pool", `${n(st.pool.free)} free of ${n(st.pool.capacity)}` + (st.pool.alloc_failures ? `, ${n(st.pool.alloc_failures)} failures` : "")],
    ["Heap", `${n(Math.round(st.heap.used / 1024))} KiB used, ${n(Math.round(st.heap.free / 1048576))} MiB free`],
    ["Password", PASSWORD[st.mgmt.password] ?? "–"],
    ["Randomness", st.entropy ?? "–"],
    ["Upgrade", !st.mgmt.auth ? "disabled (no password)" : st.mgmt.upgrade ? (st.mgmt.persist ? "in RAM or stored" : "in RAM only (no store)") : "unavailable"],
  ];
  return <><Tiles tiles={tiles} cls="addrs" /><table class="kv"><Kv rows={r} /></table></>;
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

// Shaping: upload and download as tiles (shaped rate, the WAN's rate now, the queue now).
function ShapeStatus({ st }: { st: Status }) {
  const wan = st.interfaces[0], r = wan && ifRates[wan.name];
  if (!wan) return null;
  const down = st.ingress ?? st.interfaces[1]?.qdisc;
  const tile = (q: Queue | undefined, now: number | undefined, what: string): Tile =>
    [q?.shaped_kbit ? bits(q.shaped_kbit * 1000) : "unshaped", what,
      <>{now === undefined ? "–" : bits(now)} now · {q ? `${n(q.backlog_packets)} queued` : "–"}</>];
  return <Tiles cls="addrs" tiles={[tile(wan.qdisc, r?.tx, "Upload, shaped at"), tile(down, r?.rx, "Download, shaped at")]} />;
}

// Each poll: every table, whether its page is shown or not (they are small).
export function renderStatusCards(st: Status) {
  render(<Interfaces st={st} />, $("ifs"));
  render(<Queues st={st} />, $("qdiscs"));
  render(<Queues st={st} />, $("qdiscs2"));
  render(<ShapeStatus st={st} />, $("shapest"));
  render(<WanStatus st={st} />, $("wan"));
  render(<Drops st={st} />, $("drops"));
  render(<SysStatus st={st} />, $("sys"));
  render(<Networks st={st} />, $("ifnets"));
}
