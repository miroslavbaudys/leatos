// DNS page: its Status card, blocking (blocklists), local names ([[dns.host]]).
import { render } from "preact";
import { api, ensureLogin } from "../api";
import { EditTable, FormFoot, List, Move, OpenTable, Picks, Remove, Text, island, listText, openLast, openWith } from "../components/edittable";
import type { Row } from "../components/edittable";
import { Kv, statusLine } from "../components/statusline";
import { cfgOrig, setp, updatePending } from "../config";
import { $, bytes, n } from "../lib/util";
import { netItems, netNames } from "./networks";
import { status } from "../status";
import type { DotServer, Dns, Status } from "../types/status";
import type { Config, DnsBlocklist, DnsHost } from "../types/config";

// ================= Status =================
export function renderDnsStatus(st: Status) {
  render(<DnsStatus st={st} />, $("dnsst"));
}
// The answers as tiles, the cache as a bar, the upstream servers as a table (a row each; the
// TLS cipher on hover), the rest as short lines.
function DnsStatus({ st }: { st: Status }) {
  const d = st.dns, l = st.wan_lease;
  const views = cfgOrig?.dns?.views === "firewall" ? "by the firewall" : "all networks see all";
  const local = <>DHCP host names, reservations and {n((cfgOrig?.dns?.host ?? []).length)} record(s), as <i>name</i>.{cfgOrig?.dns?.domain ?? "home.arpa"}; {views}</>;
  if (!d) return <Kv rows={[["Upstream", l?.dns?.length ? l.dns.join(", ") : "none (no WAN lease)"], ["Local names", local]]} />;
  const asked = d.cache_hits + d.forwarded;
  const tiles: [string, number, string?][] = [
    ["answered locally", d.local], ["from the cache", d.cache_hits, asked ? `${Math.round(100 * d.cache_hits / asked)} % of non-local` : undefined],
    ["forwarded", d.forwarded], ["special-use names", d.special ?? 0],
    ...(d.hidden ? [["hidden from the asking network", d.hidden] as [string, number]] : []),
    ...(d.cached_failures ? [["recent failures from the cache", d.cached_failures] as [string, number]] : []),
  ];
  // One row per upstream: how the resolver uses it, and its TLS connection.
  const servers = d.servers ?? [], tls = d.tls ?? [];
  const dot = (ip: string) => tls.find((t) => t.server.split("#")[0].replace(/^\[(.*)\](:\d+)?$/, "$1").replace(/^([\d.]+):\d+$/, "$1") === ip);
  return <>
    <div class="stats">{tiles.map(([label, v, sub]) => <div><b>{n(v)}</b><span>{label}{sub ? <><br />{sub}</> : null}</span></div>)}</div>
    {d.cache ? <DnsCache d={d} /> : null}
    <h4>Upstream servers <span class="hint">({d.source})</span></h4>
    {servers.length ? <div class="tw"><table>
      <tr><th>Server</th><th>Use</th><th class="num" title="usual time to an answer (median of the last 9)">Response</th><th class="num">Queries</th><th class="num">Answers</th><th class="num" title="times it stopped answering and was skipped for a while">Went down</th>
        {tls.length ? <><th>TLS</th><th class="num">Connects</th><th class="num" title="connections that failed">Failures</th></> : null}</tr>
      {servers.map((u) => <tr>
        <td class="mono">{dot(u.ip)?.server ?? u.ip}</td>
        <td><span class={"pill" + (u.down_ms !== null ? " bad" : u.preferred ? " ok" : "")} title={u.down_ms !== null ? `tried again in ${Math.ceil(u.down_ms / 1000)} s` : undefined}>{u.down_ms !== null ? "down" : u.preferred ? "preferred" : "standby"}</span></td>
        <td class="num">{u.rtt_ms === null ? "–" : `${u.rtt_ms} ms`}</td><td class="num">{n(u.asked)}</td><td class="num">{n(u.answered)}</td><td class="num">{n(u.failures)}</td>
        {tls.length ? <DotCells t={dot(u.ip)} /> : null}
      </tr>)}
    </table></div> : <p class="hint">none{d.source === "WAN lease" ? " (no WAN lease)" : ""}</p>}
    {servers.length > 1 ? <p class="hint">{n(d.hedged)} question(s) also sent to a second server (the first was slow) · {n(d.failovers)} passed on (a server failed) · {n(d.copies)} copied to compare the speed · preferred server changed {n(d.switches)} time(s)</p> : null}
    <Kv rows={[["Local names", local],
      ["Over TCP", d.tcp ? `${n(d.tcp.queries)} queries · ${n(d.tcp.accepted)} connections (${n(d.tcp.open)} open${d.tcp.evicted ? `, ${n(d.tcp.evicted)} cut to free a slot` : ""})` : "off"],
      ...(d.upstream_tcp ? [["Truncated answers", `${n(d.upstream_tcp.retries)} asked again over TCP · ${n(d.upstream_tcp.answers)} whole`
        + (d.upstream_tcp.fallbacks ? ` · ${n(d.upstream_tcp.fallbacks)} given truncated (TCP failed)` : "")] as [string, string]] : [])]} />
  </>;
}
// A server's TLS connection, one line: the cipher and the last error on hover; an error turns
// the state red.
function DotCells({ t }: { t?: DotServer }) {
  if (!t) return <><td></td><td></td><td></td></>;
  return <>
    <td title={[t.tls, t.error && "last error: " + t.error].filter(Boolean).join("\n") || undefined}>
      <span class={"pill" + (t.error ? " bad" : t.state === "open" ? " ok" : "")}>{t.state}{t.error ? " !" : ""}</span>{t.tls?.includes("resumed") ? <span class="muted"> resumed</span> : null}</td>
    <td class="num">{n(t.connects)}</td><td class="num">{n(t.failures)}</td>
  </>;
}
// The DNS cache's fill: live entries answer, stale ones only when the upstream fails
// (serve-stale), expired ones wait to be evicted or replaced. Live evictions mean the cache is
// too small.
function DnsCache({ d }: { d: Dns }) {
  const c = d.cache, held = c.live + c.stale + c.expired, pct = (v: number) => (100 * v / c.limit).toFixed(1) + "%";
  return <div class="dnscache">
    <div class="qhead"><span>Cache: {n(held)} of {n(c.limit)} entries ({Math.round(100 * held / c.limit)} %)</span><span class="muted">{bytes(c.bytes)}</span></div>
    <div class="fill" title={`live · stale · expired, of ${n(c.limit)}`}><i class="live" style={{ width: pct(c.live) }}></i><i class="stale" style={{ width: pct(c.stale) }}></i><i class="dead" style={{ width: pct(c.expired) }}></i></div>
    <div class="muted" title="stale = expired, answered only when the upstream fails (serve-stale); expired = past that too, kept until evicted or replaced">
      <span style={{ color: "var(--s3)" }}>■</span> {n(c.live)} live · <span style={{ color: "var(--s4)" }}>■</span> {n(c.stale)} stale · ■ {n(c.expired)} expired
      {" · "}{n(c.evictions)} evicted to make room{c.live_evictions ? <>, <span class="warn">{n(c.live_evictions)} before their TTL ran out</span> (cache too small?)</> : ""}
    </div>
  </div>;
}

// ================= Upstream servers =================
// dns.upstreams: `ip[:port][#name]` each (crates/config Upstream::parse), as a row of fields; an
// IPv6 address with a port is written [addr]:port. A row not edited keeps its text as saved.
export interface Upstream { ip: string; port: string; name: string }
export function parseUpstream(s: string): Upstream {
  const [addr, name = ""] = s.split("#", 2) as [string, string?];
  const v6 = /^\[([^\]]*)\](?::(\d*))?$/.exec(addr);
  if (v6) return { ip: v6[1], port: v6[2] ?? "", name };
  const parts = addr.split(":");
  return parts.length === 2 ? { ip: parts[0], port: parts[1], name } : { ip: addr, port: "", name };
}
export function joinUpstream(u: Upstream): string {
  const ip = u.ip.trim().replace(/^\[(.*)\]$/, "$1"), port = u.port.trim(), name = u.name.trim();
  return (port ? (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`) : ip) + (name ? "#" + name : "");
}
const PROVIDERS: [string, string, string[]][] = [
  ["Cloudflare", "cloudflare-dns.com", ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]],
  ["Quad9", "dns.quad9.net", ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"]],
  ["Google", "dns.google", ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"]],
];
const ups = new List<string>(
  (s) => parseUpstream(s ?? ""),
  (f, o) => {
    const u = { ip: f.ip, port: f.port, name: f.name };
    // Unchanged: the text as saved ("[2606:…]#name" stays, not rewritten as "2606:…#name").
    if (typeof o === "string") { const p = parseUpstream(o); if (p.ip === u.ip && p.port === u.port && p.name === u.name) return o; }
    return joinUpstream(u);
  });
ups.draw = island(() => $("dnsups"), () =>
  <EditTable list={ups} head={["Server address", "Port", "Certificate name", ""]} path={(_, i) => `dns.upstreams[${i}]`} empty="None: the WAN's servers are used.">
    {() => <>
      <td><Text k="ip" placeholder="1.1.1.1" size={24} spellcheck={false} /></td>
      <td><Text k="port" placeholder="default" size={6} /></td>
      <td><Text k="name" placeholder="cloudflare-dns.com" size={22} spellcheck={false} /></td>
      <td style={{ whiteSpace: "nowrap" }}><Move d={-1} /><Move d={1} /> <Remove /></td>
    </>}
  </EditTable>);
export function renderUpstreams(list: string[]) { ups.set(list); }
export function readUpstreams(): string[] {
  return (ups.loaded ? ups.values() : cfgOrig?.dns?.upstreams ?? []).filter((x) => x && x !== "#");
}
$("addup").onclick = () => {
  ups.add("", false);
  [...$("dnsups").querySelectorAll('[data-key="ip"]')].at(-1)?.focus();
  updatePending();
};
render(<>{[["", "Use a provider…"], ...PROVIDERS.map(([p]) => [p, p])].map(([v, t]) => <option value={v}>{t}</option>)}</>, $("dnspreset"));
$("dnspreset").onchange = () => {
  const sel = $("dnspreset") as HTMLSelectElement, p = PROVIDERS.find(([x]) => x === sel.value);
  sel.value = "";
  if (!p) return;
  // New rows (not "as loaded"), so a provider's list reads back in its own form.
  ups.rows.value = [];
  for (const ip of p[2]) ups.add(`${ip}#${p[1]}`, false);
  updatePending();
};

// ================= DNS blocking =================
// st.dns.block: null when off; sources[0] = the config's own names, then one per
// [[dns.blocklist]] (docs/dns-blocklists.md §6).
const ago = (s) => s === null || s === undefined ? "–" : s < 90 ? `${s} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${(s / 3600).toFixed(1)} h` : `${Math.round(s / 86400)} d`;
export function blockStatus(b: Dns["block"]) {
  render(<Kv rows={b ? [
    ["Entries", `${n(b.names)} blocked · ${n(b.allow_names)} allowed · ${bytes(b.bytes)}`],
    ["Queries", `${n(b.blocked)} blocked (${n(b.blocked_cname)} by a CNAME) · ${n(b.allowed)} let through by "never block"` + (b.by_network.length ? " · " + b.by_network.map((x) => `${x.name} ${n(x.blocked)}`).join(", ") : "")],
    ...(b.build ? [["Last build", `${n(b.build.ms)} ms in ${n(b.build.steps)} step(s); longest step ${n(b.longest_step_us)} µs (download ${n(b.longest_fetch_us)}, build ${n(b.longest_build_us)})`] as [string, string]] : []),
    ...(b.stored ? [["Saved set", b.stored] as [string, string]] : []),
  ] : [["State", "off: no list and no name saved"]]} />, $("blockst"));
  $("blockupdate").disabled = !(b?.sources?.length > 1);
  const nets = [...netNames(), ...(cfgOrig?.wireguard ? ["wireguard"] : [])];
  const sel = $("blocknet");
  if (sel.dataset.nets !== nets.join()) {
    render(<>{nets.map((x) => <option>{x}</option>)}</>, sel);
    sel.dataset.nets = nets.join();
  }
}
// A saved list's state (by URL); a new one says "not saved".
function ListState({ url }: { url: string }) {
  const l = (status.value?.dns?.block?.sources ?? []).slice(1).find((x) => x.name === url.trim());
  if (!l) return <span class="muted">not saved</span>;
  return <>
    {l.state === "stored" ? "saved copy" : l.state.replace("_", " ")}{l.error ? <> <span class="muted">· {l.error}</span></> : ""}
    <br /><span class="muted">{n(l.blocks)} names{l.allows ? `, ${n(l.allows)} allowed` : ""}{l.ignored ? `, ${n(l.ignored)} line${l.ignored === 1 ? "" : "s"} ignored` : ""}, {bytes(l.bytes)}
      {" · "}{l.last_ok_secs_ago === null ? "never loaded" : "loaded " + ago(l.last_ok_secs_ago) + " ago"}{l.next_in_secs === null ? "" : ", next in " + ago(l.next_in_secs)} · {n(l.hits)} hits</span>
  </>;
}
// ---- [[dns.blocklist]] rows (by index: dns.blocklist[1].url) and [dns.block].
const networks = (f: { networks: string[] }, o: { networks?: string[] }) => { if (f.networks.length) o.networks = f.networks; else delete o.networks; };
const blocklists = new List<DnsBlocklist>(
  (l) => ({ url: l.url ?? "", networks: l.networks ?? [] }),
  (f, o) => { o.url = f.url.trim(); networks(f as any, o); return o; });
// By index, as the router's validation names them.
const blockPath = (r: Row<DnsBlocklist>) => `dns.blocklist[${blocklists.rows.value.indexOf(r)}]`;
// A URL as host and path, without the scheme (the whole URL on hover).
const shortUrl = (u: string) => u.trim().replace(/^https:\/\//, "");
blocklists.draw = island(() => $("blocklists"), () =>
  <OpenTable list={blocklists} head={["List", "Networks", "State"]} path={blockPath} empty="No lists."
    summary={(r) => <>
      <td class="oname mono" title={r.f.url.trim()}>{shortUrl(r.f.url) || <i class="muted">new list</i>}</td>
      <td>{listText(r.f.networks.map((x: string) => x === "wireguard" ? "WireGuard peers" : x), <span class="muted">all</span>)}</td>
      <td><ListState url={r.f.url} /></td>
    </>}
    form={() => <>
      <div class="form">
        <label class="wide">URL (HTTPS)<Text k="url" placeholder="https://big.oisd.nl/" spellcheck={false} /></label>
        <label>Networks<Picks k="networks" items={netItems($("wgon").checked)} empty="All networks and peers" all="All networks and peers" /></label>
      </div>
      <FormFoot what="list" />
    </>} />);
export function renderBlock(c: Config) {
  const blk = c.dns?.block ?? {};
  $("blockdeny").value = (blk.deny ?? []).join("\n");
  $("blockallow").value = (blk.allow ?? []).join("\n");
  $("blockreply").value = blk.reply ?? "null";
  $("blockrefresh").value = blk.refresh_hours ?? "";
  renderBlocklists(c.dns?.blocklist ?? []);
}
export function renderBlocklists(list: DnsBlocklist[]) { blocklists.set(list); }
export function readBlocklists(): DnsBlocklist[] {
  return blocklists.loaded ? blocklists.values() : cfgOrig?.dns?.blocklist ?? [];
}
// [dns.block] from the fields, defaults left out (as the router writes it).
export function readBlock(c: Config) {
  const lines = (id) => $(id).value.split(/[\s,]+/).filter((x) => x);
  const blk = { ...(c.dns?.block ?? {}) };
  const deny = lines("blockdeny"), allow = lines("blockallow");
  if (deny.length) blk.deny = deny; else delete blk.deny;
  if (allow.length) blk.allow = allow; else delete blk.allow;
  if ($("blockreply").value !== "null") blk.reply = $("blockreply").value; else delete blk.reply;
  const r = $("blockrefresh").value.trim();
  if (r !== "" && Number(r) !== 24) blk.refresh_hours = Number(r); else delete blk.refresh_hours;
  setp(c, "dns.block", Object.keys(blk).length ? blk : undefined);
  const bl = readBlocklists();
  setp(c, "dns.blocklist", bl.length ? bl : undefined);
}
$("addblocklist").onclick = () => {
  blocklists.add({ url: "" });
  openLast(blocklists, "blocklists", "url");
  updatePending();
};
const blockSay = statusLine(() => $("blockmsg"), "hint");
$("blockupdate").onclick = async () => {
  if (!(await ensureLogin())) return;
  try {
    const { r, j } = await api("POST", "/api/dns/block/update");
    blockSay(j.ok ? "Fetching every list: the table shows how it goes." : `Refused (${r.status}): ${j.error}`);
  } catch (e) { blockSay("Request failed: " + e); }
};
async function blockTest() {
  const name = $("blockname").value.trim();
  if (!name) return;
  if (!(await ensureLogin())) return;
  try {
    const q = `name=${encodeURIComponent(name)}` + ($("blocknet").value ? `&network=${encodeURIComponent($("blocknet").value)}` : "");
    const { j } = await api("GET", "/api/dns/block/test?" + q);
    blockSay(j.error ? j.error
      : j.verdict === "blocked" ? <><b>{j.name}</b>: blocked for {j.network} by {j.source === "dns.block" ? "“Always block”" : j.source} (entry <code>{j.rule}</code>{j.subdomains ? " and its subdomains" : ", exact"}{j.cname ? <>; its CNAME leads to <code>{j.cname}</code></> : ""})</>
      : j.verdict === "allowed" ? <><b>{j.name}</b>: listed, but allowed for {j.network} (“Never block” or a list's exception wins)</>
      : <><b>{j.name}</b>: not blocked for {j.network}</>);
  } catch (e) { blockSay("Request failed: " + e); }
}
$("blocktest").onclick = blockTest;
$("blockname").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); blockTest(); } });

// ---- Local DNS names (docs/dns-views.md): [[dns.host]], by index (as the router's validation
// names them: dns.host[2].name).
// Queries each saved name answered (/api/status dns.hosts), by name and address as saved; "–"
// for names not saved yet.
function HostHits({ name, ip }: { name: string; ip: string }) {
  const h = (status.value?.dns?.hosts ?? []).find((x) => x.name.toLowerCase() === name.trim().toLowerCase() && x.ip === ip.trim());
  return <>{h ? n(h.hits) : "–"}</>;
}
const hosts = new List<DnsHost>(
  (h) => ({ name: h.name ?? "", ip: h.ip ?? "", networks: h.networks ?? [] }),
  (f, o) => { o.name = f.name.trim(); o.ip = f.ip.trim(); networks(f as any, o); return o; });
const hostPath = (r: Row<DnsHost>) => `dns.host[${hosts.rows.value.indexOf(r)}]`;
hosts.draw = island(() => $("dnshosts"), () =>
  <OpenTable list={hosts} head={["Name", "Address", "Answered to", "Hits"]} num={["Hits"]} path={hostPath} empty="None."
    summary={(r) => <>
      <td class="oname">{r.f.name.trim() || <i class="muted">new name</i>}</td>
      <td class="mono">{r.f.ip.trim() || "–"}</td>
      <td>{listText(r.f.networks, <span class="muted">by DNS views</span>)}</td>
      <td class="num"><HostHits name={r.f.name} ip={r.f.ip} /></td>
    </>}
    form={() => <>
      <div class="form">
        <label>Name<Text k="name" placeholder="nas" spellcheck={false} /></label>
        <label>Address<Text k="ip" placeholder="192.168.1.10" spellcheck={false} /></label>
        <label>Answered to<Picks k="networks" items={netItems()} empty="By DNS views" all="By DNS views" /></label>
      </div>
      <FormFoot what="name" />
    </>} />);
export function renderHosts(list: DnsHost[]) { hosts.set(list); }
export function readHosts(): DnsHost[] {
  return hosts.loaded ? hosts.values() : cfgOrig?.dns?.host ?? [];
}
// Before saving: names outside the local domains override public names.
export function renderHostWarn(c: Config) {
  const doms = [c.dns?.domain ?? "home.arpa", ...(c.network ?? []).map((x) => x.domain).filter((d) => d)].map((d) => d.toLowerCase());
  const out = [];
  for (const h of c.dns?.host ?? []) {
    const name = (h.name ?? "").toLowerCase();
    if (!name.includes(".") || doms.some((d) => name === d || name.endsWith("." + d))) continue;
    out.push(h.networks?.length
      ? `${h.name}: not in a local domain, so it overrides the public name on ${h.networks.join(", ")}. Devices that check DNSSEC for it refuse the local answer.`
      : `${h.name}: not in a local domain, so it overrides a public name: check the networks that get it (the router refuses it for everyone).`);
  }
  render(<>{out.map((m) => <p class="hint warn">{m}</p>)}</>, $("dnshostwarn"));
}
$("adddnshost").onclick = () => {
  hosts.add({ name: "", ip: "" });
  openLast(hosts, "dnshosts", "name");
  updatePending();
};

// The router refused a setting: its list or name opens.
export function openDnsIssues(paths: string[]) { openWith(blocklists, blockPath, paths); openWith(hosts, hostPath, paths); }
