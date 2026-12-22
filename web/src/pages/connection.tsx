// Connection quality (docs/connection-quality.md): the pings now, the last 5 minutes, and the times an internet
// ping was slow, with their likely cause; its tile on the Overview.
import { render } from "preact";
import { $ } from "../lib/util";
import { placeTip, tipLines } from "./overview";
import type { ConnectionQuality, ConnectionEvent, ConnectionPing, Status } from "../types/status";

const N = 300; // samples, one a second (cpuload::HISTORY)

const CAUSE: Record<ConnectionEvent["cause"], [string, string]> = {
  "cpu": ["This router", "Its processor had no time left for packets."],
  "queue": ["This router's queue", "The pings waited inside the router. Check Traffic shaping."],
  "line-full": ["Line full", "Your line was nearly full and a queue built up outside the router. A slightly lower shaping rate avoids it."],
  "isp": ["Your line or ISP", "The ISP's gateway was slow or silent too, while your line had room."],
  "beyond": ["Beyond your ISP's gateway", "The gateway answered as usual: nothing at home to change."],
  "outside": ["Outside your home", "The ISP's gateway does not answer pings, so the ISP and the internet cannot be told apart."],
  "wan-down": ["Connection lost", "The router lost its internet connection."],
};

const ms = (us: number) => (us / 1000).toFixed(us < 10_000 ? 1 : 0) + " ms";
const now = (v: number | null | undefined) => v == null ? "–" : v < 0 ? "no reply" : ms(v);

const secs = (s: number) => s < 60 ? `${s} s` : `${Math.floor(s / 60)} min${s % 60 ? ` ${s % 60} s` : ""}`;

/** When it began, by this browser's clock: `at_s` is the router's uptime. */
export function when(at_s: number, uptime_s: number, today = new Date()): string {
  const d = new Date(today.getTime() - (uptime_s - at_s) * 1000);
  const t = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return d.toDateString() === today.toDateString() ? t : `${d.toLocaleDateString([], { day: "numeric", month: "short" })} ${t}`;
}

const Ping = ({ name, p }: { name: string; p: ConnectionPing }) => <div>
  <span class="muted">{name}</span> {p.worst_us ? <>{ms(p.usual_us)} → <b>{ms(p.worst_us)}</b></> : <b>no replies</b>}
  {p.worst_us && p.lost ? <span class="muted"> · {p.lost} lost</span> : null}
</div>;

/** `both`: the router watches IPv4 and IPv6, so one alone says something. */
function Row({ e, up, both, live }: { e: ConnectionEvent; up: number; both: boolean; live?: boolean }) {
  const [who, why] = CAUSE[e.cause] ?? [e.cause, ""];
  const only = both && !(e.v4 && e.v6) ? ` Only IPv${e.v4 ? 4 : 6} was affected.` : "";
  return <tr>
    <td class="when">{when(e.at_s, up)}<small>{live ? "now, " : ""}{secs(e.secs)}</small></td>
    <td class="pings">{e.v4 ? <Ping name="IPv4" p={e.v4} /> : null}{e.v6 ? <Ping name="IPv6" p={e.v6} /> : null}</td>
    <td><b>{who}</b><small>{why}{only}</small></td>
  </tr>;
}

// The popup under the mouse, as the Overview's charts have; drawn again with each new sample.
let map: { x: (i: number) => number; L: number; R: number; W: number; s: ConnectionQuality["history_us"] } | null = null;
let ev: PointerEvent | null = null;
function hover() {
  if (!ev || !map?.s.length || !$("connectionhair")) return;
  const { x, L, R, W, s } = map, r = $("connectionchart").getBoundingClientRect(), px = (ev.clientX - r.left) * W / r.width;
  const i = Math.max(0, Math.min(s.length - 1, Math.round((px - L) / (W - L - R) * (N - 1)) - (N - s.length)));
  const ago = s.length - 1 - i, [gw, v4, v6] = s[i], h = $("connectionhair"), lines: [string | null, string][] = [[null, ago ? `${ago} s ago` : "now"]];
  h.setAttribute("x1", x(i)); h.setAttribute("x2", x(i)); h.setAttribute("visibility", "visible");
  // Not asked (no IPv6 then): no line.
  if (v4 != null) lines.push(["var(--s1)", "IPv4: " + now(v4)]);
  if (v6 != null) lines.push(["var(--s4)", "IPv6: " + now(v6)]);
  if (gw != null) lines.push(["var(--s3)", "ISP's gateway: " + now(gw)]);
  if (lines.length === 1) lines.push([null, "no pings"]);
  tipLines($("connectiontip"), lines);
  placeTip($("connectiontip"), x(i), r, W);
}
function leave() {
  ev = null; $("connectiontip").hidden = true; $("connectionhair").setAttribute("visibility", "hidden");
}

function Chart({ quality, up }: { quality: ConnectionQuality; up: number }) {
  const s = quality.history_us, W = Math.max($("connectioncard").clientWidth - 34, 280), H = 220, L = 56, R = 6, T = 8, B = 20;
  const top = Math.max(20_000, ...s.flat().filter((v) => v != null)) * 1.1;
  // 20, 50, 100, 200, … ms.
  const e = 10 ** Math.floor(Math.log10(top)), max = [1, 2, 5, 10].find((m) => m * e >= top) * e;
  const x = (i: number) => L + (W - L - R) * (N - s.length + i) / (N - 1);
  const y = (v: number) => T + (H - T - B) * (1 - v / max);
  map = { x, L, R, W, s };
  // A line breaks where a reply is missing.
  const path = (k: 0 | 1 | 2) => s.map((p, i) => {
    const v = p[k], prev = i ? s[i - 1][k] : null;
    return v == null || v < 0 ? "" : `${prev == null || prev < 0 ? "M" : "L"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`;
  }).join("");
  const spans = [...(quality.current ? [quality.current] : []), ...quality.events]
    .map((v) => ({ id: v.id, a: s.length - 1 - (up - v.at_s), b: s.length - 1 - (up - v.at_s) + v.secs }))
    .filter((v) => v.b > 0);
  return <div class="chart"><svg id="connectionchart" onPointerMove={(e) => { ev = e; hover(); }} onPointerLeave={leave} viewBox={`0 0 ${W} ${H}`} style={{ height: `${H}px` }} role="img" aria-label="Ping to the gateway and the internet over the last 5 minutes">
    {spans.map((v) => <rect key={v.id} class="problemspan" x={x(Math.max(v.a, 0))} width={Math.max(x(v.b) - x(Math.max(v.a, 0)), 2)} y={T} height={H - T - B} />)}
    {[0, max / 2, max].map((v) => <><line class="grid" x1={L} x2={W - R} y1={y(v)} y2={y(v)} /><text x={L - 6} y={y(v) + 4} text-anchor="end">{v / 1000} ms</text></>)}
    <text x={L} y={H - 4}>5 min ago</text><text x={W - R} y={H - 4} text-anchor="end">now</text>
    <path d={path(0)} fill="none" stroke="var(--s3)" stroke-width="1.6" stroke-linejoin="round" />
    <path d={path(1)} fill="none" stroke="var(--s1)" stroke-width="2" stroke-linejoin="round" />
    <path d={path(2)} fill="none" stroke="var(--s4)" stroke-width="2" stroke-linejoin="round" />
    {s.map((p, i) => p[1] === -1 || p[2] === -1 ? <line key={i} class="lostping" x1={x(i)} x2={x(i)} y1={H - B - 8} y2={H - B} /> : null)}
    <line id="connectionhair" class="hair" y1={T} y2={H - B} visibility="hidden" />
  </svg><div id="connectiontip" class="tip" hidden></div></div>;
}

type State = { cls: string; text: string; short: string };
/** How the line is: a pill on the page, `short` on the Overview's tile. */
function stateOf(quality: ConnectionQuality): State {
  const last = quality.history_us[quality.history_us.length - 1] ?? [null, null, null];
  const [, v4, v6] = quality.usual_us, [, t4, t6] = quality.targets;
  if (!t4 && !t6) return { cls: "bad", text: "No internet connection", short: "Offline" };
  if (quality.current) return { cls: "bad", text: "Problem now", short: "Problem" };
  const silent = [[t4, v4, last[1]], [t6, v6, last[2]]].filter(([t, u, l]) => t && u == null && l === -1).map(([t]) => t);
  if (silent.length) return { cls: "", text: `${silent.join(" and ")} does not answer`, short: "No answer" };
  if ((t4 && v4 == null) || (t6 && v6 == null)) return { cls: "", text: "Learning the usual ping…", short: "Learning…" };
  return { cls: "ok", text: "Good", short: "Good" };
}

function Card({ quality, up }: { quality: ConnectionQuality | null | undefined; up: number }) {
  if (!quality) {
    return <><h3>Is it my line? <span class="pill">Off</span></h3>
      <p class="hint">When the internet feels slow, this shows where the problem likely was. Once a second the router pings your ISP and the internet, and lists when replies were slow or missing, for how long and the likely cause. Turn it on below.</p></>;
  }
  const last = quality.history_us[quality.history_us.length - 1] ?? [null, null, null];
  const [gw, v4, v6] = quality.usual_us, [, t4, t6] = quality.targets, state = stateOf(quality);
  // IPv6 stays in the legend while the chart still has some.
  const has6 = !!t6 || quality.history_us.some((h) => h[2] != null);
  const usual = (u: number | null) => u != null ? `, usually ${ms(u)}` : "";
  return <>
    <h3>Ping now <span class={`pill ${state.cls}`}>{state.text}</span></h3>
    <div class="stat">
      <div><b>{now(last[1])}</b> <span>internet, IPv4{usual(v4)}</span></div>
      {has6 ? <div><b>{now(last[2])}</b> <span>internet, IPv6{usual(v6)}</span></div> : null}
      <div><b>{now(last[0])}</b> <span>ISP's gateway{usual(gw)}</span></div>
    </div>
    <div class="legend"><span><i style="background:var(--s1)"></i>IPv4 ({t4 ?? "–"})</span>{has6 ? <span><i style="background:var(--s4)"></i>IPv6 ({t6 ?? "–"})</span> : null}<span><i style="background:var(--s3)"></i>ISP's gateway</span><span><i style="background:var(--bad)"></i>No reply</span><span>shaded: problem</span></div>
    <Chart quality={quality} up={up} />
  </>;
}

const KEPT = 50; // events the router keeps (connection_quality::EVENTS)

function Events({ quality, up }: { quality: ConnectionQuality; up: number }) {
  const both = !!quality.targets[1] && (!!quality.targets[2] || quality.history_us.some((h) => h[2] != null));
  return <>
    <h3>Connection problems</h3>
    {quality.events.length || quality.current ? <div class="tw"><table>
      <thead><tr><th>When</th><th>Ping</th><th>Likely cause</th></tr></thead>
      <tbody>{quality.current ? <Row e={quality.current} up={up} both={both} live /> : null}{quality.events.map((e) => <Row key={e.id} e={e} up={up} both={both} />)}</tbody>
    </table></div> : <p class="hint">None since the monitor started.</p>}
    <p class="hint">If something is slow while nothing shows here, look at that service's server or your own device.{quality.events.length >= KEPT ? <> The last {KEPT} are listed; older ones are in the <a href="#/logs">log</a>.</> : null}</p>
  </>;
}

function ConnectionTile({ quality, up }: { quality: ConnectionQuality; up: number }) {
  const s = stateOf(quality), last = quality.history_us[quality.history_us.length - 1] ?? [null, null, null], e = quality.events[0];
  return <><span>Internet<b><span class={s.cls === "ok" ? "up" : s.cls === "bad" ? "down" : ""}>{s.short}</span></b></span><b>{now(quality.targets[1] ? last[1] : last[2])}</b>
    <small>{e ? `last problem ${when(e.at_s, up)}` : "no problems seen"}</small></>;
}

let shown: Status | null = null;
/** The page's cards from the last status: only while visible, the chart needs its width. */
export function drawConnection() {
  if (!shown) return;
  const quality = shown.connection, up = shown.uptime_s;
  render(<Card quality={quality} up={up} />, $("connectioncard"));
  hover();
  $("connectionevents").hidden = !quality;
  render(quality ? <Events quality={quality} up={up} /> : null, $("connectionevents"));
}

export function renderConnection(st: Status) {
  shown = st;
  // Six tiles either way, so none is alone in a row; the time is on the System page too.
  $("connectiontile").hidden = !st.connection; $("timetile").hidden = !!st.connection;
  render(st.connection ? <ConnectionTile quality={st.connection} up={st.uptime_s} /> : null, $("connectiontile"));
  if (!$("connectioncard").closest(".page").hidden) drawConnection();
}
