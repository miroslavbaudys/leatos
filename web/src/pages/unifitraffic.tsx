// What went through a UniFi device over time (docs/unifi-devices.md §31): all of it, one port or one Wi-Fi network.
// From GET /api/unifi/traffic, asked for while it is shown.
import { useRef, useState } from "preact/hooks";
import { api } from "../api";
import { when } from "../components/signalchart";
import { bits } from "../lib/util";
import type { UnifiStep, UnifiTraffic } from "../types/status";
import { placeTip, tipLines } from "./overview";
import { Seg } from "./traffic";

const RANGES: [string, string][] = [["1", "24 hours"], ["7", "7 days"], ["30", "30 days"]];
const REFRESH_MS = 60_000, EMPTY_MS = 10_000, HOUR = 3600, DAY = 24 * HOUR;
const DOWN = "var(--s1)", UP = "var(--s2)";

/** From `from` seconds ago on, for `len` s; bit/s down, up: average, highest. */
export interface FlowBar { from: number; len: number; avg: [number, number]; high: [number, number] }

/** The steps of so many days. In 30 days four hours are one bar, by the clock here: `now` in ms. */
export function barsOf(steps: UnifiStep[], days: number, now: number): FlowBar[] {
  const len = days === 1 ? 300 : HOUR, near = steps.filter((s) => s[0] < days * DAY);
  if (days < 30) return near.map(([from, , d, u, hd, hu]) => ({ from, len: Math.min(len, Math.max(from, 1)), avg: [d, u], high: [hd, hu] }));
  const all = new Map<number, UnifiStep[]>();
  for (const s of near) {
    const t = new Date(now - s[0] * 1000);
    t.setHours(t.getHours() - t.getHours() % 4, 0, 0, 0);
    const list = all.get(t.getTime());
    if (list) list.push(s); else all.set(t.getTime(), [s]);
  }
  return [...all].map(([at, list]) => {
    const secs = Math.max(1, list.reduce((n, s) => n + s[1], 0)), from = (now - at) / 1000;
    const avg = (k: 2 | 3) => list.reduce((n, s) => n + s[k] * s[1], 0) / secs, high = (k: 4 | 5) => Math.max(...list.map((s) => s[k]));
    return { from, len: Math.min(4 * HOUR, from), avg: [avg(2), avg(3)], high: [high(4), high(5)] };
  });
}

/** The highest speed of it and when; k: 0 down, 1 up. */
export const highest = (bars: FlowBar[], k: 0 | 1) => bars.reduce<FlowBar | null>((a, b) => b.high[k] > (a?.high[k] ?? 0) ? b : a, null);

const period = (b: FlowBar) => `${when(b.from)}–${when(b.from - b.len).split(" ").at(-1)}`;

/** Full hours or midnights, as seconds ago. */
function marks(days: number, narrow: boolean): [number, string][] {
  const out: [number, string][] = [], now = Date.now(), t = new Date(now), every = days === 1 ? (narrow ? 6 : 3) : days === 7 ? 1 : narrow ? 7 : 3;
  if (days === 1) t.setHours(t.getHours() - t.getHours() % every, 0, 0, 0); else t.setHours(0, 0, 0, 0);
  for (;;) {
    const ago = (now - t.getTime()) / 1000;
    if (ago > days * DAY) return out;
    out.push([ago, days === 1 ? t.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : t.toLocaleDateString([], days === 7 ? { weekday: "short" } : { day: "numeric", month: "short" })]);
    if (days === 1) t.setHours(t.getHours() - every); else t.setDate(t.getDate() - every);
  }
}

/** Download above the zero line, upload below it: solid the average, light the highest. No bar: not known. */
function Chart({ bars, days, width, label }: { bars: FlowBar[]; days: number; width: number; label: string }) {
  const W = Math.max(width, 260), H = 220, L = 74, R = 4, T = 10, B = 24, span = days * DAY;
  const tops = [0, 1].map((k) => Math.max(0, ...bars.map((b) => b.high[k as 0 | 1]))), top = Math.max(1000, ...tops);
  const e = 10 ** Math.floor(Math.log10(top)), tick = [1, 2, 4, 6, 8, 10].find((m) => m * e >= top) * e / 4;
  const above = Math.max(1, Math.ceil(tops[0] / tick)), below = Math.max(1, Math.ceil(tops[1] / tick));
  const y = (v: number) => T + (H - T - B) * (above - v / tick) / (above + below), x = (ago: number) => L + (W - L - R) * (1 - Math.min(ago, span) / span);
  const svg = useRef<SVGSVGElement>(null), tip = useRef<HTMLDivElement>(null), [at, setAt] = useState<number | null>(null);
  const leave = () => { setAt(null); tip.current.hidden = true; };
  const hover = (ev: PointerEvent) => {
    const box = svg.current.getBoundingClientRect(), px = (ev.clientX - box.left) * W / box.width, i = bars.findIndex((b) => px >= x(b.from) && px < x(b.from - b.len));
    if (i < 0) return leave();
    const b = bars[i];
    setAt(i);
    tipLines(tip.current, [[null, period(b)], [DOWN, `Download ${bits(b.avg[0])}, highest ${bits(b.high[0])}`], [UP, `Upload ${bits(b.avg[1])}, highest ${bits(b.high[1])}`]]);
    placeTip(tip.current, (x(b.from) + x(b.from - b.len)) / 2, box, W);
  };
  const path = (of: "avg" | "high", k: 0 | 1) => bars.filter((b) => b[of][k] > 0).map((b) => {
    const a = x(b.from), w = Math.max(x(b.from - b.len) - a - (days === 1 ? 0 : 1), 0.8), v = Math.max(Math.abs(y(b[of][k]) - y(0)), 0.5);
    return `M${a.toFixed(1)} ${y(0).toFixed(1)}h${w.toFixed(1)}v${(k ? v : -v).toFixed(1)}h${(-w).toFixed(1)}z`;
  }).join("");
  const ticks = Array.from({ length: above + below + 1 }, (_, i) => (i - below) * tick), sel = at === null ? null : bars[at];
  return <div class="chart"><svg ref={svg} style={{ height: `${H}px` }} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={label} onPointerMove={hover} onPointerLeave={leave}>
    {ticks.map((v) => <><line class="grid" x1={L} x2={W - R} y1={y(v)} y2={y(v)} /><text x={L - 8} y={y(v) + 4} text-anchor="end">{v ? bits(Math.abs(v)).replace(/\.0(?= )/, "") : "0"}</text></>)}
    {([[DOWN, 0], [UP, 1]] as [string, 0 | 1][]).map(([fill, k]) => <><path d={path("high", k)} style={{ fill }} opacity=".35" /><path d={path("avg", k)} style={{ fill }} /></>)}
    {marks(days, W < 520).filter(([ago]) => x(ago) > L + 14 && x(ago) < W - 18).map(([ago, text]) => <text x={x(ago)} y={H - 5} text-anchor="middle">{text}</text>)}
    {sel && <rect x={x(sel.from)} y={T} width={Math.max(x(sel.from - sel.len) - x(sel.from), 1)} height={H - T - B} style={{ fill: "var(--fg)" }} opacity=".12" />}
  </svg><div ref={tip} class="tip" hidden></div></div>;
}

const state = { mac: "", of: "all", days: "1", got: null as UnifiTraffic | null, error: "", askedMs: 0, asking: 0 };
/** Shows this port or network of the device from now on. */
export function pickFlow(mac: string, of: string) {
  if (state.mac !== mac) state.days = "1";
  Object.assign(state, { mac, of, got: null, askedMs: 0 });
}
async function load(draw: () => void) {
  const mine = ++state.asking, { mac, of, days } = state;
  state.askedMs = Date.now();
  try {
    const { r, j } = await api("GET", `/api/unifi/traffic?mac=${encodeURIComponent(mac)}&of=${encodeURIComponent(of)}${days === "1" ? "&range=day" : ""}`);
    if (mine !== state.asking) return; // something else was chosen meanwhile
    state.error = r.ok ? "" : j.error;
    if (r.ok && j.steps) state.got = j;
  } catch { if (mine === state.asking) state.error = "The router does not answer."; }
  if (mine === state.asking) draw();
}

const BANDS: Record<string, string> = { ng: "2.4 GHz", na: "5 GHz", "6e": "6 GHz" };
/** `id` as the router names it: "all", "3", "na Home", "mesh na". */
export function flowName(id: string, all: string, port: (n: number) => string): string {
  if (id === "all") return all;
  if (/^\d+$/.test(id)) return port(Number(id));
  const [, a, b] = /^(\S+) (.*)$/s.exec(id) ?? [, id, ""];
  return a === "mesh" ? `Mesh link · ${BANDS[b] ?? b}` : `${b || "no name"} · ${BANDS[a] ?? a}`;
}

export function TrafficCard({ mac, ap, port, width, draw }: { mac: string; ap: boolean; port: (n: number) => string; width: number; draw: () => void }) {
  if (state.mac !== mac) pickFlow(mac, "all");
  const { got, of, days, error } = state, set = (f: Partial<typeof state>) => { Object.assign(state, f, { got: null, askedMs: 0 }); draw(); };
  if (!document.hidden && Date.now() - state.askedMs >= (got?.steps.length ? REFRESH_MS : EMPTY_MS)) load(draw);
  // An access point's own ports carry what its Wi-Fi does.
  const known = (got?.of ?? []).filter((id) => !ap || !/^\d+$/.test(id)), ids = [...new Set(["all", ...known, of])];
  const name = (id: string) => flowName(id, ap ? "All Wi-Fi" : "All ports", port), n = Number(days);
  const bars = got ? barsOf(got.steps, n, Date.now()) : [], [open, setOpen] = useState(false);
  return <div class="card" id="unififlow"><div class="cardhead"><h3>Traffic</h3></div>
    <div class="trbar"><Seg label="Period" opts={RANGES} value={days} pick={(d) => set({ days: d })} />
      {ids.length > 1 && <label class="flowof">Show <select value={of} onChange={(e) => set({ of: (e.currentTarget as HTMLSelectElement).value })}>{ids.map((id) => <option key={id} value={id}>{name(id)}</option>)}</select></label>}</div>
    {error ? <p class="msg err">{error}</p> : !got ? <p class="hint">Loading…</p>
      : !bars.length ? <p class="hint">Nothing recorded {of === "all" ? "yet: it starts with the device's next reports, within a minute" : "for it in this period"}.</p>
      : <>
        <div class="legend"><span><i style={{ background: DOWN }}></i>Download</span><span><i style={{ background: UP }}></i>Upload</span><span>solid: average, light: highest</span></div>
        <Chart bars={bars} days={n} width={width} label={`Traffic of ${name(of)} over the last ${RANGES.find((r) => r[0] === days)[1]}`} />
        <p class="uhigh">Highest: {([0, 1] as (0 | 1)[]).map((k) => { const b = highest(bars, k), arrow = <i class={k ? "aup" : "adown"}>{k ? "↑" : "↓"}</i>;
          return <><span class="nowrap">{arrow} {b ? <>{bits(b.high[k])} <small>{when(b.from)}</small></> : "nothing"}</span> </>; })}</p>
        <details onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}><summary>Show as a table</summary>{open && <div class="tw"><table>
          <thead><tr>{["Time", "Download", "Highest", "Upload", "Highest"].map((h, i) => <th class={i ? "num" : undefined}>{h}</th>)}</tr></thead>
          <tbody>{[...bars].reverse().map((b) => <tr key={b.from}><td>{period(b)}</td>{[b.avg[0], b.high[0], b.avg[1], b.high[1]].map((v) => <td class="num">{bits(v)}</td>)}</tr>)}</tbody></table></div>}</details>
      </>}
    <p class="hint">{ap ? "Download goes to the clients, upload comes from them." : "Download goes out of the port, away from the router; upload comes in. All ports: without the one to the router; what goes from one port to another counts as both."} A gap: the device did not report. {got && !got.saved && "Kept in memory only: a restart of the router clears it. "}How long it is kept: <a href="#/unifi/settings">Settings</a>. Which device used the internet: <a href="#/traffic">Traffic</a>.</p>
  </div>;
}
