// Traffic per device (docs/traffic.md): all of it over time, and the devices, each opening its
// own chart. From GET /api/traffic, asked for while open.
import { render } from "preact";
import { useRef, useState } from "preact/hooks";
import { api, subscribe } from "../api";
import { ask } from "../components/dialogs";
import { multiSelect } from "../components/multiselect";
import { $ } from "../lib/util";
import { findClient } from "./clients";
import { ClientName, devicePage, managed, nameOf, nameText } from "../components/clientname";
import { placeTip, tipLines } from "./overview";
import type { Config } from "../types/config";
import type { Status, TrafficReport } from "../types/status";

const RANGES: [string, string][] = [["day", "24 hours"], ["week", "7 days"], ["month", "30 days"]];
const REFRESH_MS = 60_000, EMPTY_MS = 5_000;

/** `dev`: the opened one. */
type Filter = { range: string; net: string; dev: string | null };
export const shown: Filter = { range: "day", net: "", dev: null };
/** The recorded networks of the config: offered with or without traffic. */
let recorded: string[] = [];
let report: TrafficReport | null = null, failed = "", timer = null, visible = false, asking = 0, asked = 0, busy = false, unifi = false;

/** Decimal units, as ISPs count. */
export const amount = (b: number) => {
  for (const [f, u] of [[1e12, "TB"], [1e9, "GB"], [1e6, "MB"], [1e3, "kB"]] as [number, string][]) {
    if (b >= f) { const v = b / f; return v.toFixed(v < (f >= 1e9 ? 100 : 10) ? 1 : 0) + " " + u; }
  }
  return b > 0 ? "<1 kB" : "0";
};

type Dev = TrafficReport["devices"][number];
/** The status, for the names, and the names last drawn. */
let st: Status | null = null, drawn = "";
/** What the router calls it: a hostname, or without one the MAC address. */
const told = ([name, , mac]: Dev) => name === mac ? undefined : name;
const called = (d: Dev) => d[2] && nameOf(st, d[2], told(d)) || d[0];
// One line per name and network: a phone makes up a new address now and then. A UniFi device of
// this router is told apart by its address: two of a model have the same hostname.
const devKey = (d: Dev) => JSON.stringify(d[2] && managed(st, d[2]) ? [d[2]] : [called(d), d[1]]);

interface Cell { step: number; key: string; dev: Dev; net: string; down: number; up: number }
const cellsOf = (r: TrafficReport): Cell[] => {
  const keys = r.devices.map(devKey);
  return r.cells.map(([step, d, down, up]) => ({ step, key: keys[d], dev: r.devices[d], net: r.devices[d][1], down, up }));
};

const dayName = (d: Date, short: boolean) => d.toLocaleDateString([], short ? { weekday: "short" } : { day: "numeric", month: "short" });
const hm = (d: Date) => d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
/** When a step was, on the axis or (`long`) in full. */
function stepName(r: TrafficReport, i: number, long = false): string {
  // No time yet: only the last step holds anything.
  if (r.start == null) return i === r.steps - 1 ? "since start" : "";
  const ms = r.hours_per_step * 3600_000, a = new Date(r.start * 1000 + i * ms), b = new Date(a.getTime() + ms);
  if (r.hours_per_step === 24) return dayName(a, false);
  if (r.hours_per_step === 1) return long ? `${hm(a)}–${hm(b)}` : hm(a);
  return long ? `${dayName(a, true)} ${hm(a)}–${hm(b)}` : dayName(a, true);
}

interface Sum { key: string; dev: Dev; net: string; down: number; up: number }
function perDevice(cells: Cell[]): Sum[] {
  const m = new Map<string, Sum>();
  for (const c of cells) {
    let g = m.get(c.key);
    if (!g) m.set(c.key, g = { key: c.key, dev: c.dev, net: c.net, down: 0, up: 0 });
    g.down += c.down; g.up += c.up;
  }
  return [...m.values()].sort((a, b) => b.down + b.up - a.down - a.up);
}

function set(f: Partial<Filter>) { Object.assign(shown, f); draw(); }

export function Seg({ label, opts, value, pick }: { label: string; opts: [string, string][]; value: string; pick: (v: string) => void }) {
  return <div class="seg" role="group" aria-label={label}>
    {opts.map(([v, t]) => <button type="button" key={v} aria-pressed={v === value} onClick={() => pick(v)}>{t}</button>)}
  </div>;
}

const DOWN = "var(--s1)", UP = "var(--s2)";
/** A step: bytes down, up. */
type Bar = [number, number];
function barsOf(cells: Cell[], steps: number): Bar[] {
  const bars = Array.from({ length: steps }, (): Bar => [0, 0]);
  for (const c of cells) if (bars[c.step]) { bars[c.step][0] += c.down; bars[c.step][1] += c.up; }
  return bars;
}

/** Download above the zero line, upload below it, on one scale. */
function Chart({ r, bars, H, label }: { r: TrafficReport; bars: Bar[]; H: number; label: string }) {
  const W = Math.max(($("traffic").clientWidth || 800) - 38, 260), L = 58, R = 4, T = 10, B = 24, n = bars.length;
  const tops = [0, 1].map((k) => Math.max(...bars.map((b) => b[k]))), top = Math.max(1000, ...tops);
  const e = 10 ** Math.floor(Math.log10(top)), tick = [1, 2, 3, 4, 6, 8, 10].find((m) => m * e >= top) * e / 2;
  const above = Math.max(1, Math.ceil(tops[0] / tick)), below = Math.ceil(tops[1] / tick);
  const y = (v: number) => T + (H - T - B) * (above - v / tick) / (above + below), bw = (W - L - R) / n, w = Math.min(bw - 3, 26);
  const ticks = Array.from({ length: above + below + 1 }, (_, i) => (i - below) * tick);
  const svg = useRef<SVGSVGElement>(null), tip = useRef<HTMLDivElement>(null), [at, setAt] = useState<number | null>(null);
  const leave = () => { setAt(null); tip.current.hidden = true; };
  const hover = (ev: PointerEvent) => {
    const box = svg.current.getBoundingClientRect(), i = Math.floor(((ev.clientX - box.left) * W / box.width - L) / bw);
    if (!(i >= 0 && i < n)) return leave();
    setAt(i);
    tipLines(tip.current, [[null, stepName(r, i, true)], [DOWN, `Download ${amount(bars[i][0])}`], [UP, `Upload ${amount(bars[i][1])}`]]);
    placeTip(tip.current, L + bw * (i + 0.5), box, W);
  };
  const every = r.hours_per_step === 6 ? 4 : r.steps === 24 ? (W < 520 ? 6 : 3) : (W < 520 ? 10 : 5);
  return <div class="chart"><svg ref={svg} style={{ height: `${H}px` }} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={label} onPointerMove={hover} onPointerLeave={leave}>
    {ticks.map((v) => <><line class="grid" x1={L} x2={W - R} y1={y(v)} y2={y(v)} /><text x={L - 8} y={y(v) + 4} text-anchor="end">{amount(Math.abs(v))}</text></>)}
    {bars.map((b, i) => [DOWN, UP].map((fill, k) => b[k] > 0
      ? <rect key={`${i} ${k}`} x={L + bw * i + (bw - w) / 2} y={k ? y(0) : y(b[0])} width={w} height={Math.max(Math.abs(y(b[k]) - y(0)), 0.5)} style={{ fill }} /> : null))}
    {bars.map((_, i) => i % every ? null
      : <text key={i} x={L + bw * (i + (r.hours_per_step === 6 ? 2 : 0.5))} y={H - 5} text-anchor="middle">{stepName(r, i)}</text>)}
    {at === null ? null : <rect x={L + bw * at} y={T} width={bw} height={H - T - B} style={{ fill: "var(--fg)" }} opacity=".07" />}
  </svg><div ref={tip} class="tip" hidden></div></div>;
}

function List({ r, cells }: { r: TrafficReport; cells: Cell[] }) {
  const sums = perDevice(cells);
  const max = Math.max(1, ...sums.map((g) => g.down + g.up)), width = (v: number) => ({ width: `${v / max * 100}%` });
  if (!sums.length) return <p class="hint">Nothing in this period.</p>;
  return <>{sums.map((g) => {
    const open = shown.dev === g.key, [name, , mac] = g.dev;
    return <div key={g.key}>
      <button type="button" class="use" aria-expanded={open} onClick={() => set({ dev: open ? null : g.key })}>
        <span class="nm"><b>{mac ? <ClientName st={st} mac={mac} told={told(g.dev)} none={mac} /> : name}</b><small>{g.net}</small></span>
        <span class="v"><span>↓ {amount(g.down)}</span><span>↑ {amount(g.up)}</span></span>
        <span class="track"><i class="down" style={width(g.down)}></i><i class="up" style={width(g.up)}></i></span>
      </button>
      {open ? <div class="usemore">
        <Chart r={r} bars={barsOf(cells.filter((c) => c.key === g.key), r.steps)} H={160} label={`Traffic of ${mac && nameText(st, mac, told(g.dev)) || name} over time`} />
        {g.net === "wireguard" ? <a href="#/wireguard">Open in WireGuard</a>
          : g.net ? <a href="#/clients" onClick={() => findClient(name)}>Open in Clients</a> : null}
        {mac && managed(st, mac) && <> · <a href={devicePage(mac)}>Open in UniFi devices</a></>}
      </div> : null}
    </div>;
  })}</>;
}

function Page({ r }: { r: TrafficReport }) {
  const all = cellsOf(r), nets = [...new Set([...recorded, ...all.map((c) => c.net).filter((x) => x).sort()])];
  const cells = all.filter((c) => !shown.net || c.net === shown.net), bars = barsOf(cells, r.steps);
  const [down, up] = bars.reduce(([d, u], b) => [d + b[0], u + b[1]], [0, 0]);
  return <>
    {r.on ? null : <p class="hint">Not recorded any more: this is what was counted before.</p>}
    <div class="trbar">
      <Seg label="Period" opts={RANGES} value={shown.range} pick={(range) => { shown.range = range; load(); }} />
      {nets.length > 1 || shown.net ? <Seg label="Network" opts={[["", "All networks"], ...nets.map((x): [string, string] => [x, netName(x)])]} value={shown.net}
        pick={(net) => set({ net, dev: null })} /> : null}
    </div>
    <div class="card">
      <div class="sum">
        <div><span><i style={{ background: DOWN }}></i>Downloaded</span><b>{amount(down)}</b></div>
        <div><span><i style={{ background: UP }}></i>Uploaded</span><b>{amount(up)}</b></div>
      </div>
      <Chart r={r} bars={bars} H={220} label="Traffic over time" />
      <details><summary>Show as a table</summary><div class="tw"><table>
        <thead><tr><th>Time</th><th class="num">Downloaded</th><th class="num">Uploaded</th></tr></thead>
        <tbody>{bars.map((b, i) => b[0] || b[1] ? <tr key={i}><td>{stepName(r, i, true)}</td><td class="num">{amount(b[0])}</td><td class="num">{amount(b[1])}</td></tr> : null)}</tbody>
      </table></div></details>
    </div>
    <div class="card"><h3>Devices</h3><p class="hint">Click a device to see when it used the connection.{unifi && <> How busy a switch port or an access point was: on its page in <a href="#/unifi">UniFi devices</a>.</>}</p><List r={r} cells={cells} /></div>
  </>;
}

const names = (r: TrafficReport) => r.devices.map((d) => called(d) + devKey(d)).join();
const netName = (x: string) => x === "wireguard" ? "WireGuard" : x;

function draw() {
  const r = report;
  drawn = r ? names(r) : "";
  render(!r ? <div class="card"><p class="hint">{failed || "Loading…"}</p></div>
    : !r.on && !r.cells.length ? <div class="card"><h3>Traffic is not recorded <span class="pill">Off</span></h3>
      <p class="hint">Turn it on below to see which devices use the internet connection.</p></div>
    : r.on && !r.cells.length ? <div class="card"><h3>Traffic is being recorded <span class="pill ok"><i class="dot up"></i>On</span></h3>
      <p class="hint">Nothing counted yet: the first devices show up here in a few seconds.</p></div>
    : <Page r={r} />, $("traffic"));
}

async function load() {
  const mine = ++asking;
  asked = Date.now(); busy = true;
  draw();
  try {
    const { r, j } = await api("GET", `/api/traffic?range=${shown.range}&tz=${-new Date().getTimezoneOffset()}`);
    if (mine !== asking) return; // another period was chosen meanwhile
    if (r.ok) { report = j; failed = ""; } else failed = r.status === 404 ? "This router's version does not record traffic." : j.error;
  } catch { failed = "The router does not answer."; }
  if (mine === asking) busy = false;
  draw();
}
// Just switched on or off (the status says so), or still empty: not a minute until it shows.
subscribe("status", (s) => {
  unifi = !!s.unifi?.devices?.length;
  st = s;
  if (visible && report && names(report) !== drawn) draw();
  if (!visible || busy || !report || !s.traffic) return;
  if (s.traffic.on !== report.on || report.on && !report.cells.length && Date.now() - asked >= EMPTY_MS) load();
});

/** The page is shown or left. */
export function openTraffic(on: boolean) {
  visible = on;
  clearInterval(timer);
  timer = on ? setInterval(() => { if (!document.hidden) load(); }, REFRESH_MS) : null;
  if (on) load();
}
window.addEventListener("resize", () => { if (visible && report) draw(); });

$("trafficclear").onclick = async () => {
  if (!(await ask("Delete the traffic history?", "Everything recorded so far is deleted. This cannot be undone.", "Delete", true))) return;
  let text = "The router does not answer.";
  try { const { r, j } = await api("POST", "/api/traffic/clear"); text = r.ok ? "Deleted." : j.error; } catch { /* said above */ }
  $("trafficmsg").textContent = text;
  load();
};

// ---- settings
export function renderTrafficSkip(c: Config) {
  const names = [...(c.network ?? []).map((n) => n.name), ...(c.wireguard ? ["wireguard"] : [])];
  const chosen = c.traffic?.exclude ?? [];
  recorded = names.filter((n) => !chosen.includes(n));
  if (visible) draw();
  const items = [...new Set([...names, ...chosen])].map((n): [string, string] => [n, netName(n)]);
  const m = multiSelect({ key: "exclude", items, chosen });
  m.dataset.path = "traffic.exclude";
  $("trafficskip").replaceChildren(m);
}
export function readTrafficSkip(c: Config) {
  const skip = [...$("trafficskip").querySelectorAll("input[type=checkbox]:checked")].map((e: HTMLInputElement) => e.value);
  const t = { ...c.traffic };
  if (skip.length) t.exclude = skip; else delete t.exclude;
  if (t.keep_days === 30) delete t.keep_days;
  // All defaults: left out, an older kernel refuses the section.
  if (t.enabled || t.exclude || t.keep_days) c.traffic = t; else delete c.traffic;
}
