// A value over the last hours or days, coloured by access point: a Wi-Fi client's signal, one line per stay, or how
// busy a channel was.
import { useRef } from "preact/hooks";
import { placeTip, tipLines } from "../pages/overview";

/** In this order green and orange, alike to some, are never neighbours; more access points than that share a grey. */
export const COLORS = ["var(--s1)", "var(--s2)", "var(--s4)", "var(--s3)"];
const HOURS = [1, 2, 4, 8, 12, 24, 48, 96, 168, 336, 744];
/** Below this the page calls a signal weak. */
export const WEAK = -75;

/** A time so many seconds ago, with its day unless that is today. */
export function when(ago: number): string {
  const d = new Date(Date.now() - ago * 1000), t = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return d.toDateString() === new Date().toDateString() ? t : `${d.toLocaleDateString([], { day: "numeric", month: "short" })} ${t}`;
}

export interface Line { ap: string; signals?: [number, number][] }
interface Axis { top: number; low: number; lines: [number, string][]; unit: string; label: string }
const SIGNAL: Axis = { top: -30, low: -95, lines: [[-40, "-40"], [-60, "-60"], [WEAK, `weak ${WEAK}`], [-90, "-90"]], unit: "dBm", label: "Signal over the last" };

export function SignalChart({ stays, name, color, width, axis = SIGNAL }: { axis?: Axis; stays: Line[]; name: (ap: string) => string; color: (ap: string) => string; width: number }) {
  const svg = useRef<SVGSVGElement>(null), hair = useRef<SVGLineElement>(null), tip = useRef<HTMLDivElement>(null);
  const points = stays.flatMap((s) => (s.signals ?? []).map(([ago, dbm]) => ({ ago, dbm, s })));
  if (!points.length) return <p class="hint">No signal reported yet.</p>;
  const oldest = Math.max(...points.map((p) => p.ago)), hours = HOURS.find((h) => h * 3600 >= oldest) ?? 744;
  const length = hours === 1 ? "1 hour" : hours > 24 ? `${hours / 24} days` : `${hours} hours`;
  const W = Math.max(width, 280), H = 220, L = 62, R = 8, T = 8, B = 20, span = hours * 3600;
  const x = (ago: number) => L + (W - L - R) * (1 - Math.min(ago, span) / span);
  const y = (dbm: number) => T + (H - T - B) * (axis.top - Math.max(axis.low, Math.min(axis.top, dbm))) / (axis.top - axis.low);
  const hover = (e: PointerEvent) => {
    const r = svg.current.getBoundingClientRect(), px = (e.clientX - r.left) * W / r.width;
    const p = points.reduce((a, b) => Math.abs(x(b.ago) - px) < Math.abs(x(a.ago) - px) ? b : a), h = hair.current;
    h.setAttribute("x1", String(x(p.ago))); h.setAttribute("x2", String(x(p.ago))); h.setAttribute("visibility", "visible");
    tipLines(tip.current, [[null, when(p.ago)], [color(p.s.ap), `${name(p.s.ap)}: ${p.dbm} ${axis.unit}`]]);
    placeTip(tip.current, x(p.ago), r, W);
  };
  const leave = () => { tip.current.hidden = true; hair.current.setAttribute("visibility", "hidden"); };
  return <div class="chart"><svg ref={svg} viewBox={`0 0 ${W} ${H}`} style={{ height: `${H}px` }} role="img" onPointerMove={hover} onPointerLeave={leave}
    aria-label={`${axis.label} ${length}; the table below has the same per access point`}>
    {axis.lines.map(([v, text]) => <><line class="grid" x1={L} x2={W - R} y1={y(v)} y2={y(v)} /><text x={L - 6} y={y(v) + 4} text-anchor="end">{text}</text></>)}
    <text x={L} y={H - 4}>{length} ago</text><text x={W - R} y={H - 4} text-anchor="end">now</text>
    {stays.map((s) => { const p = s.signals ?? [];
      return p.length === 1 ? <circle cx={x(p[0][0])} cy={y(p[0][1])} r="4" fill={color(s.ap)} />
        : <path d={p.map(([ago, v], i) => `${i ? "L" : "M"}${x(ago).toFixed(1)} ${y(v).toFixed(1)}`).join("")} fill="none" stroke={color(s.ap)} stroke-width="2" stroke-linejoin="round" />; })}
    <line ref={hair} class="hair" y1={T} y2={H - B} visibility="hidden" />
  </svg><div ref={tip} class="tip" hidden></div></div>;
}
