// Overview: CPU load per core, temperature, memory and throughput charts (SVG drawn from numbers
// only, as strings); the tables and the latency card in Preact.
import { render } from "preact";
import { $, bits, bytes, n } from "../lib/util";
import { page } from "../nav";
import type { Status } from "../types/status";

// ================= CPU load per core =================
// cpu.cores[c] = samples [busy, datapath, service] in permille, oldest
// first, one per second. Stacked from the bottom: datapath, services,
// other (the rest of busy: IRQs, timers, the executor).
export let cpuCores = [], cpuEv = [], cpuInterval = 1;
const pct = (p) => (p / 10).toFixed(1) + " %";
function cpuChart(c) {
  if (!$("cpu" + c)) {
    const box = document.createElement("div");
    render(<>
      <div class="stat"><div><b>Core {c}</b><span id={"cpumhz" + c}></span></div><div><b id={"cpunow" + c}>–</b> <span>last second</span></div>
        <div><b id={"cpuavg" + c}>–</b> <span id={"cpuavgl" + c}>average</span></div></div>
      <div class="chart"><svg id={"cpu" + c} role="img" aria-label={`CPU load of core ${c} over the last 5 minutes`}></svg><div id={"cputip" + c} class="tip" hidden></div></div>
    </>, box);
    $("cpucharts").append(box);
    $("cpu" + c).addEventListener("pointermove", (ev) => cpuHover(c, ev));
    $("cpu" + c).addEventListener("pointerleave", () => {
      cpuEv[c] = null; $("cputip" + c).hidden = true;
      const h = $("hair" + c); if (h) h.setAttribute("visibility", "hidden");
    });
  }
  return $("cpu" + c);
}
export function drawCpu(c) {
  const svg = cpuChart(c), s = cpuCores[c] || [], N = 300;
  const W = Math.max(svg.clientWidth, 200), H = cpuCores.length > 1 ? 110 : 150, L = 40, R = 6, T = 8, B = 20;
  svg.style.height = H + "px";
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const x = (i) => L + (W - L - R) * (N - s.length + i) / (N - 1);
  const y = (v) => T + (H - T - B) * (1 - Math.min(v, 1000) / 1000);
  let g = "";
  for (const v of [0, 500, 1000]) {
    g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${v / 10} %</text>`;
  }
  g += `<text x="${L}" y="${H - 4}">5 min ago</text><text x="${W - R}" y="${H - 4}" text-anchor="end">now</text>`;
  if (s.length >= 2) {
    const pts = (f) => s.map((d, i) => `${x(i).toFixed(1)},${y(f(d)).toFixed(1)}`);
    const dp = pts((d) => d[1]), sv = pts((d) => d[1] + d[2]), tot = pts((d) => Math.max(d[0], d[1] + d[2]));
    const x0 = x(0).toFixed(1), xn = x(s.length - 1).toFixed(1), y0 = y(0);
    const band = (top, bottom) => `M${top.join("L")}L${bottom.slice().reverse().join("L")}Z`;
    g += `<path d="M${x0},${y0}L${dp.join("L")}L${xn},${y0}Z" fill="var(--s1)" fill-opacity=".16"/>`;
    g += `<path d="${band(sv, dp)}" fill="var(--s2)" fill-opacity=".16"/>`;
    g += `<path d="${band(tot, sv)}" fill="var(--s3)" fill-opacity=".16"/>`;
    for (const [p, col] of [[tot, "--s3"], [sv, "--s2"], [dp, "--s1"]]) {
      g += `<polyline points="${p.join(" ")}" fill="none" stroke="var(${col})" stroke-width="2" stroke-linejoin="round"/>`;
    }
  } else {
    g += `<text x="${(L + W) / 2}" y="${H / 2}" text-anchor="middle">collecting…</text>`;
  }
  g += `<line id="hair${c}" class="hair" y1="${T}" y2="${H - B}" visibility="hidden"/>`;
  svg.innerHTML = g;
  svg.cpuMap = { x, L, R, W, N };
  if (cpuEv[c]) cpuHover(c, cpuEv[c]);
}
export function tipLines(tip, lines) {
  tip.replaceChildren(...lines.map(([color, text]) => {
    const d = document.createElement("div");
    if (color) { const k = document.createElement("i"); k.style.background = color; d.append(k); }
    d.append(text);
    return d;
  }));
  tip.hidden = false;
}
export function placeTip(tip, hx, r, W) {
  const left = hx * r.width / W;
  tip.style.left = (left + 12 + tip.offsetWidth > r.width ? left - 12 - tip.offsetWidth : left + 12) + "px";
}
function cpuHover(c, ev) {
  cpuEv[c] = ev;
  const svg = $("cpu" + c), m = svg.cpuMap, s = cpuCores[c] || [];
  if (!m || !s.length) return;
  const r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) * m.W / r.width;
  const i = Math.max(0, Math.min(s.length - 1, Math.round((px - m.L) / (m.W - m.L - m.R) * (m.N - 1)) - (m.N - s.length)));
  const [busy, dp, sv] = s[i], hx = m.x(i), ago = s.length - 1 - i;
  const h = $("hair" + c);
  h.setAttribute("x1", hx); h.setAttribute("x2", hx); h.setAttribute("visibility", "visible");
  const tip = $("cputip" + c);
  tipLines(tip, [[null, `core ${c}, ` + (ago ? `${ago} s ago` : "last second")], ["var(--s1)", "Datapath: " + pct(dp)],
    ["var(--s2)", "Services: " + pct(sv)], ["var(--s3)", "Other: " + pct(Math.max(busy - dp - sv, 0))], [null, "Total: " + pct(busy)]]);
  placeTip(tip, hx, r, m.W);
}
window.addEventListener("resize", () => { cpuCores.forEach((_, c) => drawCpu(c)); drawRate(); drawLine("temp"); drawLine("mem"); });
// Single-series charts over the last 5 minutes, one sample per cpu.interval_s
// (temperature, memory): lines[id] = {s, lo, hi, axis(v), tip(v), label, color}.
const lines: Record<string, any> = {}, lineEv = {};
export function drawLine(id) {
  const svg = $(id + "chart"), o = lines[id];
  if (!o || page !== "") return;
  const s = o.s, N = 300, { lo, hi } = o;
  const W = Math.max(svg.clientWidth, 200), H = cpuCores.length > 1 ? 110 : 150, L = 56, R = 6, T = 8, B = 20;
  svg.style.height = H + "px";
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const x = (i) => L + (W - L - R) * (N - s.length + i) / (N - 1);
  const y = (v) => T + (H - T - B) * (1 - (v - lo) / (hi - lo));
  let g = "";
  for (const v of [lo, (lo + hi) / 2, hi]) g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${o.axis(v)}</text>`;
  g += `<text x="${L}" y="${H - 4}">5 min ago</text><text x="${W - R}" y="${H - 4}" text-anchor="end">now</text>`;
  if (s.length >= 2) g += `<polyline points="${s.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ")}" fill="none" stroke="var(${o.color})" stroke-width="2" stroke-linejoin="round"/>`;
  else g += `<text x="${(L + W) / 2}" y="${H / 2}" text-anchor="middle">collecting…</text>`;
  g += `<line id="${id}hair" class="hair" y1="${T}" y2="${H - B}" visibility="hidden"/>`;
  svg.innerHTML = g;
  svg.lineMap = { x, L, R, W, N };
  if (lineEv[id]) lineHover(id, lineEv[id]);
}
function lineHover(id, ev) {
  lineEv[id] = ev;
  const svg = $(id + "chart"), m = svg.lineMap, o = lines[id], s = o?.s || [];
  if (!m || !s.length) return;
  const r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) * m.W / r.width;
  const i = Math.max(0, Math.min(s.length - 1, Math.round((px - m.L) / (m.W - m.L - m.R) * (m.N - 1)) - (m.N - s.length)));
  const hx = m.x(i), h = $(id + "hair"), ago = (s.length - 1 - i) * cpuInterval;
  h.setAttribute("x1", hx); h.setAttribute("x2", hx); h.setAttribute("visibility", "visible");
  tipLines($(id + "tip"), [[null, o.label + ", " + (ago ? `${ago} s ago` : "last second")], [`var(${o.color})`, o.tip(s[i])]]);
  placeTip($(id + "tip"), hx, r, m.W);
}
for (const id of ["temp", "mem"]) {
  $(id + "chart").addEventListener("pointermove", (ev) => lineHover(id, ev));
  $(id + "chart").addEventListener("pointerleave", () => { lineEv[id] = null; $(id + "tip").hidden = true; const h = $(id + "hair"); if (h) h.setAttribute("visibility", "hidden"); });
}
const avgLabel = (len) => { const secs = len * cpuInterval; return secs >= 60 ? `average, last ${Math.round(secs / 60)} min` : `average, last ${secs} s`; };
const avg = (s) => s.reduce((a, v) => a + v, 0) / s.length;
// temp = {cpu_mc, htc_mc, history_mc} (milli-°C) or null.
const degC = (mc) => (mc / 1000).toFixed(1) + " °C";
export function showTemp(t: Status["temp"]) {
  $("tempbox").hidden = !t;
  $("cpuhead").textContent = t ? "CPU load per core and temperature" : "CPU load per core";
  if (!t) { delete lines.temp; return; }
  const s = t.history_mc;
  // Whole-5 °C range around the samples (at least 10 °C tall).
  let lo = Math.floor(Math.min(...s, t.cpu_mc) / 5000) * 5000, hi = Math.ceil(Math.max(...s, t.cpu_mc) / 5000) * 5000;
  if (hi - lo < 10000) hi = lo + 10000;
  lines.temp = { s, lo, hi, axis: (v) => (v / 1000).toFixed(0) + " °C", tip: degC, label: "chip", color: "--s4" };
  $("t-temp").textContent = degC(t.cpu_mc);
  $("t-tempavg").textContent = s.length ? degC(avg(s)) : "–";
  $("t-tempavgl").textContent = avgLabel(s.length);
  $("t-temp2").textContent = "one sensor for the whole chip" + (t.htc_mc != null ? ` · throttles at ${degC(t.htc_mc)}` : "");
  drawLine("temp");
}
// memory = {ram, kernel, staging, heap (bytes), history_used_kib} or null;
// heap.used = now.

export function showMem(m: Status["memory"], heap: Status["heap"], pool: Status["pool"]) {
  $("memcard").hidden = !m;
  if (!m) { delete lines.mem; return; }
  const s = m.history_used_kib.map((k) => k * 1024), MiB = 1 << 20;
  const hi = niceMax(Math.max(...s, heap.used) / MiB) * MiB;
  lines.mem = { s, lo: 0, hi, axis: bytes, tip: (v) => bytes(v) + " used", label: "heap", color: "--s1" };
  $("m-used").textContent = bytes(heap.used);
  $("m-usedl").textContent = `of ${bytes(m.heap)} heap (${(heap.used / m.heap * 100).toFixed(1)} %)`;
  $("m-peak").textContent = s.length ? bytes(Math.max(...s)) : "–";
  $("m-peakl").textContent = avgLabel(s.length).replace("average", "peak");
  $("m-info").textContent = `RAM ${bytes(m.ram)}: kernel ${bytes(m.kernel)}` + (m.staging ? `, upgrade staging ${bytes(m.staging)}` : "") +
    `, heap ${bytes(m.heap)} · packet buffers ${n(pool.capacity - pool.free)} of ${n(pool.capacity)} in use (incl. NIC receive rings)`;
  drawLine("mem");
}
export function showCpu(cpu: Status["cpu"]) {
  cpuCores = cpu.cores; cpuInterval = cpu.interval_s;
  cpuCores.forEach((s, c) => {
    cpuChart(c);
    const last = s[s.length - 1], mhz = cpu.mhz?.[c];
    $("cpumhz" + c).textContent = mhz ? ` · ${mhz} MHz` : "";
    $("cpunow" + c).textContent = last ? pct(last[0]) : "–";
    $("cpuavg" + c).textContent = s.length ? pct(s.reduce((a, d) => a + d[0], 0) / s.length) : "–";
    const secs = s.length * cpuInterval;
    $("cpuavgl" + c).textContent = secs >= 60 ? `average, last ${Math.round(secs / 60)} min` : `average, last ${secs} s`;
    if (page === "") drawCpu(c);
  });
  render(<>
    <tr><th>Seconds ago</th>{cpuCores.map((_, c) => <th>Core {c}: total / datapath / services</th>)}</tr>
    {[...Array(10).keys()].map((i) => <tr><td>{i}</td>{cpuCores.map((s) => {
      const d = s[s.length - 1 - i];
      return <td>{d ? `${pct(d[0])} / ${pct(d[1])} / ${pct(d[2])}` : "–"}</td>;
    })}</tr>)}
  </>, $("cputab"));
}

// ================= Throughput =================
// The chart: the kernel's history of the WAN port (rate_history_kbit, one
// [rx, tx] per ~1 s since boot, last 5 min), so it is full when the page
// opens. The interface table's current rates: byte counters between polls.
const RATE_N = 300, RATE_STEP_S = 1;
export let rateHist = [], prevIfs = null, rateEv = null, ifRates = {};
export const setPrevIfs = (v) => { prevIfs = v; };
export function trackRates(st: Status) {
  const h = st.interfaces[0] && st.interfaces[0].rate_history_kbit;
  rateHist = h ? h.slice(-RATE_N).map(([rx, tx]) => [rx * 1000, tx * 1000]) : [];
  const now = performance.now(), cur: Record<string, { rx: number; tx: number }> = {};
  for (const i of st.interfaces) cur[i.name] = { rx: i.rx_bytes, tx: i.tx_bytes };
  if (prevIfs && now > prevIfs.t) {
    const dt = (now - prevIfs.t) / 1000;
    for (const [name, c] of Object.entries(cur)) {
      const p = prevIfs.v[name];
      if (p && c.rx >= p.rx && c.tx >= p.tx) ifRates[name] = { rx: (c.rx - p.rx) * 8 / dt, tx: (c.tx - p.tx) * 8 / dt };
    }
  }
  prevIfs = { t: now, v: cur };
}
function niceMax(v) { if (v <= 0) return 1e6; const e = 10 ** Math.floor(Math.log10(v)), m = v / e; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * e; }
export function drawRate() {
  const svg = $("ratechart"), s = rateHist;
  // As tall as its box (the Overview stretches it beside the latency card), at least 150.
  const W = Math.max(svg.clientWidth, 200), H = Math.max(svg.clientHeight, 150), L = 80, R = 6, T = 8, B = 20;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const max = niceMax(Math.max(0, ...s.flat()));
  const x = (i) => L + (W - L - R) * (RATE_N - s.length + i) / (RATE_N - 1);
  const y = (v) => T + (H - T - B) * (1 - v / max);
  let g = "";
  for (const v of [0, max / 2, max]) g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${bits(v)}</text>`;
  g += `<text x="${L}" y="${H - 4}">5 min ago</text><text x="${W - R}" y="${H - 4}" text-anchor="end">now</text>`;
  if (s.length >= 2) {
    for (const [k, col] of [[1, "--s2"], [0, "--s1"]]) {
      g += `<polyline points="${s.map((d, i) => `${x(i).toFixed(1)},${y(d[k]).toFixed(1)}`).join(" ")}" fill="none" stroke="var(${col})" stroke-width="2" stroke-linejoin="round"/>`;
    }
  } else g += `<text x="${(L + W) / 2}" y="${H / 2}" text-anchor="middle">collecting…</text>`;
  g += `<line id="ratehair" class="hair" y1="${T}" y2="${H - B}" visibility="hidden"/>`;
  svg.innerHTML = g;
  svg.rateMap = { x, L, R, W };
  if (rateEv) rateHover(rateEv);
}
function rateHover(ev) {
  rateEv = ev;
  const svg = $("ratechart"), m = svg.rateMap, s = rateHist;
  if (!m || !s.length) return;
  const r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) * m.W / r.width;
  const i = Math.max(0, Math.min(s.length - 1, Math.round((px - m.L) / (m.W - m.L - m.R) * (RATE_N - 1)) - (RATE_N - s.length)));
  const hx = m.x(i), h = $("ratehair"), ago = (s.length - 1 - i) * RATE_STEP_S;
  h.setAttribute("x1", hx); h.setAttribute("x2", hx); h.setAttribute("visibility", "visible");
  tipLines($("ratetip"), [[null, ago ? `${ago} s ago` : "now"], ["var(--s1)", "Download: " + bits(s[i][0])], ["var(--s2)", "Upload: " + bits(s[i][1])]]);
  placeTip($("ratetip"), hx, r, m.W);
}
$("ratechart").addEventListener("pointermove", rateHover);
$("ratechart").addEventListener("pointerleave", () => { rateEv = null; $("ratetip").hidden = true; const h = $("ratehair"); if (h) h.setAttribute("visibility", "hidden"); });

// ================= Tiles' trend lines, latency under load =================
// The download and upload lines are the last minute of rateHist; the connections line has no
// history on the router, so it starts when the page opens.
const SPARK_N = 60;
const connHist: number[] = [];
function spark(id: string, v: number[], color: string) {
  const svg = $(id);
  if (!svg) return;
  if (v.length < 2) { svg.innerHTML = ""; return; }
  const max = Math.max(...v) || 1, step = 120 / (SPARK_N - 1), x0 = 120 - step * (v.length - 1);
  const pts = v.map((y, i) => `${(x0 + i * step).toFixed(1)} ${(29 - 27 * y / max).toFixed(1)}`);
  const line = "M" + pts.join(" L");
  svg.innerHTML = `<path d="${line} L120 30 L${x0.toFixed(1)} 30 Z" fill="var(${color})" opacity=".13"/>` +
    `<path d="${line}" fill="none" stroke="var(${color})" stroke-width="1.6" vector-effect="non-scaling-stroke"/>`;
}

// Queue delay: the router sums each queue's waiting time since boot (all packets, and pings
// apart); the difference across the window is the average wait in it. Numbers are copied:
// the event stream patches the status object in place.
type QSnap = { us: number; pkts: number; eus: number; epkts: number; dropped: number; ecn: number; kbit: number | null };
const snap = (q: Status["ingress"] | Status["interfaces"][0]["qdisc"]): QSnap => q && {
  us: q.delay.us, pkts: q.delay.pkts, eus: q.delay.echo_us, epkts: q.delay.echo_pkts,
  dropped: q.dropped, ecn: q.ecn_marked, kbit: q.shaped_kbit };
const Q_WINDOW_MS = 30_000;
const qHist: { t: number; down: QSnap | null; up: QSnap | null }[] = [];
let wanName = "";
export function trackOverview(st: Status) {
  wanName = st.interfaces[0]?.name ?? "";
  connHist.push(st.conntrack);
  if (connHist.length > SPARK_N) connHist.shift();
  const t = performance.now();
  // Download: the WAN ingress stage, else lan0's egress (as the tiles' "shaped").
  qHist.push({ t, down: snap(st.ingress ?? st.interfaces[1]?.qdisc ?? null), up: snap(st.interfaces[0]?.qdisc ?? null) });
  while (qHist.length > 2 && t - qHist[1].t >= Q_WINDOW_MS) qHist.shift();
}
const ms = (us: number) => us < 100 ? "< 0.1 ms" : (us / 1000).toFixed(us < 10_000 ? 1 : 0) + " ms";
function QRow({ name, color, a, b, now }: { name: string; color: string; a: QSnap | null; b: QSnap | null; now: number | undefined }) {
  if (!a || !b || b.pkts < a.pkts) return null;
  const pk = b.pkts - a.pkts, ep = b.epkts - a.epkts;
  const fill = b.kbit && now != null ? Math.min(100, now / (b.kbit * 10)) : 0;
  return <div class="qrow">
    <div class="qhead"><span>{name}</span><span class="muted">{now != null ? bits(now) : "–"}{b.kbit ? " of " + bits(b.kbit * 1000) : " · not shaped"}</span></div>
    {b.kbit ? <div class="fill"><i style={{ width: `${fill.toFixed(1)}%`, background: `var(${color})` }}></i></div> : null}
    <div class="qnums">
      <div><b>{ep ? ms((b.eus - a.eus) / ep) : "no pings"}</b><span>pings</span></div>
      <div><b>{pk ? ms((b.us - a.us) / pk) : "–"}</b><span>all packets</span></div>
    </div>
    <div class="qmore">{n(b.dropped - a.dropped)} dropped · {n(b.ecn - a.ecn)} ECN marked</div>
  </div>;
}
export function drawOverview() {
  const s = rateHist.slice(-SPARK_N);
  spark("sp-down", s.map((d) => d[0]), "--s1");
  spark("sp-up", s.map((d) => d[1]), "--s2");
  spark("sp-conns", connHist, "--s3");
  if (qHist.length < 2) { render(<p class="hint">collecting…</p>, $("qrows")); return; }
  // The rates the tiles show (byte counters), so the two agree.
  const a = qHist[0], b = qHist[qHist.length - 1], r = ifRates[wanName];
  $("qwin").textContent = `last ${Math.round((b.t - a.t) / 1000)} s`;
  render(<><QRow name="Download" color="--s1" a={a.down} b={b.down} now={r?.rx} /><QRow name="Upload" color="--s2" a={a.up} b={b.up} now={r?.tx} /></>, $("qrows"));
}
