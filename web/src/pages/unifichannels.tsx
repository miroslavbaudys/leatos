// The channels of the access points (docs/unifi-devices.md §26): who shares one with whom. Advice only.
import { COLORS, SignalChart, WEAK, when } from "../components/signalchart";
import type { Line } from "../components/signalchart";
import type { UnifiAir, UnifiChange, UnifiDevice, UnifiHeard, UnifiWhy } from "../types/status";

/** A radio on the air. parent: the `mac` of the access point it hangs on by radio. */
export interface OnAir { mac: string; name: string; band: string; channel: number; width: number; busy: number; others: number;
  bssids: string[]; parent: string | null; heard: UnifiHeard["heard"]; measured: UnifiHeard["measured"]; measured_s: number }

/** Roughly, as "7 min". */
export const about = (s: number) => s < 5400 ? `${Math.max(1, Math.round(s / 60))} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} days`;

/** First and last MHz it uses, counted from any fixed point of the band. */
export function span(band: string, channel: number, width: number): [number, number] {
  if (band === "ng") return [channel * 5 - Math.max(width, 20) / 2, channel * 5 + Math.max(width, 20) / 2];
  // Wider ones are fixed groups of 20 MHz channels.
  const base = band === "6e" ? 1 : channel >= 149 ? 149 : 36, n = Math.max(width, 20) / 5;
  const first = base + Math.floor((channel - base) / n) * n;
  return [first * 5, (first + n) * 5];
}
export const overlap = (band: string, a: { channel: number; width: number }, b: { channel: number; width: number }) => {
  const [x, y] = [span(band, a.channel, a.width), span(band, b.channel, b.width)];
  return x[0] < y[1] && y[0] < x[1];
};

export function onAir(devices: UnifiDevice[], radios: UnifiHeard[], name: (d: UnifiDevice) => string): OnAir[] {
  return devices.flatMap((d) => (d.radios ?? []).flatMap((r) => {
    const mine = (d.wifis ?? []).filter((w) => w.band === r.band), w = mine.find((w) => w.up && w.channel > 0);
    if (!w) return [];
    const h = radios.find((x) => x.mac === d.mac && x.band === r.band);
    const parent = d.joined && r.band === "na" ? devices.find((p) => p.wifis?.some((x) => x.bssid === d.joined))?.mac ?? null : null;
    return [{ mac: d.mac, name: name(d), band: r.band, channel: w.channel, width: w.width || 20, busy: r.busy, others: r.others ?? 0,
      bssids: mine.map((x) => x.bssid).filter(Boolean), parent, heard: h?.heard ?? [], measured: h?.measured ?? [], measured_s: h?.measured_s ?? 0 }];
  })).sort((a, b) => a.name.localeCompare(b.name));
}

/** Ours on the same channel that hear each other; not the two ends of a mesh link, which must share it. */
export function sharing(r: OnAir, all: OnAir[]): OnAir[] {
  return all.filter((o) => o.mac !== r.mac && o.band === r.band && overlap(r.band, r, o)).filter((o) => {
    if (o.parent === r.mac || r.parent === o.mac || o.parent && o.parent === r.parent) return false;
    const s = [...r.heard.filter((h) => o.bssids.includes(h.bssid)), ...o.heard.filter((h) => r.bssids.includes(h.bssid))].map((h) => h.signal);
    // Never heard: not known, they may.
    return !s.length || Math.max(...s) >= -82;
  });
}
/** Networks of others on its channel; what it heard an hour ago can be gone. */
export const strangers = (r: OnAir, all: OnAir[]) => r.heard.filter((h) => h.age_s <= 3600 && !all.some((o) => o.bssids.includes(h.bssid)) && overlap(r.band, r, h));

const BUSY = 50, BETTER = 20, WEEK = 7 * 86400;
/** The least used one when it measured them; none of the last week: none. */
function quieter(r: OnAir, all: OnAir[]) {
  if (!r.measured.length || r.measured_s > WEEK) return null;
  const free = r.measured.filter(([c, w]) => (r.band !== "ng" || [1, 6, 11].includes(c)) && !overlap(r.band, r, { channel: c, width: w })
    && !all.some((o) => o.mac !== r.mac && o.band === r.band && overlap(r.band, o, { channel: c, width: w })));
  return free.sort((a, b) => a[2] - b[2])[0] ?? null;
}
/** What could be better: [text, look]. */
export function advice(r: OnAir, all: OnAir[]): [string, "ok" | "warn"] {
  const same = sharing(r, all), better = quieter(r, all);
  const hint = better ? ` Channel ${better[0]} was in use ${better[2]} % of the time (measured ${about(r.measured_s)} ago).` : "";
  if (r.parent) return [`As ${all.find((o) => o.mac === r.parent)?.name ?? "its parent"}, which it hangs on.`, "ok"];
  if (same.length) return [`Shares its air with ${same.map((o) => o.name).join(" and ")}: give one of them another channel.${hint}`, "warn"];
  if (r.others >= BUSY) return [`Others use it a lot right now.${better && better[2] + BETTER <= r.others ? hint : ""}`, "warn"];
  return ["Fine", "ok"];
}

/** Its hours as lines: a new one where nothing is known for a while, or on another channel. */
export function airLines(a: UnifiAir): Line[] {
  const lines: Line[] = [];
  a.hours.forEach(([ago, channel, width, , others], i) => {
    const b = a.hours[i - 1];
    if (!b || b[0] - ago > 7500 || b[1] !== channel || b[2] !== width) lines.push({ ap: a.mac, signals: [] });
    lines[lines.length - 1].signals.push([ago, others]);
  });
  return lines;
}
/** How much others used the channel it is on, in the last 24 hours; null: not known for some hours of them yet. */
export function lastDay(a: UnifiAir | undefined, channel: number): number | null {
  const h = (a?.hours ?? []).filter(([ago, c]) => ago <= 86400 && c === channel);
  return h.length < 3 ? null : Math.round(h.reduce((sum, x) => sum + x[4], 0) / h.length);
}
const AXIS = { top: 100, low: 0, lines: [[0, "0 %"], [BUSY, `a lot ${BUSY} %`], [100, "100 %"]] as [number, string][], unit: "%", label: "Used by others over the last" };

/** What the router is going to do about it. */
export function plan(w: UnifiWhy | undefined, name: (mac: string) => string): string {
  switch (w?.why) {
    case "next": return `Others use it a lot: channel ${w.to} next night.`;
    case "none": return "Others use it a lot, but there is no better channel left.";
    case "shares": return `Others use it a lot, or ${name(w.with)} on the same channel does: give one of them another channel.`;
    case "trying": return "Changed by the router; compared after a day.";
    case "few": return `Watched: ${w.hours} of 18 hours known.`;
    default: return "";
  }
}
const cameOf = (c: UnifiChange) => c.outcome === "open" ? <span class="muted">Not known yet</span>
  : c.outcome === "better" ? <><span class="pill ok">Better</span> {c.after} %</>
  : c.outcome === "undone" ? <><span class="pill">Undone</span> {c.after === null ? "it did not take that channel" : `no better: ${c.after} %`}</>
  : <span class="muted">Channel set by hand meanwhile</span>;

const BANDS: [string, string][] = [["ng", "2.4 GHz"], ["na", "5 GHz"], ["6e", "6 GHz"]];
export function Channels({ air, was, saved, choose, changes, width, link }: { choose: UnifiWhy[]; changes: UnifiChange[]; air: OnAir[]; was: UnifiAir[]; saved: boolean; width: number; link: (mac: string, name: string) => any }) {
  if (!air.length) return <p class="hint">No access point says what its Wi-Fi does yet.</p>;
  const macs = [...new Set(air.map((r) => r.mac))].sort(), color = (mac: string) => COLORS[macs.indexOf(mac)] ?? "var(--muted)";
  return <>{BANDS.map(([id, label]) => {
    const list = air.filter((r) => r.band === id), ours = air.flatMap((r) => r.bssids);
    if (!list.length) return null;
    const past = was.filter((a) => a.band === id && list.some((r) => r.mac === a.mac)), lines = past.flatMap(airLines);
    // Each network once, with who hears it best.
    const nets = new Map<string, { ssid: string; channel: number; width: number; signal: number; age_s: number; by: string }>();
    for (const r of list) for (const h of r.heard) if (!ours.includes(h.bssid) && !(nets.get(h.bssid)?.signal >= h.signal)) nets.set(h.bssid, { ...h, by: r.name });
    const heard = [...nets.values()].sort((a, b) => b.signal - a.signal);
    return <div class="card" key={id} data-band={id}><h3>{label}</h3>
      <div class="legend"><span>{list.map((r) => <i style={`background:${color(r.mac)}`}></i>)}This access point and its clients</span><span><i style="background:var(--fg)"></i>Others</span></div>
      <div class="tw"><table class="etab uchannels">
        <tr>{["Access point", "Channel", "In use", "Others, 24 h", "Others there", "Advice"].map((h) => <th>{h}</th>)}</tr>
        {list.map((r) => {
          const [text, look] = advice(r, air), own = plan(choose.find((c) => c.mac === r.mac && c.band === id), (m) => air.find((o) => o.mac === m)?.name ?? m), others = Math.min(r.others, r.busy), day = lastDay(past.find((a) => a.mac === r.mac), r.channel);
          return <tr key={r.mac}><td>{link(r.mac, r.name)}</td><td class="nowrap">{r.channel}<small> {r.width} MHz</small></td>
            <td class="nowrap"><span class="ubusy" role="img" aria-label={`${r.busy} % in use, ${others} % by others`}><i style={`width:${r.busy - others}%;background:${color(r.mac)}`}></i><i style={`width:${others}%;background:var(--fg)`}></i></span>{r.busy} %<small> others {others} %</small></td>
            <td class="nowrap">{day === null ? <span class="muted">–</span> : `${day} %`}</td>
            <td>{strangers(r, air).length || "–"}</td><td class={look === "warn" ? "look" : "muted"}>{text}{own && <small> {own}</small>}</td></tr>;
        })}
      </table></div>
      {lines.length > 0 && <div class="uair"><h4>How much others use your channels</h4>
        <div class="legend">{list.filter((r) => past.some((a) => a.mac === r.mac)).map((r) => <span><i style={`background:${color(r.mac)}`}></i>{r.name}</span>)}</div>
        <SignalChart stays={lines} name={(mac) => list.find((r) => r.mac === mac)?.name ?? mac} color={color} width={width} axis={AXIS} />
        {past.every((a) => a.hours.length < 3) && <p class="hint">Recording has just started: one point per hour.</p>}
        <p class="hint">While others send, your Wi-Fi has to wait: lower is better. Average per hour, for two weeks. One of your own access points on the same channel counts as others, too.{!saved && " In memory only: a restart of the router starts it anew."}</p></div>}
      {heard.length > 0 && <details><summary>Networks of others ({heard.length})</summary><div class="tw"><table class="etab">
        <tr>{["Network", "Channel", "Signal", "Heard best by", "Heard"].map((h) => <th>{h}</th>)}</tr>
        {heard.map((h) => <tr><td>{h.ssid || <span class="muted">hidden</span>}</td><td class="nowrap">{h.channel}<small> {h.width} MHz</small></td><td class="nowrap">{h.signal} dBm{h.signal <= WEAK && <small> weak</small>}</td><td>{h.by}</td><td class="nowrap">{h.age_s < 60 ? "now" : `${about(h.age_s)} ago`}</td></tr>)}
      </table></div></details>}
    </div>;
  })}
    {changes.length > 0 && <div class="card" id="unifichanges"><h3>Changed by the router</h3><div class="tw"><table class="etab">
      <tr>{["When", "Access point", "Channel", "Others before", "Result"].map((h) => <th>{h}</th>)}</tr>
      {[...changes].reverse().map((c) => <tr><td class="nowrap">{when(c.ago_s)}</td><td>{link(c.mac, air.find((r) => r.mac === c.mac)?.name ?? c.mac)}<small> {BANDS.find(([b]) => b === c.band)?.[1]}</small></td><td class="nowrap">{c.from} → {c.to}</td><td>{c.before} %</td><td>{cameOf(c)}</td></tr>)}
    </table></div><p class="hint">How much others used it, in the 6 busiest hours of a day.</p></div>}
    <p class="hint">How busy a channel is changes all the time: look again when Wi-Fi feels slow. An access point hears others mostly on its own channel, so one that looks free here can be busy. {choose.length ? "The router may change a channel at night (Settings); you can also set one" : "Nothing is changed by itself unless you turn it on in Settings: set a channel"} on the access point's page.</p></>;
}
