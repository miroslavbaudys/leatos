// The channels of the access points (docs/unifi-devices.md §26): who shares one with whom. Advice only.
import { WEAK } from "../components/signalchart";
import type { UnifiDevice, UnifiHeard } from "../types/status";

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

const BANDS: [string, string][] = [["ng", "2.4 GHz"], ["na", "5 GHz"], ["6e", "6 GHz"]];
export function Channels({ air, link }: { air: OnAir[]; link: (mac: string, name: string) => any }) {
  if (!air.length) return <p class="hint">No access point says what its Wi-Fi does yet.</p>;
  return <>{BANDS.map(([id, label]) => {
    const list = air.filter((r) => r.band === id), ours = air.flatMap((r) => r.bssids);
    if (!list.length) return null;
    // Each network once, with who hears it best.
    const nets = new Map<string, { ssid: string; channel: number; width: number; signal: number; age_s: number; by: string }>();
    for (const r of list) for (const h of r.heard) if (!ours.includes(h.bssid) && !(nets.get(h.bssid)?.signal >= h.signal)) nets.set(h.bssid, { ...h, by: r.name });
    const heard = [...nets.values()].sort((a, b) => b.signal - a.signal);
    return <div class="card" key={id} data-band={id}><h3>{label}</h3>
      <div class="legend"><span><i style="background:var(--s1)"></i>This access point and its clients</span><span><i style="background:var(--s2)"></i>Others</span></div>
      <div class="tw"><table class="etab uchannels">
        <tr>{["Access point", "Channel", "In use", "Others there", "Advice"].map((h) => <th>{h}</th>)}</tr>
        {list.map((r) => {
          const [text, look] = advice(r, air), others = Math.min(r.others, r.busy);
          return <tr key={r.mac}><td>{link(r.mac, r.name)}</td><td class="nowrap">{r.channel}<small> {r.width} MHz</small></td>
            <td class="nowrap"><span class="ubusy" role="img" aria-label={`${r.busy} % in use, ${others} % by others`}><i style={`width:${r.busy - others}%;background:var(--s1)`}></i><i style={`width:${others}%;background:var(--s2)`}></i></span>{r.busy} %<small> others {others} %</small></td>
            <td>{strangers(r, air).length || "–"}</td><td class={look === "warn" ? "look" : "muted"}>{text}</td></tr>;
        })}
      </table></div>
      {heard.length > 0 && <details><summary>Networks of others ({heard.length})</summary><div class="tw"><table class="etab">
        <tr>{["Network", "Channel", "Signal", "Heard best by", "Heard"].map((h) => <th>{h}</th>)}</tr>
        {heard.map((h) => <tr><td>{h.ssid || <span class="muted">hidden</span>}</td><td class="nowrap">{h.channel}<small> {h.width} MHz</small></td><td class="nowrap">{h.signal} dBm{h.signal <= WEAK && <small> weak</small>}</td><td>{h.by}</td><td class="nowrap">{h.age_s < 60 ? "now" : `${about(h.age_s)} ago`}</td></tr>)}
      </table></div></details>}
    </div>;
  })}
    <p class="hint">How busy a channel is changes all the time: look again when Wi-Fi feels slow. An access point hears others mostly on its own channel, so one that looks free here can be busy. Nothing is changed by itself: set a channel on the access point's page.</p></>;
}
