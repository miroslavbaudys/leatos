// The Topology tab of the UniFi page: the router, the switches and access points behind it, and who
// is at them, drawn from left to right. `topology` finds who hangs on whom, `layout` where each
// box goes; in a narrow window the same tree is a list.
import { useState } from "preact/hooks";
import type { Status, UnifiBps, UnifiDevice, UnifiHost, UnifiPort } from "../types/status";
import { Seg } from "./traffic";

/** Somebody in a box that unfolds. */
export interface Member { name: string; note: string; guess?: boolean; weak?: boolean; href?: string }
export interface Node {
  id: string; kind: "router" | "device" | "client" | "group"; name: string; guess?: boolean; kids: Node[];
  /** On the line to it: a port of what it hangs on. */
  port?: string; mesh?: boolean; wifi?: boolean; bps?: UnifiBps; info?: string; href?: string; state?: "ok" | "acc" | "bad"; list?: Member[];
}
/** A port that the spanning tree blocks: a second way between `from` and `to` (ids); `under`: drawn from the one above. */
export interface Spare { port: number; of: string; to: string; under: boolean }
export interface Topology { root: Node; spares: Spare[]; away: UnifiDevice[]; nodes: Map<string, Node> }
/** What the UniFi page knows of them. */
export interface Known {
  name: (d: UnifiDevice) => string; away: (d: UnifiDevice) => boolean; state: (d: UnifiDevice) => Node["state"]; through: (d: UnifiDevice) => UnifiBps;
  /** The access point it hangs on by mesh; its signal there. */
  parent: (d: UnifiDevice) => UnifiDevice | undefined; signal: (d: UnifiDevice) => number;
  plugged: (p: UnifiPort, all: UnifiDevice[]) => string[];
  /** A DHCP client's name; a UniFi device that is not ours. */
  client: (mac: string) => string | undefined; foreign: (mac: string) => string | undefined;
  /** What to call one without a name: by its maker. */
  guess: (mac: string) => string | undefined;
}
const WEAK = -75;
const speed = (p: UnifiPort) => p.speed >= 1000 ? `${p.speed / 1000} Gbit/s` : `${p.speed} Mbit/s`;
const watts = (p: UnifiPort | undefined) => p?.poe ? `${(p.poe / 1000).toFixed(1)} W` : "";
const byName = (a: Member, b: Member) => Number(!!a.guess) - Number(!!b.guess) || a.name.localeCompare(b.name);

/** By its name; else a guess, its IP address, its MAC address. */
const called = (mac: string, name: string | undefined, ip: string, k: Known) => ({ name: name || k.guess(mac) || ip || mac, guess: !name });
export function topology(st: Status, hosts: UnifiHost[], k: Known): Topology {
  const all = st.unifi?.devices ?? [], here = all.filter((d) => !k.away(d)), wan = st.interfaces?.[0]?.rate_history_kbit?.at(-1);
  const root: Node = { id: "router", kind: "router", name: "LeatOS", info: "WAN", bps: wan ? [wan[0] * 1000, wan[1] * 1000] : null, href: "#/", kids: [] };
  // Where each one is: at a mesh link, a switch port, else at the router. A blocked port is not the way
  // to it; seen at several, the one with the fewest devices is the nearest.
  type Place = { on: UnifiDevice; port?: UnifiPort };
  const ports = here.flatMap((on) => (on.ports ?? []).filter((p) => !p.uplink && p.up).map((port) => ({ on, port, at: k.plugged(port, all) })));
  const places = new Map<string, Place>();
  for (const d of here) {
    const up = k.parent(d), way = ports.filter((p) => !p.port.blocked && p.on !== d && p.at.includes(d.mac)).sort((a, b) => a.port.hosts - b.port.hosts)[0];
    const place = up && !k.away(up) ? { on: up } : way;
    // Two that each see the other below them: the first one stays at the router.
    let loop = false;
    for (let x: Place | undefined = place; x && !loop; x = places.get(x.on.mac)) loop = x.on === d;
    if (place && !loop) places.set(d.mac, place);
  }
  const nodes = new Map<string, Node>([[root.id, root]]);
  for (const d of here) {
    const { on, port } = places.get(d.mac) ?? {}, ap = !!(d.radios?.length || d.wifis?.length), signal = on && !port ? k.signal(d) : 0;
    nodes.set(d.mac, {
      id: d.mac, kind: "device", name: k.name(d), state: k.state(d), href: `#/unifi/device/${d.mac}`, kids: [], mesh: !!on && !port,
      port: port ? String(port.port) : on ? "mesh" : st.networks?.find((n) => n.name === d.network)?.port,
      info: signal ? `${signal} dBm` : watts(port) || (ap ? "" : d.model), bps: port?.bps ?? k.through(d),
    });
  }
  const order = (n: Node) => n.wifi ? -1 : Number(n.port) || 1000;
  for (const d of here) {
    const n = nodes.get(d.mac), on = places.get(d.mac)?.on;
    (on ? nodes.get(on.mac) : root).kids.push(n);
    const wifi = (d.wifis ?? []).filter((w) => !w.mesh).flatMap((w) => w.clients)
      .map((c): Member => ({ ...called(c.mac, k.client(c.mac) || c.hostname, c.ip, k), note: c.signal ? `${c.signal} dBm` : "", weak: c.signal < WEAK, href: `#/unifi/client/${c.mac}` })).sort(byName);
    if (wifi.length) n.kids.push({ id: d.mac + " wifi", kind: "group", wifi: true, name: `${wifi.length} Wi-Fi client${wifi.length > 1 ? "s" : ""}`, list: wifi, kids: [] });
  }
  // Who else is at the ports: UniFi devices of somebody else, and clients.
  for (const { on, port, at } of ports) {
    if (port.blocked) continue;
    const ours = at.some((m) => nodes.has(m) || all.some((d) => d.mac === m)), theirs = at.map((m) => k.foreign(m)).filter(Boolean).map((name): Member => ({ name, note: "" }));
    const list: Member[] = [...theirs, ...hosts.filter((h) => h.at === on.mac && h.port === port.port).map((h) => ({ ...called(h.mac, k.client(h.mac), h.ip, k), note: "" }))].sort(byName);
    if (!list.length) continue;
    // Heard only here, though a switch of ours is at this port: it is behind that one, which forgot it while it slept.
    const past = theirs.length ? undefined : at.map((m) => nodes.get(m)).find((n) => n && all.find((d) => d.mac === n.id)?.ports?.length);
    if (past) {
      past.kids.push(...list.map((m, i): Node => ({ id: `${on.mac} ${port.port} ${i}`, kind: "client", name: m.name, guess: m.guess, info: "asleep, port not known", kids: [] })));
      continue;
    }
    const base = { id: `${on.mac} ${port.port}`, port: String(port.port), kids: [] as Node[], bps: ours ? null : port.bps };
    nodes.get(on.mac).kids.push(list.length === 1 ? { ...base, kind: "client", name: list[0].name, guess: list[0].guess, info: theirs.length ? "UniFi, not ours" : watts(port) || speed(port) }
      : { ...base, kind: "group", name: `${list.length} devices`, info: ours || theirs.length ? "at the same port" : "another switch?", list });
  }
  for (const n of nodes.values()) n.kids.sort((a, b) => order(a) - order(b));
  const spares = here.flatMap((d) => (d.ports ?? []).filter((p) => p.blocked).flatMap((p) => (p.connected ?? []).filter((m) => m !== d.mac && nodes.has(m)).map((m): Spare => {
    const [above, below] = [places.get(m)?.on === d, places.get(d.mac)?.on.mac === m];
    return { port: p.port, of: d.mac, to: m, under: above || below };
  })));
  return { root, spares, away: all.filter((d) => k.away(d)), nodes };
}

// ---- What is shown of it
export type Mode = "count" | "all" | "none";
export interface View { mode: Mode; open: Set<string>; shut: Set<string> }
/** More single wired devices than this at one switch: one box. */
const MANY = 4;
export const unfolded = (n: Node, v: View) => n.kind === "group" && (v.mode === "all" || v.open.has(n.id));
export function kidsOf(n: Node, v: View): Node[] {
  if (v.shut.has(n.id)) return [];
  const all = n.kids.filter((k) => v.mode !== "none" || k.kind === "device"), one = all.filter((k) => k.kind === "client");
  if (one.length <= MANY) return all;
  return [...all.filter((k) => k.kind !== "client"), { id: n.id + " wired", kind: "group", name: `${one.length} wired devices`, kids: [], list: one.map((k) => ({ name: k.name, guess: k.guess, note: k.port ? `port ${k.port}` : "" })) }];
}
/** How many hang on it, all the way down. */
export const behind = (n: Node): number => n.kids.reduce((s, k) => s + (k.kind === "group" ? k.list.length : 1 + behind(k)), 0);

const HEAD = 48, ROW = 21, SPACE = 12, GAP = 58, TIGHT_GAP = 46, WIDTH = [132, 150, 200], TALL = 760;
const high = (n: Node, v: View) => n.kind !== "group" ? HEAD : (n.info ? HEAD : 32) + (unfolded(n, v) ? n.list.length * ROW + 6 : 0);
export interface Box { n: Node; up: string | null; x: number; y: number; h: number }
export interface Layout { boxes: Map<string, Box>; w: number; width: number; height: number; tight: boolean }
/** Where a line meets a box: at its first two lines of text, also when it is unfolded. */
export const lineY = (b: Box) => b.y + Math.min(b.h, HEAD) / 2;
/** Boxes in columns, `room` pixels wide if they can be. Too narrow for that: the Wi-Fi clients go under their access point. */
export function layout(root: Node, v: View, room: number): Layout {
  const run = (tight: boolean, top: boolean): Layout => {
    const under = (n: Node) => tight ? kidsOf(n, v).find((k) => k.wifi) : undefined, kids = (n: Node) => kidsOf(n, v).filter((k) => !tight || !k.wifi);
    const depth = (n: Node): number => 1 + Math.max(0, ...kids(n).map(depth)), cols = depth(root), gap = tight ? TIGHT_GAP : GAP;
    if (!tight && cols * WIDTH[1] + (cols - 1) * gap > room) return run(true, top);
    const w = Math.max(WIDTH[0], Math.min(WIDTH[2], (room - gap * (cols - 1)) / cols)), boxes = new Map<string, Box>();
    let y = 0;
    const place = (n: Node, col: number, up: string | null) => {
      const h = high(n, v), below = kids(n), wifi = under(n), start = y, box: Box = { n, up, x: col * (w + gap), y, h };
      boxes.set(n.id, box);
      below.forEach((k) => place(k, col + 1, n.id));
      if (below.length && !top) box.y = Math.max(start, (lineY(boxes.get(below[0].id)) + lineY(boxes.get(below[below.length - 1].id))) / 2 - h / 2);
      let end = box.y + h;
      if (wifi) { boxes.set(wifi.id, { n: wifi, up: null, x: box.x, y: end + 3, h: high(wifi, v) }); end += 3 + high(wifi, v); }
      y = Math.max(y, end + SPACE);
    };
    place(root, 0, null);
    // Higher than a window: the router on top, not somewhere further down.
    return y > TALL && !top ? run(tight, true) : { boxes, w, width: cols * w + (cols - 1) * gap, height: y - SPACE, tight };
  };
  return run(false, false);
}

// ---- Drawing
const tiny = (n: number) => n >= 1e9 ? `${(n / 1e9).toFixed(1)}G` : n >= 1e6 ? `${(n / 1e6).toFixed(n < 9.95e6 ? 1 : 0)}M` : `${(n / 1e3).toFixed(0)}k`;
const IDLE = 1000;
const Info = ({ n, tight }: { n: Node; tight: boolean }) => {
  const flow = n.bps && (n.bps[0] < IDLE && n.bps[1] < IDLE ? "idle" : <><i class="adown">↓</i>{tiny(n.bps[0])} <i class="aup">↑</i>{tiny(n.bps[1])}</>);
  const info = tight && n.kind === "device" && flow ? "" : n.info;
  return info || flow ? <small>{info}{info && flow && " · "}{flow}</small> : n.kind === "group" ? null : <small>{"\u00a0"}</small>;
};
const say = (n: Node) => [n.name, n.info, n.port && n.port !== "mesh" ? (/^\d/.test(n.port) ? `port ${n.port}` : n.port) : n.mesh && "by mesh", n.bps && `${tiny(n.bps[0])}bit/s down, ${tiny(n.bps[1])}bit/s up`].filter(Boolean).join(", ");

export interface Props { t: Topology; v: View; room: number; error: string; ago: (d: UnifiDevice) => string; name: (d: UnifiDevice) => string; set: (v: Partial<View>) => void }
const flip = (s: Set<string>, id: string) => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n; };

export function TopologyCard({ t, v, room, error, ago, name, set }: Props) {
  const [over, setOver] = useState<string | null>(null);
  // One of "All clients" is closed: all the others stay open.
  const toggle = (n: Node) => {
    if (v.mode !== "all") return set({ open: flip(v.open, n.id) });
    const open = new Set<string>(), each = (x: Node) => { for (const k of kidsOf(x, v)) { if (k.kind === "group") open.add(k.id); each(k); } };
    each(t.root);
    set({ mode: "count", open: flip(open, n.id) });
  };
  // Functions, not components: those would be new ones, and lose the focus, at every status.
  const box = (n: Node, tight: boolean, style?: Record<string, string>) => {
    const key = n.id, onMouseEnter = () => setOver(n.id), onMouseLeave = () => setOver(null), at = { key, style, onMouseEnter, onMouseLeave };
    const open = unfolded(n, v), text = <><b class={n.guess ? "muted" : undefined}>{n.name}</b><Info n={n} tight={tight} /></>, cls = `tbox ${n.kind} ${n.state ?? ""}`;
    if (n.kind !== "group") return n.href ? <a {...at} class={cls} href={n.href} title={say(n)}>{text}</a> : <div {...at} class={cls} title={say(n)}>{text}</div>;
    return <div {...at} class={cls}><button type="button" class={n.info ? "two" : undefined} aria-expanded={open} onClick={() => toggle(n)}>{text}</button>
      {open && <ul>{n.list.map((m) => <li>{m.href ? <a class={m.guess ? "muted" : undefined} href={m.href}>{m.name}</a> : <span class={m.guess ? "muted" : undefined}>{m.name}</span>}{m.note && <small class={m.weak ? "warn" : undefined}>{m.note}</small>}</li>)}</ul>}</div>;
  };
  const fold = (n: Node, style?: Record<string, string>) => {
    const shut = v.shut.has(n.id), text = shut ? "Show what hangs on it" : "Hide what hangs on it";
    return n.kind !== "device" || !n.kids.length ? null : <button key={n.id + " fold"} type="button" class={"tfold" + (shut ? " shut" : "")} style={style} title={text} aria-label={`${text}: ${n.name}`} onClick={() => set({ shut: flip(v.shut, n.id) })}>{shut ? `+${behind(n)}` : "−"}</button>;
  };
  const px = (n: number) => `${Math.round(n * 10) / 10}px`, label = (id: string) => t.nodes.get(id)?.name ?? id;
  const row = (n: Node) => {
    const kids = kidsOf(n, v);
    return <div key={n.id} class="titem">{n.port && <div class="tvia">{/^\d/.test(n.port) ? `port ${n.port}` : n.mesh ? "by mesh" : n.port}</div>}
      <div class="tline">{box(n, false)}{fold(n)}</div>
      {kids.length > 0 && <div class="tkids">{kids.map(row)}</div>}</div>;
  };
  const tree = () => {
    const l = layout(t.root, v, room), boxes = [...l.boxes.values()];
    const lit = new Set<string>();
    for (let b = l.boxes.get(over); b; b = l.boxes.get(b.up)) lit.add(b.n.id);
    const line = (a: Box, b: Box, off = 0) => { const x1 = a.x + l.w, m = (x1 + b.x) / 2, y = lineY(b) + off; return `M${x1} ${lineY(a)}C${m} ${lineY(a)} ${m} ${y} ${b.x} ${y}`; };
    const spares = t.spares.filter((s) => s.under).map((s) => { const [a, b] = [l.boxes.get(s.of), l.boxes.get(s.to)]; return !a || !b ? null : a.x < b.x ? { s, a, b } : { s, a: b, b: a }; }).filter(Boolean);
    return <div class="ttree" style={{ width: px(l.width), height: px(l.height) }}>
      <svg width={l.width} height={l.height} aria-hidden="true">
        {boxes.filter((b) => b.up).map((b) => <path key={b.n.id} class={"tln" + (lit.has(b.n.id) ? " on" : "") + (b.n.mesh ? " mesh" : b.n.wifi ? " wifi" : "")} d={line(l.boxes.get(b.up), b)}
          style={{ strokeWidth: String(1.5 + 1.9 * Math.log10(1 + Math.max(...(b.n.bps ?? [0])) / 1e6)) }} />)}
        {spares.map(({ a, b }) => <path class="tln blocked" d={line(a, b, 17)} />)}
      </svg>
      {boxes.map((b) => box(b.n, l.tight, { left: px(b.x), top: px(b.y), width: px(l.w), height: px(b.h) }))}
      {boxes.filter((b) => b.up && b.n.port).map((b) => <span key={b.n.id} class="tport" style={{ left: px(b.x - (b.n.port.length > 2 ? 20 : 14)), top: px(lineY(b)) }}>{b.n.port}</span>)}
      {spares.map(({ s, b }) => <span class="tport blocked" title={`Port ${s.port} of ${label(s.of)}: blocked by the spanning tree`} style={{ left: px(b.x - 14), top: px(lineY(b) + 19) }}>{s.port}</span>)}
      {boxes.map((b) => fold(b.n, { left: px(b.x + l.w), top: px(lineY(b)) }))}
    </div>;
  };
  const Key = ({ cls, text }: { cls: string; text: string }) => <span><svg width="26" height="8" aria-hidden="true"><path d="M1 4h24" class={"tln " + cls} /></svg>{text}</span>;
  const notes = t.spares.map((s) => <p class="hint">Port {s.port} of {label(s.of)} is blocked by the spanning tree: a second way to {label(s.to)}. Right for a spare cable.</p>);
  return <div class="card" id="unifitopo">
    <div class="tbar"><Seg label="Clients" opts={[["count", "Clients counted"], ["all", "All clients"], ["none", "Devices only"]]} value={v.mode} pick={(m) => set({ mode: m as Mode, open: new Set() })} />
      {room >= NARROW && <div class="legend tkey"><Key cls="" text="cable" /><Key cls="mesh" text="mesh" />{t.spares.length > 0 && <Key cls="blocked" text="blocked, spare" />}<span>thicker: more traffic now</span></div>}</div>
    {error && <p class="msg err">Wired clients are not known: {error}</p>}
    <div class="tscroll">{room < NARROW ? row(t.root) : tree()}</div>
    {t.away.length > 0 && <p class="tgone"><span class="muted">Not reporting, so its place is not known:</span>{t.away.map((d) => <a href={`#/unifi/device/${d.mac}`}><i class="dot down"></i>{name(d)} <small>{ago(d)}</small></a>)}</p>}
    {notes}
    <p class="hint">Click a switch or access point to open its page, a count to see who is there. The number on a line is the port. Not shown: wired devices that sent nothing for 5 minutes, and what is at the router itself or at a switch that is not UniFi's.</p>
  </div>;
}
/** Narrower than this: a list. */
export const NARROW = 640;
