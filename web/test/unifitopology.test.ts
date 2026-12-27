// The Topology tab: who hangs on whom, and where the boxes go.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { behind, kidsOf, layout, topology } from "../src/pages/unifitopology";
import type { Known, Layout, Node, View } from "../src/pages/unifitopology";
import { goTo, pluggedIn, renderUnifi, renderUnifiConfig } from "../src/pages/unifi";
import { fullStatus } from "./status-full";

const m = (n: string) => `02:00:00:00:00:${n}`, [SW, FLEX, AP, MESH, OLD] = ["08", "0f", "0c", "0d", "0e"].map(m), LINK = "02:00:00:00:01:01";
const port = (n: number, o = {}) => ({ port: n, up: true, speed: 1000, uplink: n === 1, hosts: 1, connected: [], bps: [2e6, 1e5], ...o });
const dev = (mac: string, hostname: string, o = {}) => ({ mac, state: "adopted", hostname, model: "USC8", version: "7", ip: "192.0.2.61", network: "lan", uptime_s: 1, seen_s: 3, ports: [], ...o });
const client = (mac: string, hostname: string, signal = -50) => ({ mac, hostname, ip: "", signal, rate: 0, idle_s: 1 });
const wifi = (clients: any[], o = {}) => ({ ssid: "Home", band: "na", up: true, channel: 36, width: 80, power: 20, mesh: false, clients, ...o });
const devices = () => [
  dev(SW, "Switch", { ports: [port(1), port(2, { connected: [FLEX], hosts: 3 }), port(3, { connected: [AP], poe: 7400 }), port(4), port(5), port(6), port(8, { connected: [FLEX], blocked: true, hosts: 0 })] }),
  dev(FLEX, "Flex", { model: "USF5P", ports: [port(1), port(2)] }),
  dev(AP, "Hall", { radios: [{ band: "na", busy: 1 }], wifis: [wifi([client(m("a1"), "<b>phone</b>"), client(m("a2"), "", -80)]), wifi([client(m("0d"), "", -64)], { mesh: true, ssid: "", bssid: LINK })] }),
  dev(MESH, "Garden", { radios: [{ band: "na", busy: 1 }], wifis: [], joined: LINK, by_radio: true }),
  dev(OLD, "Attic", { seen_s: 7200, radios: [{ band: "na", busy: 1 }] })];
const host = (at: string, p: number, n: string, o = {}) => ({ at, port: p, mac: m(n), ip: "", vlan: 1, age_s: 1, ...o });
const hosts = [host(SW, 4, "b1"), host(SW, 5, "b2"), host(SW, 5, "b3", { ip: "192.0.2.9" }), host(FLEX, 2, "b4")];
const known = (all: any[]): Known => ({ name: (d) => d.hostname, away: (d) => d.seen_s === null || d.seen_s > 60, state: () => "ok", through: () => null, parent: (d) => all.find((p) => p !== d && p.wifis?.some((w: any) => w.mesh && w.bssid === d.joined)),
  signal: () => -64, plugged: pluggedIn, client: (mac) => mac === m("b1") ? "tv" : undefined, foreign: () => undefined, guess: () => undefined });
const status = (all: any[]) => fullStatus(1, { unifi: { networks: ["lan"], can_adopt: true, reports: 1, announcements: 1, waiting: [], devices: all }, dhcp_leases: [{ mac: m("b1"), ip: "192.0.2.5", hostname: "tv" }] });
const of = (all: any[], h = hosts) => topology(status(all), h, known(all));
const text = (n: Node): any => [n.port ?? "", n.name, ...n.kids.map(text)];
const view = (o: Partial<View> = {}): View => ({ mode: "count", open: new Set(), shut: new Set(), ...o });

test("who hangs on whom: by port, by mesh, at the router; clients where they are heard", () => {
  const t = of(devices());
  assert.deepEqual(text(t.root), ["", "leatos", ["lan0", "Switch",
    ["2", "Flex", ["2", m("b4")]], ["3", "Hall", ["", "2 Wi-Fi clients"], ["mesh", "Garden"]], ["4", "tv"], ["5", "2 devices"]]]);
  assert.deepEqual(t.away.map((d) => d.hostname), ["Attic"]);
  // The blocked port is not the way to the Flex, though fewer devices are heard there.
  assert.deepEqual(t.spares, [{ port: 8, of: SW, to: FLEX, under: true }]);
  assert.deepEqual([t.nodes.get(AP).info, t.nodes.get(MESH).info, t.nodes.get(FLEX).info], ["7.4 W", "-64 dBm", "USF5P"]);
  assert.equal(behind(t.root), 4 + 2 + 1 + 2 + 1);
  // Without the clients of the ports, and with a switch that is off: what was behind it is at the router.
  assert.deepEqual(text(of(devices(), []).root)[2].length, 4);
  const off = devices(); off[0].seen_s = 90;
  assert.deepEqual(of(off).root.kids.map((k) => k.name).sort(), ["Flex", "Hall"]);
});

test("without a name: a guess, before the IP address; real names first", () => {
  const all = devices(), t = topology(status(all), hosts, { ...known(all), guess: (mac) => mac === m("b3") || mac === m("a2") ? "Acme" : undefined });
  const five = t.root.kids[0].kids.find((k) => k.port === "5");
  assert.deepEqual(five.list.map((x) => [x.name, x.guess]), [[m("b2"), true], ["Acme", true]]);
  assert.deepEqual(t.nodes.get(AP).kids.find((k) => k.wifi).list.map((x) => [x.name, x.guess]), [["<b>phone</b>", false], ["Acme", true]]);
});

test("heard only above a switch of ours: behind that one, as it forgot who slept", () => {
  const flex = of(devices(), [host(SW, 2, "b1")]).nodes.get(FLEX);
  assert.deepEqual(flex.kids.map((k) => [k.name, k.port, k.info]), [["tv", undefined, "asleep, port not known"]]);
  // Behind an access point it stays at the port (control).
  const t = of(devices(), [host(SW, 3, "b1")]);
  assert.deepEqual(t.nodes.get(SW).kids.filter((k) => k.kind === "client").map((k) => [k.name, k.port]), [["tv", "3"]]);
});

test("two switches that each see the other below them", () => {
  const all = [dev(SW, "A", { ports: [port(2, { connected: [FLEX] })] }), dev(FLEX, "B", { ports: [port(3, { connected: [SW] })] })];
  const t = of(all, []), names: string[] = [], walk = (n: Node) => { names.push(n.name); n.kids.forEach(walk); };
  walk(t.root);
  assert.deepEqual(names.sort(), ["A", "B", "leatos"], "each once");
});

const clash = (l: Layout) => { const b = [...l.boxes.values()]; return b.flatMap((p, i) => b.slice(i + 1).filter((q) => p.x < q.x + l.w && q.x < p.x + l.w && p.y < q.y + q.h && q.y < p.y + p.h).map((q) => `${p.n.name}/${q.n.name}`)); };
test("the boxes: none over another, narrower where there is less room, many as one", () => {
  const chain = devices(), at = (n: number) => m(`1${n}`);
  for (let i = 0; i < 4; i++) chain.push(dev(at(i), `Switch ${i}`, { ports: [port(1), port(2, i < 3 ? { connected: [at(i + 1)] } : {}), port(3)] }) as any);
  (chain[1] as any).ports.push(port(5, { connected: [at(0)] }));
  const many = [...hosts, ...Array.from({ length: 9 }, (_, i) => host(at(0), 3 + i, `d${i}`))];
  (chain[5] as any).ports.push(...Array.from({ length: 8 }, (_, i) => port(4 + i)));
  const t = of(chain, many);
  for (const mode of ["count", "all", "none"] as const) for (const room of [640, 950, 1450]) assert.deepEqual(clash(layout(t.root, view({ mode }), room)), [], `${mode} ${room}`);
  const [wide, narrow] = [layout(t.root, view(), 1600), layout(t.root, view(), 950)];
  assert.deepEqual([wide.tight, narrow.tight, wide.width <= 1600], [false, true, true]);
  // Under its access point when it is tight, a column further otherwise.
  const x = (l: Layout, id: string) => l.boxes.get(id).x;
  assert.equal(x(narrow, AP + " wifi"), x(narrow, AP));
  assert.ok(x(wide, AP + " wifi") > x(wide, AP));
  assert.deepEqual(kidsOf(t.nodes.get(at(0)), view()).map((k) => k.name), ["Switch 1", "9 wired devices"]);
  assert.deepEqual(kidsOf(t.nodes.get(AP), view({ shut: new Set([AP]) })), []);
  // Tall: the router is on top.
  const tall = layout(of(chain, [...many, ...Array.from({ length: 30 }, (_, i) => host(FLEX, 2, `c${i}`))]).root, view({ mode: "all" }), 1600);
  assert.ok(tall.height > 760 && tall.boxes.get("router").y === 0);
});

test("the tab: asked for only while it is shown; folds, unfolds, says what is wrong", async () => {
  const g = globalThis as any, was = g.fetch, asked: string[] = [], wait = () => new Promise((r) => setTimeout(r, 20));
  let ok = true;
  g.fetch = async (path: string) => { asked.push(path); return { ok, status: ok ? 200 : 500, headers: new Headers(), json: async () => ok ? { hosts } : { error: "not today" } }; };
  const tab = () => document.getElementById("unifitabtopology") as any, names = () => [...tab().querySelectorAll(".tbox b")].map((b: any) => b.textContent);
  const press = (label: string) => [...tab().querySelectorAll("button")].find((b: any) => (b.getAttribute("aria-label") ?? b.textContent).startsWith(label)).click();
  try {
    renderUnifiConfig([]); goTo(""); renderUnifi(status(devices())); await wait();
    assert.ok(tab().hidden && !asked.some((p) => p.includes("/hosts")));
    goTo("topology"); await wait();
    assert.equal(tab().hidden, false);
    assert.deepEqual(asked.filter((p) => p.includes("/hosts")), ["/api/unifi/hosts"]);
    assert.ok(names().includes("tv") && names().includes("Garden"));
    assert.equal(tab().querySelector(`a.tbox[href="#/unifi/device/${AP}"] b`).textContent, "Hall");
    assert.equal(tab().querySelectorAll(".tln.blocked").length, 2, "the line and its key");
    assert.match(tab().textContent, /Port 8 of Switch is blocked.*second way to Flex/);
    assert.match(tab().querySelector(".tgone").textContent, /Attic/);
    press("2 Wi-Fi"); await wait();
    assert.equal(tab().querySelector("li a").textContent, "<b>phone</b>", "text, never HTML");
    assert.equal(tab().querySelector("li small.warn").textContent, "-80 dBm");
    press("Hide what hangs on it: Hall"); await wait();
    assert.ok(!names().includes("Garden"));
    press("Show what hangs on it: Hall"); press("Devices only"); await wait();
    assert.deepEqual(names().sort(), ["Flex", "Garden", "Hall", "Switch", "leatos"]);
    press("Clients counted");
    ok = false;
    const now = Date.now; Date.now = () => now() + 11_000;
    try { renderUnifi(status(devices())); await wait(); } finally { Date.now = now; }
    assert.match(tab().textContent, /Wired clients are not known: not today/);
    assert.ok(names().includes("Hall"), "the rest is still drawn");
  } finally { g.fetch = was; goTo(""); renderUnifiConfig([]); }
});
