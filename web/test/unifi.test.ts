// UniFi devices: the list from the status, and the switch that is left out of the config while off.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { behind, fillIn, flowSum, fillInWifi, goTo, keyIn, placeOf, pluggedIn, showLogin, mismatch, missing, readUnifi, readWifi, renderUnifi, renderUnifiConfig } from "../src/pages/unifi";
import { renderNets } from "../src/pages/networks";
import { advice, airLines, lastDay, overlap, plan, strangers } from "../src/pages/unifichannels";
import type { OnAir } from "../src/pages/unifichannels";
import { pageOf, route } from "../src/nav";
import { fullStatus } from "./status-full";

const box = () => document.getElementById("unifidevices") as any;
const dev = (o = {}) => ({ mac: "02:00:00:00:00:08", model: "USC8", version: "7.6.11.1", hostname: "USC-8", ip: "192.0.2.61",
  network: "lan", factory: true, reports: true, seen_s: 2, ...o });
const others = () => document.getElementById("unifiothers") as any;
const show = (unifi: any, dhcp_leases: any[] = []) => { renderUnifi(fullStatus(1, { unifi, dhcp_leases })); return box().textContent + others().textContent; };
const on = (...waiting: any[]) => ({ networks: ["lan", "iot"], can_adopt: true, devices: [] as any[], reports: 1, announcements: 1, waiting });

test("off, on without devices", () => {
  for (const off of [null, undefined /* a router from before it */]) assert.match(show(off), /^Off/);
  assert.match(show(on()), /No devices seen on lan, iot yet/);
  assert.ok(document.querySelector('.page[data-page="unifi"] [data-path="unifi.enabled"]'));
  assert.equal(pageOf("unifi.enabled"), "unifi");
});

test("devices: sorted, with what can be done with each", () => {
  show(on(dev({ mac: "02:00:00:00:00:0a", factory: false, model: "", version: "", hostname: "", seen_s: 65 }),
    dev({ mac: "02:00:00:00:00:09", reports: false }), dev()));
  const rows = (e: any) => [...e.querySelectorAll("tr")].slice(1).map((r: any) => r.textContent);
  assert.match(rows(box())[0], /USC-8USC8 · 02:00:00:00:00:08Ready.*192\.0\.2\.61lannowAdopt/);
  assert.match(rows(box())[1], /:09.*Found/);
  // What another controller has waits for nobody: not on top.
  assert.equal(rows(box()).length, 2);
  assert.match(others().querySelector(".card").textContent, /another controller.*set-inform.*UniFi device.*:0a.*Calls this router.* ago/);
  show(on());
  assert.ok((document.getElementById("unifinew") as any).hidden);
});

test("a device's own texts are text, never HTML", () => {
  show(on(dev({ hostname: "<img src=x onerror=alert(1)>" })));
  assert.ok(!box().querySelector("img"));
});

const ours = (o = {}) => ({ mac: "02:00:00:00:00:08", state: "adopted", model: "USC8", version: "7.6.11.1", hostname: "USC-8",
  ip: "192.0.2.61", network: "lan", uptime_s: 100, seen_s: 3, ...o });
const list = () => document.getElementById("unifiadopted") as any;
/** The view of the device that is open. */
const adopted = () => document.getElementById("unifidevice") as any;
const MAC = "02:00:00:00:00:08";
const open = (mac = MAC) => goTo(`device/${mac}`);
const tabs = () => document.getElementById("unifitabs") as any;
const labels = (e: any) => [...e.querySelectorAll("button")].map((b: any) => b.textContent);

test("Adopt only for a device in factory state, and only where its key can be kept", () => {
  show(on(dev(), dev({ mac: "02:00:00:00:00:09", factory: false })));
  assert.deepEqual([labels(box()), labels(others())], [["Adopt"], ["Take over"]]);
  assert.match(show({ ...on(dev()), can_adopt: false }), /nowhere to keep their keys/);
  assert.deepEqual(labels(box()), []);
});

test("adopted devices: state and buttons", () => {
  show(on());
  assert.ok((document.getElementById("unificard") as any).hidden);
  for (const [o, state, buttons] of [
    [{}, /Connected/, ["Blink", "Restart", "Forget"]], [{ seen_s: 90 }, /Not reporting/, ["Remove from the list", "Forget"]],
    [{ seen_s: null, model: "", hostname: "", ip: null, network: "" }, /Not seen yet/, ["Remove from the list", "Forget"]],
    [{ state: "adopting" }, /Adopting/, ["Forget"]], [{ state: "reset" }, /Was reset/, ["Adopt again", "Forget"]],
    [{ state: "leaving" }, /Leaving/, ["Remove now"]],
  ] as [any, RegExp, string[]][]) {
    show({ ...on(), devices: [ours(o)] });
    assert.ok(!(document.getElementById("unificard") as any).hidden);
    assert.match(list().textContent, state);
    assert.deepEqual(labels(list()), [], "nothing to press by mistake in the list");
    open();
    assert.match(adopted().textContent, state);
    assert.deepEqual(labels(adopted()), buttons);
    // What removes a device never looks like the main action.
    assert.equal(adopted().querySelectorAll("button.plain.dangertext").length, buttons.filter((b) => !["Adopt again", "Restart", "Blink"].includes(b)).length);
    goTo("");
  }
});

// ---- Switch ports
const sw = (o = {}) => ours({ config: "none", problem: null, ports: [{ port: 1, up: true, speed: 1000, uplink: true, hosts: 9 },
  { port: 2, up: false, speed: 0, uplink: false, hosts: 0 }, { port: 3, up: true, speed: 100, uplink: false, hosts: 1 }], ...o });
const click = (text: string) => [...adopted().querySelectorAll("button")].find((b: any) => b.textContent === text).click();
const square = (port: number) => adopted().querySelector(`[data-port="${port}"]`) as any;
const field = (k: string, port: number) => {
  if (square(port).getAttribute("aria-pressed") !== "true") square(port).click();
  return adopted().querySelector(`.uportedit [data-key="${k}"]`) as any;
};
const pick = (k: string, port: number, v: any) => {
  const e = field(k, port);
  if (e.type === "checkbox") { e.checked = v; e.dispatchEvent(new Event("change", { bubbles: true })); }
  else { e.value = v; e.dispatchEvent(new Event(e.tagName === "SELECT" ? "change" : "input", { bubbles: true })); }
};

test("switch ports: only what differs from the defaults is saved", () => {
  renderNets([{ name: "lan", ports: ["lan0"], ipv4: "10.0.0.1/24" }, { name: "iot", ports: ["lan0"], vlan: 20 },
    { name: "guest", ports: ["lan0"], vlan: 30 }, { name: "lab", ports: ["lan1"], vlan: 40 }] as any);
  renderUnifiConfig([]);
  show({ ...on(), devices: [sw()] });
  open();
  assert.ok(square(3).disabled, "seen, not set");
  assert.match(adopted().textContent, /only watched/);
  assert.deepEqual(readUnifi(), []);
  const box = adopted().querySelector("input[type=checkbox]");
  box.checked = true; box.dispatchEvent(new Event("change", { bubbles: true }));
  assert.deepEqual(readUnifi(), [{ mac: MAC }], "managed, all defaults");
  // The port to the router: a name, nothing else.
  assert.ok(!field("network", 1));
  assert.match(adopted().textContent, /Leads to this router/);
  assert.match(square(1).textContent, /to router/);
  // Networks that get to the switch: not one on another port of the router.
  assert.deepEqual([...field("network", 3).options].map((o: any) => o.value), ["", "iot", "guest"]);
  pick("network", 3, "iot"); pick("tagged", 3, "none"); pick("name", 3, "TV");
  pick("enabled", 2, false);
  assert.deepEqual(readUnifi(), [{ mac: MAC, port: [{ port: 2, enabled: false }, { port: 3, name: "TV", network: "iot", tagged: [] }] }]);
  assert.match(square(3).textContent, /TViot100 M/);
  assert.match(square(2).textContent, /off/);
  assert.equal(field("name", 3).dataset.path, "unifi.device[0].port[1].name", "as the router names it");
  pick("enabled", 2, true); pick("network", 3, ""); pick("tagged", 3, "all"); pick("name", 3, "");
  assert.deepEqual(readUnifi(), [{ mac: MAC }], "stays managed: the switch must get the defaults");
});

test("switch ports: a saved configuration comes back as it was, also while the switch is away", () => {
  const list = [{ mac: MAC, name: "Office", port: [{ port: 2, tagged: ["guest"] }, { port: 7, network: "iot" }] }, { mac: "02:00:00:00:00:09" }];
  renderUnifiConfig(structuredClone(list));
  assert.deepEqual(readUnifi(), list);
  show({ ...on(), devices: [sw({ config: "applied" })] });
  assert.deepEqual(readUnifi(), list);
  assert.match(adopted().textContent, /Office/);
  assert.match(adopted().textContent, /Applied\./);
  assert.equal(field("tagged", 2).value, "some");
});

test("switch ports: what became of the configuration", () => {
  show({ ...on(), devices: [sw({ config: "failed" })] });
  assert.ok(labels(adopted()).includes("Send again"));
  show({ ...on(), devices: [sw({ config: "refused", problem: "network <b>x</b> is not here" })] });
  assert.match(adopted().textContent, /Not sent\. network <b>x<\/b> is not here/);
});

test("switch ports: a switch that confirms but does something else is noticed", () => {
  const nets = [{ name: "iot", vlan: 20 }, { name: "guest", vlan: 30 }], d = sw({ config: "applied" }) as any;
  const p = (o = {}) => ({ port: 3, up: true, speed: 1000, uplink: false, hosts: 1, vlans: [20], ...o });
  const iot = { port: 3, network: "iot", tagged: [] as string[] };
  assert.equal(mismatch(d, p(), iot, nets), "");
  assert.equal(mismatch(d, p({ vlans: [1, 20] }), iot, nets), "devices in lan");
  assert.equal(mismatch(d, p({ vlans: [2] }), iot, nets), "devices in VLAN 2");
  assert.equal(mismatch(d, p({ vlans: [1, 20, 30] }), undefined, nets), "", "the default carries all");
  assert.equal(mismatch(d, p({ vlans: [30] }), { port: 3, tagged: ["guest"] }, nets), "");
  assert.equal(mismatch(d, p(), { port: 3, enabled: false }, nets), "still on");
  assert.equal(mismatch({ ...d, config: "sent" }, p({ vlans: [2] }), iot, nets), "", "not before it confirmed");
});

test("the management network: kept in the config, and what is untagged stays so after the move", () => {
  renderUnifiConfig([{ mac: MAC, management: "guest", port: [{ port: 3, network: "iot" }] }]);
  show({ ...on(), devices: [sw({ config: "checking", problem: "guest (VLAN 30) does not reach the switch yet", base: "lan" })] });
  assert.match(adopted().textContent, /Not moved yet\. guest \(VLAN 30\)/);
  const menu = () => adopted().querySelector('[data-key="management"]') as any;
  assert.equal(menu().dataset.path, "unifi.device[0].management");
  assert.match(adopted().textContent, /only its reset button/);
  show({ ...on(), devices: [sw({ config: "applied", base: "lan", network: "guest" })] });
  assert.deepEqual([...menu().options].map((o: any) => o.textContent), ["lan (untagged)", "iot", "guest"]);
  assert.equal(field("network", 2).options[0].textContent, "lan (untagged)");
  assert.doesNotMatch(adopted().textContent, /reset button/);
  menu().value = ""; menu().dispatchEvent(new Event("change", { bubbles: true }));
  assert.deepEqual(readUnifi(), [{ mac: MAC, port: [{ port: 3, network: "iot" }] }]);
});

test("a model never tried: said, to be allowed, the first configuration and PoE", () => {
  renderUnifiConfig([{ mac: MAC }]);
  const ports = (mw: number) => [{ port: 1, up: true, speed: 1000, uplink: true, hosts: 9, poe: 0 },
    { port: 2, up: true, speed: 1000, uplink: false, hosts: 0, poe: mw }, { port: 3, up: true, speed: 100, uplink: false, hosts: 1, poe: null }];
  const lite = (o = {}) => show({ ...on(), devices: [sw({ model: "US8P60", support: "untested", ports: ports(4200), ...o })] });
  lite({ config: "refused", problem: "never tried" });
  assert.match(adopted().textContent, /US8P60 not tried/);
  assert.match(adopted().textContent, /only its reset button helps/);
  const allow = adopted().querySelector('[data-key="untested"]') as any;
  allow.checked = true; allow.dispatchEvent(new Event("change", { bubbles: true }));
  assert.deepEqual(readUnifi(), [{ mac: MAC, untested: true }]);
  assert.doesNotMatch(adopted().textContent, /only its reset button helps/);
  lite({ config: "first" });
  assert.match(adopted().textContent, /First configuration\. With the defaults only/);
  assert.ok(!labels(adopted()).includes("Go on anyway"));
  lite({ config: "first", problem: "not back since the first configuration (link or power): port 2" });
  assert.ok(labels(adopted()).includes("Go on anyway"));
  // PoE: only where the port can, never towards the router.
  assert.ok(!field("poe", 1));
  assert.ok(!field("poe", 3));
  assert.match(square(2).textContent, /4\.2 W/);
  pick("poe", 2, false);
  assert.deepEqual(readUnifi(), [{ mac: MAC, untested: true, port: [{ port: 2, poe: false }] }]);
  const want = { port: 2, poe: false }, d = (mw: number) => sw({ config: "applied", ports: ports(mw) }) as any;
  assert.equal(mismatch(d(4200), d(4200).ports[1], want, []), "still supplies power");
  assert.equal(mismatch(d(0), d(0).ports[1], want, []), "");
  // No PoE at all: no column. Not to be configured: said.
  show({ ...on(dev({ support: null, model: "USMINI" })), devices: [sw({ support: "tested" })] });
  assert.ok(!field("poe", 2));
  assert.match(box().textContent, /USMINI \(only watched\)/);
  show({ ...on(), devices: [ours({ support: null, ports: [] })] });
  assert.match(adopted().textContent, /Watched/);
});

test("another controller's device: taken over with its key", () => {
  // One that only announces itself has to be sent here first.
  show(on(dev({ factory: false, reports: false })));
  assert.deepEqual([labels(box()), labels(others())], [[], []]);
  for (const [key, state] of [["checking", /Checking the key/], ["wrong", /Wrong key/], [null, /Calls this router/]] as [any, RegExp][]) {
    show(on(dev({ factory: false, key })));
    const at = key ? box() : others();
    assert.match(at.textContent, state);
    assert.deepEqual(labels(at), ["Take over"]);
  }
  show({ ...on(), devices: [ours({ foreign: true })] });
  assert.match(adopted().textContent, /Taken over/);
  assert.deepEqual(labels(adopted()), ["Blink", "Restart", "Let go"], "never a reset by mistake");
  show({ ...on(), devices: [ours({ foreign: true, state: "reset" })] });
  assert.deepEqual(labels(adopted()), ["Adopt again", "Forget"]);
});

test("a key as typed or pasted", () => {
  const key = "0123456789abcdef0123456789ABCDEF";
  for (const s of [key, ` ${key}\n`, `mgmt.authkey=${key}`, `authkey=${key}`]) assert.equal(keyIn(s), key, s);
  for (const s of ["", key.slice(1), key + "0", key.replace("0", "g"), `x=${key}`, `${key} ${key}`]) assert.equal(keyIn(s), null, s);
});

test("the old controller's settings fill in the form, and only that", async () => {
  const mac = "02:00:00:00:00:08", port = (n: number) => ({ port: n, up: true, speed: 1000, uplink: n === 8, hosts: 0, poe: n < 5 ? 0 : null });
  renderUnifiConfig([{ mac }]);
  show({ ...on(), devices: [ours({ foreign: true, base: "lan", ports: [1, 2, 3, 8].map(port) })] });
  open();
  assert.match(adopted().textContent, /Fill in the ports/);
  assert.deepEqual(readUnifi(), [{ mac }]);
  fillIn(mac, { management: "", notes: ["port 3: <b>x</b>"], ports: [
    { port: 1, name: "TV", enabled: true, poe: false, network: "iot", tagged: [] },
    { port: 2, name: "", enabled: true, poe: true, network: "", tagged: null },
    { port: 3, name: "", enabled: false, poe: true, network: "", tagged: [] },
    { port: 77, name: "", enabled: false, poe: true, network: "", tagged: [] }] });
  assert.deepEqual(readUnifi(), [{ mac, port: [
    { port: 1, name: "TV", poe: false, network: "iot", tagged: [] }, { port: 3, enabled: false, tagged: [] }] }]);
  // Without a new status: what came of it is there at once.
  await new Promise((done) => setTimeout(done, 20));
  assert.match(adopted().textContent, /Not taken over:port 3: <b>x<\/b>/);
  show({ ...on(), devices: [ours({ base: "lan", ports: [1, 2, 3, 8].map(port) })] });
  assert.doesNotMatch(adopted().textContent, /Fill in the ports/, "only for one taken over");
});

test("an access point: its Wi-Fi and clients, only watched", () => {
  const mac = "02:00:00:00:00:0c", c = (o = {}) => ({ mac: "02:00:00:00:01:01", hostname: "<b>x</b>", ip: "", signal: -56, rate: 455800, idle_s: 2, ...o });
  const w = (o = {}) => ({ ssid: "Home", band: "na", up: true, channel: 48, width: 40, power: 17, mesh: false, clients: [] as any[], ...o });
  const ap = (wifis: any[]) => ({ ...on(), devices: [ours({ mac, model: "UAP6MP", support: null, ports: [], radios: [{ band: "na", busy: 7 }], wifis })] });
  show(ap([w({ ssid: "vwire-1", mesh: true, clients: [c({ mac: "02:00:00:00:01:02", signal: -80 })] }), w({ clients: [c()] }), w({ ssid: "Off", band: "ng", up: false })]));
  assert.match(list().textContent, /1 client/, "without the access point behind it");
  open(mac);
  const text = adopted().textContent;
  assert.match(text, /Connected by mesh 1.*not known here 02:00:00:00:01:02.*-80 dBm.*Clients 1/);
  assert.match(text, /Home5 GHz48 40 MHz17 dBm7 %1–Off2\.4 GHzoff–0–Mesh link5 GHz/);
  assert.match(text, /<b>x<\/b> 02:00:00:00:01:01.*-56 dBm456 Mbit\/s/);
  assert.equal(adopted().querySelectorAll("td.warn").length, 1); // the weak one
  assert.ok(!adopted().querySelector("input"));
  show(ap([w()]));
  assert.doesNotMatch(adopted().textContent, /by mesh/);
});

test("mesh links: a list of their own, by the names of the access points", () => {
  const [mac, one, two] = ["0c", "0d", "0e"].map((n) => `9c:00:00:00:00:${n}`), bssid = "ea:00:00:00:02:01";
  const w = (o = {}) => ({ ssid: "vwire-1", band: "na", up: true, channel: 48, width: 40, power: 17, mesh: true, clients: [] as any[], ...o });
  const at = (m: string) => ({ mac: m, hostname: "", ip: "", signal: -60, rate: 6000, idle_s: 1 });
  const child = (m: string, n: number, o = {}) => ours({ mac: m, model: "U7UKU", hostname: `Child${n}`, ip: `192.0.2.${n}`, ports: [], by_radio: true, joined: bssid, wifis: [w({ bssid: `9c:00:00:01:00:0${n}` })], ...o });
  const page = (clients: any[], ...children: any[]) => { show({ ...on(), devices: [ours({ mac, model: "UAP6MP", hostname: "Parent", ports: [], wifis: [w({ bssid, clients })] }), ...children] }); return adopted().textContent; };
  renderUnifiConfig([]);
  page([]); open(mac);
  assert.doesNotMatch(page([]), /Connected by mesh/);
  // Two: by the address of their own radio, but for the first byte.
  assert.match(page([at("a2:00:00:01:00:02"), at("a2:00:00:01:00:01")], child(one, 1), child(two, 2)), /Connected by mesh 2.*Child1192\.0\.2\.1-60 dBm6 Mbit\/s.*Child2192\.0\.2\.2.*Clients 0/);
  // Another address: named only while there is no doubt, and never one that hangs elsewhere.
  assert.match(page([at("a2:00:00:09:00:09")], child(one, 1)), /Child1/);
  assert.match(page([at("a2:00:00:09:00:09")], child(one, 1), child(two, 2)), /not known here/);
  assert.match(page([at("a2:00:00:01:00:01")], child(one, 1, { joined: null })), /not known here/);
  open(one);
  assert.match(page([at("a2:00:00:01:00:01")], child(one, 1)), /Connected bymesh, to Parent/);
});

test("Wi-Fi clients by the names of the Clients page", () => {
  const mac = "02:00:00:00:00:0c", c = (n: number, o = {}) => ({ mac: `02:00:00:00:01:0${n}`, hostname: "", ip: "", signal: -50, rate: 1000, idle_s: 1, ...o });
  const air = { ssid: "Home", band: "na", up: true, channel: 48, width: 40, power: 17, mesh: false, clients: [c(1), c(2, { hostname: "its-own" }), c(3), c(4, { hostname: "espressif" })] };
  renderUnifiConfig([]);
  show({ ...on(), devices: [ours({ mac, model: "UAP6MP", ports: [], radios: [{ band: "na", busy: 1 }], wifis: [air] })] },
    [{ mac: "02:00:00:00:01:03", hostname: "feeder", ip: "192.0.2.9" }, { mac: "02:00:00:00:01:04", hostname: "lamp", ip: "192.0.2.10" }]);
  open(mac);
  const text = [...adopted().querySelectorAll("tr")].map((r: any) => r.textContent).join("\n");
  assert.match(text, /feeder 02:00:00:00:01:03192\.0\.2\.9.*\nits-own.*\nlamp.*192\.0\.2\.10.*\nprivate address · 01:01 02:00:00:00:01:01/);
});

test("Reconnect asks the access point for that client, and says when it cannot", async () => {
  const mac = "02:00:00:00:00:0c", client = "02:00:00:00:01:01", asked: string[] = [], g = globalThis as any, was = g.fetch;
  const w = (o: any) => ({ ssid: "Home", band: "ng", up: true, channel: 1, width: 20, power: 6, mesh: false, clients: [{ mac: client, hostname: "lamp", ip: "", signal: -77, rate: 1000, idle_s: 1 }], ...o });
  const page = (state = "adopted") => show({ ...on(), devices: [ours({ mac, state, model: "UAP6MP", ports: [], wifis: [w({}), w({ ssid: "vwire-1", mesh: true })] })] });
  const buttons = () => [...adopted().querySelectorAll("button")].filter((b: any) => /^(Reconnect|Asked)$/.test(b.textContent)) as any[];
  let status = 200;
  g.fetch = async (path: string, o: any) => { asked.push(`${o.method} ${path}`); return { ok: status === 200, status, headers: new Headers(), text: async () => "", json: async () => ({ error: "not connected" }) }; };
  try {
    page(); open(mac);
    assert.equal(buttons().length, 1, "not for the access point on the mesh link");
    status = 409; buttons()[0].click();
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual([buttons()[0].textContent, document.getElementById("unifimsg").textContent], ["Reconnect", "not connected"]);
    status = 200; buttons()[0].click();
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual([buttons()[0].textContent, buttons()[0].disabled, document.getElementById("unifimsg").textContent], ["Asked", true, ""]);
    assert.deepEqual([...new Set(asked)], ["POST /api/unifi/kick?mac=02%3A00%3A00%3A00%3A00%3A0c&client=02%3A00%3A00%3A00%3A01%3A01"]);
  } finally { g.fetch = was; }
  page("leaving");
  assert.equal(buttons().length, 0);
});

test("no management network for one with Mesh Connect, but a way back", () => {
  const mac = "02:00:00:00:00:0c";
  const page = (cfg = {}) => {
    renderUnifiConfig([{ mac, ...cfg }]);
    show({ ...on(), devices: [ours({ mac, model: "U7UKU", support: "tested", base: "lan", network: "lan", ports: [], by_radio: true, radios: [{ band: "na", busy: 1 }], wifis: [] })] });
    open(mac);
    return adopted().querySelector('[data-key="management"]') as any;
  };
  assert.ok(page(), "a choice without Mesh Connect");
  assert.equal(page({ mesh_connect: true }), null);
  assert.match(adopted().textContent, /With Mesh Connect its own address stays in lan/);
  assert.deepEqual(readUnifi(), [{ mac, mesh_connect: true }]);
  const back = page({ mesh_connect: true, management: "iot" });
  assert.deepEqual([...back.options].map((o: any) => o.value), ["", "iot"]);
  assert.match(adopted().textContent, /has to be in lan: choose that/);
  renderUnifiConfig([]);
});

test("Restart names what is behind the device and says so until it is back", async () => {
  const [sw1, sw2, ap, child] = ["01", "02", "03", "04"].map((n) => `02:00:00:00:00:${n}`), g = globalThis as any, was = g.fetch, now = Date.now, asked: string[] = [];
  const p = (port: number, o = {}) => ({ port, up: true, speed: 1000, uplink: false, hosts: 1, vlans: [1], connected: [] as string[], poe: null as number | null, ...o });
  const w = { ssid: "vwire-1", band: "na", up: true, channel: 48, width: 40, power: 17, mesh: true, bssid: "ea:00:00:00:02:01", clients: [] as any[] };
  const devices = (o = {}) => [
    ours({ mac: sw1, hostname: "Main", uptime_s: 9000, seen_s: 1, ports: [p(1, { uplink: true }), p(2, { connected: [sw2], poe: 4000 })], ...o }),
    ours({ mac: sw2, hostname: "Flex", ports: [p(1, { uplink: true, connected: [sw1] }), p(5, { connected: [ap] })] }),
    ours({ mac: ap, hostname: "Office", model: "UAP6MP", ports: [], wifis: [w] }),
    ours({ mac: child, hostname: "Garden", model: "U7UKU", ports: [], by_radio: true, joined: w.bssid, wifis: [] })];
  const page = (o = {}) => { const list = devices(o); show({ ...on(), devices: list }); return list; };
  const button = () => [...adopted().querySelectorAll("button")].find((b: any) => b.textContent === "Restart") as any;
  renderUnifiConfig([]);
  const all = page(), names = (i: number) => behind(all[i], all).map((d) => d.hostname).sort();
  assert.deepEqual([names(0), names(1), names(2), names(3)], [["Flex", "Garden", "Office"], ["Garden", "Office"], ["Garden"], []]);
  open(sw1);
  g.fetch = async (path: string, o: any) => { asked.push(`${o.method} ${path}`); return { ok: true, status: 200, headers: new Headers(), text: async () => "", json: async () => ({}) }; };
  const proto = g.HTMLElement.prototype, modal = proto.showModal;
  proto.showModal = function () { this.setAttribute("open", ""); };
  try {
    button().click();
    await new Promise((r) => setTimeout(r, 20));
    const dialog = document.querySelector("dialog[open]") as any;
    assert.match(dialog.textContent, /behind it: Flex, Garden, Office\..*powers over the cable restart/);
    assert.deepEqual(asked, [], "asks first");
    dialog.close ??= () => {};
    ([...dialog.querySelectorAll("button")].find((b: any) => b.textContent === "Restart") as any).click();
    await new Promise((r) => setTimeout(r, 20));
    if (asked.length) {
      assert.deepEqual(asked, [`POST /api/unifi/restart?mac=${encodeURIComponent(sw1)}`]);
      page(); assert.match(adopted().textContent, /Restarting/); assert.ok(button().disabled);
      const t = now(); Date.now = () => t + 90000;
      page({ seen_s: 80 }); assert.match(adopted().textContent, /Restarting/, "silent: still");
      page({ uptime_s: 30, seen_s: 2 }); assert.doesNotMatch(adopted().textContent, /Restarting/);
    } else assert.fail("not sent");
  } finally { g.fetch = was; Date.now = now; proto.showModal = modal; }
  page({ seen_s: 4000 });
  assert.equal(button(), undefined, "not for one that does not report");
});

test("Blink, and the power of a port off and on", async () => {
  const [sw1, sw2, ap] = ["01", "02", "03"].map((n) => `02:00:00:00:00:${n}`), g = globalThis as any, was = g.fetch, sent: string[] = [];
  const p = (port: number, o = {}) => ({ port, up: true, speed: 1000, uplink: false, hosts: 1, vlans: [1], connected: [] as string[], poe: null as number | null, ...o });
  const page = (o = {}) => show({ ...on(), devices: [
    ours({ mac: sw1, hostname: "Main", seen_s: 1, config: "applied", ports: [p(1, { uplink: true, poe: 5000 }), p(2, { connected: [sw2], poe: 4000 }), p(3, { poe: 0 }), p(4, { poe: 900 })], ...o }),
    ours({ mac: sw2, hostname: "Flex", ports: [p(1, { uplink: true, connected: [sw1] }), p(5, { connected: [ap] })] }),
    ours({ mac: ap, hostname: "Office", model: "UAP6MP", ports: [], wifis: [] })] });
  const button = (t: string) => [...adopted().querySelectorAll("button")].find((b: any) => b.textContent === t) as any;
  const wait = () => new Promise((r) => setTimeout(r, 20));
  g.fetch = async (path: string, o: any) => { if (o.method !== "GET") sent.push(`${o.method} ${path}`); return { ok: true, status: 200, headers: new Headers(), text: async () => "", json: async () => ({}) }; };
  const proto = g.HTMLElement.prototype, modal = proto.showModal, close = proto.close;
  proto.showModal = function () { this.setAttribute("open", ""); }; proto.close = function () { this.removeAttribute("open"); };
  const mac = encodeURIComponent(sw1);
  try {
    renderUnifiConfig([{ mac: sw1, port: [{ port: 4, poe: false }] } as any]);
    page(); open(sw1);
    button("Blink").click(); await wait();
    assert.ok(button("Stop blinking"), "at once, though it has not reported yet");
    button("Stop blinking").click(); await wait();
    assert.deepEqual(sent.splice(0), [`POST /api/unifi/locate?mac=${mac}`, `POST /api/unifi/unlocate?mac=${mac}`]);
    const text = "Switch power off and on", has = (n: number) => { if (square(n).getAttribute("aria-pressed") !== "true") square(n).click(); return !!button(text); };
    assert.deepEqual([1, 2, 3, 4].map(has), [false, true, false, false], "not to the router, nothing fed, off in the config");
    has(2); button(text).click(); await wait();
    const dialog = document.querySelector("dialog[open]") as any;
    assert.match(dialog.textContent, /Port 2 of Main.*restarts: Flex\..*go offline, too: Office\./);
    assert.deepEqual(sent, [], "asks first");
    ([...dialog.querySelectorAll("button")].find((b: any) => b.textContent === "Off and on") as any).click(); await wait();
    assert.deepEqual(sent, [`POST /api/unifi/power?mac=${mac}&port=2`]);
    page({ cycling: 2 }); assert.ok(button("Power is off and on again…").disabled);
    page({ config: "sent" }); assert.ok(!button(text), "not while it takes settings");
  } finally { g.fetch = was; proto.showModal = modal; proto.close = close; }
});

test("which access points a client may use: saved per access point, and undone", () => {
  const [a, b] = ["0c", "0d"].map((n) => `02:00:00:00:00:${n}`), phone = "02:00:00:00:01:01", other = "02:00:00:00:01:02";
  const st = { ...on(), devices: [ours({ mac: a, hostname: "Office", model: "UAP6MP", support: "tested", ports: [], radios: [{ band: "na", busy: 3 }], wifis: [] }), ours({ mac: b, hostname: "Garden", model: "UAP6MP", support: "tested", ports: [], radios: [{ band: "na", busy: 3 }], wifis: [] })] };
  renderUnifiConfig([{ mac: a, refuse: [other] }, { mac: b }], []);
  show(st); goTo(`client/${phone}`); show(st);
  const card = () => document.getElementById("unifimayuse") as any, boxes = () => [...card().querySelectorAll("input")] as any[];
  const click = (i: number) => { boxes()[i].checked = !boxes()[i].checked; boxes()[i].dispatchEvent(new Event("change", { bubbles: true })); };
  assert.match(card().textContent, /Garden.*Office/); assert.deepEqual(boxes().map((x) => x.checked), [true, true]);
  click(1);
  assert.deepEqual(readUnifi().map((d) => d.refuse), [[other, phone], undefined], "the others stay");
  assert.doesNotMatch(card().textContent, /cannot use your Wi-Fi/);
  click(0); assert.match(card().textContent, /cannot use your Wi-Fi at all/);
  click(0); click(1);
  assert.deepEqual(readUnifi(), [{ mac: a, refuse: [other] }, { mac: b }]);
  renderUnifiConfig([], []); goTo("");
});

test("traffic now: ports, access points, the list", () => {
  const port = (n: number, o = {}) => ({ port: n, up: true, speed: 1000, uplink: false, hosts: 0, ...o });
  const row = () => [...list().querySelectorAll("tr.orow td:nth-child(5)")].map((r: any) => r.textContent);
  const ports = [port(1, { uplink: true, bps: [9e6, 9e6] }), port(2, { bps: [12_300_000, 340_000] }), port(3, { bps: [1_500_000_000, 0] }), port(4, { bps: [900, 20] }), port(5, { bps: null }), port(6, { up: false, bps: [5e6, 5e6] })];
  goTo("");
  show({ ...on(), devices: [ours({ ports })] });
  // Without the port to the router: that carries the same once more. What a port without a link had is over.
  assert.deepEqual(row(), ["↓ 1.51 Gbit/s ↑ 340 kbit/s"]);
  show({ ...on(), devices: [ours({ ports, seen_s: 90 })] }); assert.deepEqual(row(), ["–"], "not reporting: not known");
  show({ ...on(), devices: [ours({ ports: ports.slice(1) })] }); assert.deepEqual(row(), ["–"], "which one leads to the router is not known: it would count twice");
  show({ ...on(), devices: [ours({ ports })] }); open();
  const flow = (n: number) => square(n).querySelector(".uflow")?.textContent;
  assert.deepEqual([2, 3, 4, 5, 6].map(flow), ["↓12M ↑340k", "↓1.5G ↑0k", "idle", "\u00a0", "\u00a0"], "each has the line, so all stay level");
  assert.match(square(2).title, /12\.3 Mbit\/s down .*340 kbit\/s up/); assert.doesNotMatch(square(6).title, /Going/);
  // A router from before it.
  show({ ...on(), devices: [ours({ ports: [port(1), port(2)] })] }); assert.equal(flow(2), undefined);
  // Mesh links count, too: they go over the same radio.
  const c = (o = {}) => ({ mac: "02:00:00:00:01:01", hostname: "phone", ip: "", signal: -56, rate: 455800, idle_s: 2, bps: [2e6, 1e6], ...o });
  const w = (o = {}) => ({ ssid: "Home", band: "na", up: true, channel: 48, width: 40, power: 17, mesh: false, clients: [c()], bps: [3e6, 1e6], ...o });
  show({ ...on(), devices: [ours({ ports: [], radios: [{ band: "na", busy: 7 }], wifis: [w(), w({ ssid: "vwire", mesh: true, clients: [c({ mac: "02:00:00:00:01:02", bps: null })], bps: [4e6, 0] })] })] });
  assert.match(adopted().textContent, /Home5 GHz48 40 MHz17 dBm7 %1↓ 3\.0 Mbit\/s ↑ 1\.0 Mbit\/sMesh link.*%1↓ 4\.0 Mbit\/s ↑ 0 bit\/s/);
  assert.match(adopted().textContent, /phone.*456 Mbit\/s↓ 2\.0 Mbit\/s ↑ 1\.0 Mbit\/snow/);
  goTo(""); assert.deepEqual(row(), ["↓ 7.0 Mbit/s ↑ 1.0 Mbit/s"]);
  assert.equal(flowSum([{ bps: null }, {}]), null); assert.deepEqual(flowSum([{ bps: null }, { bps: [1, 2] }]), [1, 2]);
});

test("CPU and memory in the details, while it reports", () => {
  const text = (o = {}) => { show({ ...on(), devices: [ours(o)] }); open(); return adopted().textContent; };
  assert.match(text({ cpu: 0, memory: 24, memory_mib: 895 }), /CPU0 %Memory24 % of 895 MiBRunning for/);
  assert.match(text({ cpu: 7, memory: 24, memory_mib: 0 }), /CPU7 %Memory24 %Running/);
  for (const o of [{}, { cpu: null, memory: null, memory_mib: 0 }, { cpu: 7, memory: 24, seen_s: 90 }]) assert.doesNotMatch(text(o), /CPU|Memory/);
  goTo("");
});

test("Clients: all of the last day, and where one was", async () => {
  const [a, b, phone, lamp] = ["03", "04", "a1", "a2"].map((n) => `02:00:00:00:00:${n}`), g = globalThis as any, was = g.fetch, asked: string[] = [];
  const radio = [{ band: "na", busy: 3 }], stay = (ap: string, o = {}) => ({ ap, ssid: "Home", band: "na", from_s: 600, to_s: 4, on: true, again: 0, signal: -56, worst: -60, ...o });
  const st = { ...on(), devices: [ours({ mac: a, hostname: "Office", ports: [], radios: radio, wifis: [] }), ours({ mac: b, hostname: "Garden", ports: [], radios: radio, wifis: [] })] };
  const answers: Record<string, any> = {
    "/api/unifi/clients": { clients: [{ mac: phone, moves: 2, ...stay(a) }, { mac: lamp, moves: 0, ...stay(b, { on: false, to_s: 7200, signal: -80 }) }] },
    [`/api/unifi/clients?mac=${encodeURIComponent(phone)}`]: { stays: [stay(b, { from_s: 7000, to_s: 600, on: false, signal: -79, worst: -85, signals: [[6900, -78], [6600, -80]] }), stay(a, { again: 3, signals: [[150, -56]] })] },
  };
  g.fetch = async (path: string) => { asked.push(path); const j = answers[path]; return { ok: !!j, status: j ? 200 : 404, headers: new Headers(), text: async () => JSON.stringify(j ?? {}), json: async () => j ?? { error: "none" } }; };
  const view = () => document.getElementById("unifitabclients") as any, wait = () => new Promise((r) => setTimeout(r, 20));
  try {
    show(st);
    assert.deepEqual(asked, [], "not asked for while it is not shown");
    goTo("clients" as any); await wait();
    assert.ok(!view().hidden);
    const rows = [...view().querySelectorAll("tr.orow")].map((r: any) => r.textContent);
    assert.equal(rows.length, 2);
    // By access point unless asked otherwise.
    assert.match(rows[0], /Garden.*left .* ago.*-80 dBm–0/); assert.match(rows[1], /Office.*-56 dBm–2/);
    const macs = () => [...view().querySelectorAll("tr.orow")].map((r: any) => r.dataset.mac), click = async (e: any) => { e.click(); await wait(); };
    const head = (k: string) => view().querySelector(`[data-sort="${k}"]`), pick = (t: string) => [...view().querySelectorAll(".seg button")].filter((b: any) => b.textContent === t).at(-1);
    await click(head("ap")); assert.deepEqual(macs(), [phone, lamp], "again: the other way");
    await click(head("signal")); assert.deepEqual(macs(), [lamp, phone], "the weakest first");
    await click(head("moves")); assert.deepEqual(macs(), [phone, lamp], "the most first");
    assert.equal(head("moves").closest("th").getAttribute("aria-sort"), "descending");
    await click(pick("Garden")); assert.deepEqual(macs(), [lamp]); assert.match(view().textContent, /1 of 2/);
    await click(pick("Connected")); assert.deepEqual(macs(), []); assert.match(view().textContent, /None of them matches/);
    await click(view().querySelector(".seg button")); assert.deepEqual(macs(), [phone]);
    await click(pick("All"));
    // The busiest first; one that left has none.
    const air = [{ ssid: "Home", band: "na", up: true, channel: 48, width: 40, power: 17, mesh: false, clients: [{ mac: phone, hostname: "", ip: "", signal: -56, rate: 1, idle_s: 1, bps: [5e6, 0] }, { mac: lamp, hostname: "", ip: "", signal: -56, rate: 1, idle_s: 1, bps: [9e6, 0] }] }];
    show({ ...st, devices: st.devices.map((d) => ({ ...d, wifis: air })) });
    await click(head("flow")); assert.deepEqual(macs(), [phone, lamp]);
    assert.deepEqual([...view().querySelectorAll("tr.orow td:nth-child(6)")].map((r: any) => r.textContent), ["↓ 5.0 Mbit/s ↑ 0 bit/s", "–"]);
    await click(head("flow")); assert.deepEqual(macs(), [lamp, phone]);
    show(st); await click(head("moves"));
    const q = view().querySelector("input[type=search]");
    q.value = "00:A2"; q.dispatchEvent(new (window as any).Event("input", { bubbles: true })); await wait();
    assert.deepEqual(macs(), [lamp]);
    q.value = ""; q.dispatchEvent(new (window as any).Event("input", { bubbles: true })); await wait();
    const ips = () => [...view().querySelectorAll("tr.orow td:nth-child(2)")].map((r: any) => r.textContent);
    assert.deepEqual(ips(), ["–", "–"], "no address known");
    show(st, [{ mac: phone, ip: "192.0.2.100", hostname: "phone" }, { mac: lamp, ip: "192.0.2.20", hostname: "lamp" }] as any);
    await click(head("ip")); assert.deepEqual(ips(), ["192.0.2.20", "192.0.2.100"], "by number, not by letter");
    q.value = "2.100"; q.dispatchEvent(new (window as any).Event("input", { bubbles: true })); await wait();
    assert.deepEqual(macs(), [phone]);
    q.value = ""; q.dispatchEvent(new (window as any).Event("input", { bubbles: true })); await wait();
    show(st); await wait();
    assert.equal(asked.length, 1, "not with every status");
    view().querySelector(`tr[data-mac="${phone}"]`).click(); await wait();
    assert.match(asked[1], /mac=02/);
    const at = [...view().querySelectorAll("table.etab tr")].slice(1).map((r: any) => r.textContent);
    assert.equal(at.length, 2);
    assert.match(at[0], /^Office.*until now.*3$/); assert.match(at[1], /^Garden.*-79 dBm-85 dBm–$/);
    assert.equal(view().querySelectorAll("svg path").length, 1); assert.equal(view().querySelectorAll("svg circle").length, 1, "one value: a dot");
    const colour = (e: any) => e.getAttribute("stroke") ?? e.getAttribute("fill");
    assert.notEqual(colour(view().querySelector("svg path")), colour(view().querySelector("svg circle")));
    // A month: the last day first, the rest on request.
    assert.ok(!view().querySelector(".seg"), "nothing older: no choice");
    answers[`/api/unifi/clients?mac=${encodeURIComponent(lamp)}`] = { stays: [stay(b, { from_s: 900000, to_s: 800000, on: false, signals: [[890000, -70]] }), stay(a, { from_s: 90000, signals: [[89000, -60], [100, -50]] })] };
    goTo(`client/${lamp}`); await wait();
    const rowsNow = () => view().querySelectorAll("table.etab tr").length - 1;
    assert.equal(rowsNow(), 1); assert.match(view().querySelector("svg").textContent, /1 hour ago/);
    ([...view().querySelectorAll(".seg button")].find((b: any) => b.textContent === "All") as any).click(); await wait();
    assert.equal(rowsNow(), 2); assert.match(view().querySelector("svg").textContent, /14 days ago/);
    assert.doesNotMatch(view().textContent, /Automatic reconnects/, "none yet");
    const at0 = answers[`/api/unifi/clients?mac=${encodeURIComponent(phone)}`];
    at0.tries = [{ ago_s: 9000, from: b, signal: -80, hope: a, hoped: -56, away: false, outcome: "same", to: null, to_signal: 0 }, { ago_s: 900, from: b, signal: -79, hope: a, hoped: -56, outcome: "better", to: a, to_signal: -57 }];
    goTo(`client/${phone}`); await wait();
    const tried = [...view().querySelectorAll("table.tries tr")].slice(1).map((r: any) => r.textContent);
    assert.match(tried[0], /Garden, -79 dBmOffice, -56 dBmHelped Office, -57 dBm$/); assert.match(tried[1], /Did not help The same access point again$/);
    goTo("client/02:00:00:00:00:ff"); await wait();
    assert.doesNotMatch(view().textContent, /Automatic reconnects/, "not of the one before");
    assert.doesNotMatch(view().textContent, /Office/, "not the one before");
  } finally { g.fetch = was; goTo(""); }
});

test("an access point set from here: its radios, untouched ones left out", () => {
  const mac = "02:00:00:00:00:0c", radio = [{ band: "5" as const, channel: 100, width: 80 }];
  renderUnifiConfig([{ mac, radio }]);
  const ap = (o = {}) => show({ ...on(), devices: [ours({ mac, model: "UAP6MP", support: "untested", config: "refused", problem: "never tried", ports: [], radios: [{ band: "ng", busy: 1 }, { band: "na", busy: 1 }], wifis: [], ...o })] });
  ap(); open(mac);
  const sel = (band: number, key: string) => adopted().querySelectorAll(`[data-key="${key}"]`)[band] as any;
  assert.match(adopted().textContent, /Not sent\. never tried/);
  assert.deepEqual([sel(0, "channel").value, sel(1, "channel").value, sel(1, "width").value], ["", "100", "80"]);
  assert.equal(sel(1, "channel").dataset.path, "unifi.device[0].radio[0].channel");
  assert.deepEqual(readUnifi(), [{ mac, radio }]);
  // With 80 MHz no block starts above 128.
  assert.ok(![...sel(1, "channel").options].some((o: any) => o.value === "136"));
  sel(0, "power").value = "low";
  sel(0, "power").dispatchEvent(new Event("change", { bubbles: true }));
  assert.deepEqual(readUnifi()[0].radio, [{ band: "2.4", power: "low" }, ...radio]);
  renderUnifiConfig([]);
});

test("Wi-Fi networks: what is left out, and when the password is needed", () => {
  const table = document.getElementById("unifiwifi") as any;
  const w = { ssid: "Lamps", network: "iot", bands: ["2.4" as const], iot: true };
  renderUnifiConfig([], [{ ssid: "Home" }, w]);
  show(on());
  assert.match(tabs().textContent, /Wi-Fi/);
  assert.deepEqual(readWifi(), [{ ssid: "Home" }, w]);
  assert.match(table.textContent, /Homeuntagged2\.4 and 5 GHzall.*Lampsiot2\.4 GHzall/);
  assert.doesNotMatch(table.textContent, /needs a password/);
  table.querySelectorAll("button.chev")[1].click();
  const set = (k: string, v: string) => { const e = table.querySelector(`input[data-key="${k}"]:not([type=checkbox])`); e.value = v; e.dispatchEvent(new Event("input", { bubbles: true })); };
  set("ssid", "Lights");
  assert.match(table.textContent, /needs a password.*With a new name it needs its password again/);
  set("password", "correct horse");
  assert.doesNotMatch(table.textContent, /needs a password/);
  assert.deepEqual(readWifi()[1], { ...w, ssid: "Lights", password: "correct horse" });
  assert.equal(table.querySelector('[data-key="password"]').type, "password");
  renderUnifiConfig([]);
  show(on());
  assert.doesNotMatch(tabs().textContent, /Wi-Fi/);
  assert.deepEqual(readWifi(), []);
});

test("a network's access points by name, also on the closed drop-down", () => {
  const a = "02:00:00:00:00:0c", gone = "02:00:00:00:00:0d", table = document.getElementById("unifiwifi") as any;
  renderUnifiConfig([{ mac: a, name: "Office" }], [{ ssid: "Home", devices: [a, gone] }]);
  show({ ...on(), devices: [ours({ mac: a, model: "UAP6MP", ports: [], radios: [{ band: "ng", busy: 1 }], wifis: [] })] });
  if (!table.querySelector('[data-key="devices"]')) table.querySelector(".orow .chevc button").click();
  assert.equal(table.querySelector('[data-key="devices"] .msel-btn span').textContent, `Office, ${gone}`);
  assert.deepEqual(readWifi(), [{ ssid: "Home", devices: [a, gone] }]);
  renderUnifiConfig([]);
});

test("saved networks an access point does not send are named", () => {
  const mac = "02:00:00:00:00:0c", air = (ssid: string, band: string, up = true) => ({ ssid, band, up, channel: 1, width: 20, power: 6, mesh: false, clients: [] });
  const d = (o = {}) => ours({ mac, config: "applied", wifis: [air("Home", "ng"), air("Home", "na", false)], ...o }) as any;
  const list = [{ ssid: "Home" }, { ssid: "Off", enabled: false }, { ssid: "There", devices: ["02:00:00:00:00:0d"] }];
  assert.deepEqual(missing(d(), list), ["Home on 5 GHz"]);
  assert.deepEqual(missing(d({ config: "sent" }), list), []);
  assert.deepEqual(missing(d({ wifis: [air("Home", "ng"), air("Home", "na")] }), list), []);
});

test("an old controller's Wi-Fi fills in the list, and a second access point joins it", async () => {
  const a = "02:00:00:00:00:0c", b = "02:00:00:00:00:0d";
  const ap = (mac: string) => ours({ mac, model: "UAP6MP", support: "untested", foreign: true, ports: [], radios: [{ band: "ng", busy: 1 }, { band: "na", busy: 1 }], wifis: [] });
  const field = (p: string) => document.querySelector(`#unifitabwifi [data-path="${p}"]`) as any;
  const w = (ssid: string, o = {}) => ({ ssid, password: "correct horse", network: "", bands: ["2.4", "5"] as any, hidden: false, isolated: false, iot: false, ...o });
  renderUnifiConfig([{ mac: a }, { mac: b }], [{ ssid: "Kept", devices: [b] }]);
  show({ ...on(), devices: [ap(a), ap(b)] });
  open(a);
  assert.match(adopted().textContent, /Fill in the Wi-Fi/);
  assert.match(adopted().textContent, /paste it nowhere else/);
  fillInWifi(a, { country: "CZ", mesh: { ssid: "link", password: "mesh secret" }, connect: false, notes: ["a <b>note</b>"], radios: [{ band: "2.4", channel: null, width: null, power: "low" }],
    wifis: [w("Home"), w("Lamps", { network: "iot", bands: ["2.4"], iot: true }), w("Kept")] });
  await new Promise((done) => setTimeout(done, 20));
  const lamps = { ssid: "Lamps", password: "correct horse", network: "iot", bands: ["2.4"], iot: true };
  // Kept: its stored password is not touched.
  assert.deepEqual(readWifi(), [{ ssid: "Kept", devices: [b, a] }, { ssid: "Home", password: "correct horse", devices: [a] }, { ...lamps, devices: [a] }]);
  assert.deepEqual(readUnifi()[0].radio, [{ band: "2.4", power: "low" }]);
  assert.deepEqual(["unifi.country", "unifi.mesh.ssid", "unifi.mesh.password"].map((p) => field(p).value), ["CZ", "link", "mesh secret"]);
  assert.match(adopted().textContent, /look at every network.*Not taken over:a <b>note<\/b>/);
  open(b);
  fillInWifi(b, { country: "DE", mesh: { ssid: "other", password: "x" }, connect: true, notes: [], radios: [], wifis: [w("Home"), w("Lamps", { bands: ["2.4"], iot: true })] });
  await new Promise((done) => setTimeout(done, 20));
  assert.deepEqual(readWifi().slice(1).map((x) => [x.ssid, x.network, x.devices]), [["Home", undefined, [a, b]], ["Lamps", "iot", [a, b]]]);
  assert.match(adopted().textContent, /Lamps is in the list already, set differently.*its country is DE.*another mesh link/);
  assert.equal(field("unifi.mesh.password").value, "mesh secret");
  assert.deepEqual(readUnifi().map((d) => [d.mesh_parent, d.mesh_connect]), [[true, undefined], [undefined, true]]);
  for (const p of ["unifi.country", "unifi.mesh.ssid", "unifi.mesh.password"]) field(p).value = "";
  renderUnifiConfig([]);
});

test("a network by the name of the untagged one is set the same as one without", () => {
  const mac = "02:00:00:00:00:0c";
  const w = (network: string) => ({ ssid: "Home", password: "correct horse", network, bands: ["2.4", "5"] as any, hidden: false, isolated: false, iot: false });
  const fill = (network: string) => { fillInWifi(mac, { country: "CZ", mesh: null, connect: false, notes: [], radios: [], wifis: [w(network)] }); return adopted().textContent; };
  renderUnifiConfig([{ mac }], [{ ssid: "Home", network: "lan" }]);
  show({ ...on(), devices: [ours({ mac, model: "UAP6MP", support: "untested", foreign: true, base: "lan", ports: [], radios: [{ band: "ng", busy: 1 }], wifis: [] })] });
  open(mac);
  fill(""); show({ ...on(), devices: [ours({ mac, model: "UAP6MP", support: "untested", foreign: true, base: "lan", ports: [], radios: [{ band: "ng", busy: 1 }], wifis: [] })] });
  assert.doesNotMatch(adopted().textContent, /set differently/);
  fill("iot"); show({ ...on(), devices: [ours({ mac, model: "UAP6MP", support: "untested", foreign: true, base: "lan", ports: [], radios: [{ band: "ng", busy: 1 }], wifis: [] })] });
  assert.match(adopted().textContent, /set differently/);
  (document.querySelector('#unifitabwifi [data-path="unifi.country"]') as any).value = "";
  renderUnifiConfig([]);
});

test("Mesh Parent and Mesh Connect of an access point", () => {
  const mac = "02:00:00:00:00:0c";
  const ap = (o = {}) => show({ ...on(), devices: [ours({ mac, model: "UAP6MP", support: "untested", ports: [], radios: [{ band: "ng", busy: 1 }, { band: "na", busy: 1 }], wifis: [], by_radio: false, ...o })] });
  const tick = (k: string, on: boolean) => { const c = adopted().querySelector(`[data-key="${k}"]`) as any; c.checked = on; c.dispatchEvent(new window.Event("change", { bubbles: true })); ap(); };
  renderUnifiConfig([{ mac, untested: true }]);
  ap();
  open(mac);
  assert.doesNotMatch(adopted().textContent, /by cable now|by radio:/);
  tick("mesh_parent", true);
  assert.deepEqual(readUnifi(), [{ mac, untested: true, mesh_parent: true }]);
  tick("mesh_parent", false);
  tick("mesh_connect", true);
  assert.deepEqual(readUnifi(), [{ mac, untested: true, mesh_connect: true }]);
  assert.match(adopted().textContent, /unplug the cable/);
  assert.match(adopted().textContent, /as its parent/);
  ap({ by_radio: true });
  assert.doesNotMatch(adopted().textContent, /unplug the cable/);
  renderUnifiConfig([{ mac, untested: true }]);
  ap({ by_radio: true });
  assert.match(adopted().textContent, /would cut it off/);
  renderUnifiConfig([]);
});

test("an access point's own address can move to another network", () => {
  const mac = "02:00:00:00:00:0e";
  renderUnifiConfig([{ mac, management: "iot" }]);
  show({ ...on(), devices: [ours({ mac, model: "UAP6MP", support: "untested", base: "lan", network: "lan", ports: [], radios: [{ band: "ng", busy: 1 }], wifis: [], config: "checking", problem: "iot (VLAN 20) does not reach this device yet" })] });
  open(mac);
  assert.match(adopted().textContent, /Management network/);
  assert.match(adopted().textContent, /second address there and moves once this router reaches it/);
  assert.match(adopted().textContent, /does not reach this device yet/);
  assert.equal(readUnifi()[0].management, "iot");
  renderUnifiConfig([]);
});

test("each part of the page has its address, and a setting is found there", () => {
  const hidden = (id: string) => (document.getElementById(id) as any).hidden;
  renderUnifiConfig([{ mac: MAC }], [{ ssid: "Home" }]);
  show({ ...on(), devices: [sw()] });
  const at = (where: any) => { goTo(where); return ["unifitabdevices", "unifidevice", "unifitabwifi", "unifitabsettings"].filter((id) => !hidden(id)); };
  assert.deepEqual([at(""), at("wifi"), at("settings"), at(`device/${MAC}`)], [["unifitabdevices"], ["unifitabwifi"], ["unifitabsettings"], ["unifidevice"]]);
  assert.equal(location.hash, `#/unifi/device/${MAC}`);
  assert.deepEqual(["unifi.device[0].port[1].name", "unifi.device[7].name", "unifi.wifi[0].ssid", "unifi.country", "unifi.ssh_password"].map(placeOf),
    [`unifi/device/${MAC}`, "unifi", "unifi/wifi", "unifi/wifi", "unifi/settings"]);
  goTo("device/02:00:00:00:00:77");
  assert.match(adopted().textContent, /not one of this router's/);
  goTo("");
  renderUnifiConfig([]);
});

test("the SSH password: fetched only when asked for, gone from the page afterwards", async () => {
  const g = globalThis as any, was = g.fetch, asked: string[] = [];
  let answer: any = { user: "leatos", set: true, password: "correct <b>horse</b>" };
  g.fetch = async (url: string) => { asked.push(url); return { ok: true, status: 200, json: async () => answer }; };
  const card = () => document.getElementById("unifilogin") as any, tick = () => new Promise((done) => setTimeout(done, 20));
  goTo("settings"); show(on()); await tick();
  assert.deepEqual([asked, labels(card())], [[], ["Show", "Copy"]]);
  assert.doesNotMatch(card().textContent, /horse/);
  await showLogin(); await tick();
  assert.equal(asked.length, 1);
  assert.match(asked[0], /\/api\/unifi\/ssh$/);
  assert.equal(document.getElementById("unifipass").textContent, "correct <b>horse</b>");
  assert.equal(labels(card())[0], "Hide");
  goTo(""); await tick();
  assert.doesNotMatch(card().textContent, /horse/);
  answer = { user: "leatos", set: true, password: null };
  await showLogin(); await tick();
  assert.match(card().textContent, /only its hash.*Type it once more/);
  answer = { user: "leatos", set: false, password: null };
  await showLogin(); await tick();
  assert.match(card().textContent, /No password is set/);
  g.fetch = was;
});

test("what is plugged into a port, there and at the device itself", () => {
  const ap = "02:00:00:00:00:0c", flex = "02:00:00:00:00:0f", strange = "02:00:00:00:00:55";
  const port = (n: number, connected: string[], o = {}) => ({ port: n, up: true, speed: 1000, uplink: false, hosts: connected.length, connected, ...o });
  const all = [sw({ ports: [port(1, [strange], { uplink: true }), port(2, [flex, ap]), port(3, []), port(4, ["02:00:00:00:00:09"])] }),
    ours({ mac: flex, hostname: "Flex", model: "USF5P", ports: [port(1, [MAC], { uplink: true }), port(5, [ap])] }),
    ours({ mac: ap, hostname: "Hall AP", model: "UAP6MP", ports: [], radios: [{ band: "ng", busy: 1 }], wifis: [] })] as any[];
  // The access point is behind the Flex: not at the first switch.
  assert.deepEqual(pluggedIn(all[0].ports[1], all), [flex]);
  assert.deepEqual(pluggedIn(undefined, all), []);
  assert.deepEqual(pluggedIn({ port: 1 } as any, all), [], "a router from before it");
  renderUnifiConfig([{ mac: MAC }]);
  show({ ...on(dev({ mac: "02:00:00:00:00:09", hostname: "<i>AP</i>", factory: false })), devices: all });
  open();
  assert.match(square(2).textContent, /→ Flex/);
  assert.doesNotMatch(square(2).textContent, /Hall/);
  assert.match(square(4).textContent, /→ <i>AP<\/i>/, "also one of another controller");
  assert.doesNotMatch(square(1).textContent, /→/, "one nobody knows: only its address, once the port is open");
  field("name", 1);
  assert.match(adopted().textContent, /Connected: 02:00:00:00:00:55/);
  field("name", 2);
  assert.equal(adopted().querySelector(".uplugged a").getAttribute("href"), `#/unifi/device/${flex}`);
  open(ap);
  assert.match(adopted().textContent, /Connected toFlex, port 5/);
  goTo("");
  renderUnifiConfig([]);
});

test("problems: on the Overview while they are news, all on the UniFi page, none at all when there are none", () => {
  const M = "02:00:00:00:00:08", box = (id: string) => document.getElementById(id) as any;
  const p = (what: string, o = {}) => ({ what, device: M, port: 0, from_s: 600, to_s: null as number | null, a: 0, b: 0, ...o });
  const at = (...problems: any[]) => show({ ...on(), devices: [{ ...dev(), state: "adopted", uptime_s: 5 }], problems });
  at();
  assert.ok(box("unifiproblems").hidden && box("unifiproblemlist").hidden);
  at(p("offline"), p("slow", { port: 3, a: 100, b: 1000 }), p("drops", { port: 4, a: 7, from_s: 90000, to_s: 87000 }), p("restarted", { a: 5000, from_s: 700, to_s: 650 }));
  const now = box("unifiproblems").textContent;
  assert.match(now, /USC-8.*Now Does not report.*Port 3.*Only 100 Mbit\/s, 1 Gbit\/s before.*Over Restarted by itself/);
  assert.doesNotMatch(now, /Link lost/); // over for more than a day
  assert.match(box("unifiproblemlist").textContent, /Over Link lost 7 times in an hour/);
  // Another kind, from a newer router.
  at(p("<b>odd</b>"));
  assert.ok(!box("unifiproblems").querySelector("b"));
});

test("channels: which ones overlap", () => {
  const on = (band: string, a: number, w: number, b: number, v: number) => overlap(band, { channel: a, width: w }, { channel: b, width: v });
  assert.deepEqual([on("ng", 1, 20, 6, 20), on("ng", 1, 20, 4, 20), on("ng", 6, 20, 3, 40)], [false, true, true]);
  // 40 MHz: 36+40 and 44+48; 80 MHz: all four.
  assert.deepEqual([on("na", 48, 40, 44, 20), on("na", 48, 40, 40, 40), on("na", 48, 40, 36, 80), on("na", 52, 40, 48, 40), on("na", 149, 80, 161, 20)], [true, false, true, false, true]);
});

test("channels: the hours as lines, and the last day", () => {
  const air = (...hours: [number, number, number, number, number][]) => ({ mac: "a", band: "ng", hours });
  const a = air([20000, 1, 20, 30, 10], [16400, 1, 20, 30, 20], [5600, 1, 20, 30, 30], [2000, 6, 20, 30, 40]);
  assert.deepEqual(airLines(a).map((l) => l.signals), [[[20000, 10], [16400, 20]], [[5600, 30]], [[2000, 40]]], "a gap, another channel");
  assert.equal(lastDay(a, 1), 20); assert.equal(lastDay(a, 6), null, "too few to say"); assert.equal(lastDay(undefined, 1), null);
  assert.equal(lastDay(air([90000, 1, 20, 99, 99], [9000, 1, 20, 9, 3], [6000, 1, 20, 9, 3], [3000, 1, 20, 9, 3]), 1), 3, "not the day before");
});

test("channels: what the router is going to do", () => {
  const say = (w: any) => plan(w && { mac: "a", band: "ng", ...w }, (m) => m.toUpperCase());
  assert.match(say({ why: "next", to: 6 }), /channel 6 next night/); assert.match(say({ why: "shares", with: "b" }), /or B on the same/);
  assert.match(say({ why: "few", hours: 3 }), /3 of 18/); assert.match(say({ why: "none" }), /no better channel/);
  assert.deepEqual([say({ why: "fine" }), say({ why: "set" }), say({ why: "mesh" }), say(undefined)], ["", "", "", ""]);
});

test("channels: advice", () => {
  const radio = (mac: string, o = {}): OnAir => ({ mac, name: mac.toUpperCase(), band: "na", channel: 48, width: 40, busy: 30, others: 10, bssids: ["b" + mac], parent: null, heard: [], measured: [], measured_s: 0, ...o });
  const say = (r: OnAir, ...more: OnAir[]) => advice(r, [r, ...more])[0];
  const heard = (bssid: string, signal: number, o = {}) => ({ ssid: "x", bssid, channel: 48, width: 40, signal, age_s: 5, ...o });
  assert.match(say(radio("a"), radio("b")), /^Shares its air with B/);
  assert.equal(say(radio("a"), radio("b", { channel: 40 })), "Fine");
  assert.equal(say(radio("a"), radio("b", { band: "ng" })), "Fine");
  assert.equal(say(radio("a", { heard: [heard("bb", -88)] }), radio("b")), "Fine"); // too far away to matter
  // The ends of a mesh link must share it.
  assert.match(say(radio("a", { parent: "b" }), radio("b")), /^As B/);
  assert.equal(say(radio("b"), radio("a", { parent: "b" })), "Fine");
  // Busy: a quieter one only if it was measured lately, is clearly better and none of ours is there.
  const busy = { others: 60, busy: 70, measured: [[36, 40, 5], [44, 40, 1], [100, 40, 55]] as [number, number, number][], measured_s: 7200 };
  assert.match(say(radio("a", busy)), /^Others use it a lot right now\. Channel 36 was in use 5 % .*2 h ago/);
  assert.equal(say(radio("a", busy), radio("b", { channel: 40 })), "Others use it a lot right now.");
  assert.equal(say(radio("a", { ...busy, measured_s: 8 * 86400 })), "Others use it a lot right now.");
  // Others there: neither ours, nor long gone, nor on another channel.
  const r = radio("a", { heard: [heard("s1", -70), heard("bb", -60), heard("s2", -70, { age_s: 9999 }), heard("s3", -70, { channel: 36 })] });
  assert.deepEqual(strangers(r, [r, radio("b")]).map((h) => h.bssid), ["s1"]);
});

test("the page is where it was left: tabs always, a device by Back only", () => {
  const g = globalThis as any, w = g.window, before = [w.scrollTo, w.scrollY, g.history, location.hash];
  w.scrollTo = (_: number, y: number) => { w.scrollY = y; };
  const past: any[] = [];
  g.history = { state: null, replaceState(s: any) { this.state = s; } };
  const seen = () => { route(); w.dispatchEvent(new Event("hashchange")); return w.scrollY; };
  const open = (h: string) => { past.push([location.hash, g.history.state]); location.hash = h; g.history.state = null; return seen(); };
  const goBack = () => { [location.hash, g.history.state] = past.pop(); return seen(); };
  try {
    open("#/unifi"); w.scrollY = 700;
    assert.equal(open(`#/unifi/device/${MAC}`), 0); w.scrollY = 300;
    assert.equal(open("#/unifi/clients"), 0); w.scrollY = 50;
    assert.equal(goBack(), 300, "Back to the device");
    assert.equal(open("#/unifi"), 700, "the list by its tab"); w.scrollY = 710;
    assert.equal(open(`#/unifi/device/${MAC}`), 0, "opened anew: its top");
    assert.equal(open("#/firewall"), 0); w.scrollY = 90;
    assert.equal(open("#/unifi/clients"), 50, "from another page");
    assert.equal(open("#/unifi"), 710);
  } finally { [w.scrollTo, w.scrollY, g.history] = before; location.hash = before[3]; }
});

test("the menu leads back to the tab left open", () => {
  const g = globalThis as any, w = g.window, link = document.getElementById("unifilink"), before = [w.scrollTo, location.hash];
  w.scrollTo = () => {};
  const open = (h: string) => { location.hash = h; route(); w.dispatchEvent(new Event("hashchange")); return link.getAttribute("href"); };
  try {
    assert.equal(open("#/unifi/wifi"), "#/unifi", "on the page: to the devices");
    assert.equal(open("#/firewall"), "#/unifi/wifi");
    assert.equal(link.getAttribute("aria-current"), null);
    open("#/unifi/wifi");
    assert.equal(link.getAttribute("aria-current"), "page");
    open("#/firewall");
    assert.equal(open(link.getAttribute("href")), "#/unifi");
    assert.equal(link.getAttribute("aria-current"), "page");
    assert.equal(document.getElementById("unifitabwifi").hidden, false);
    open("#/unifi");
    assert.equal(open("#/dns"), "#/unifi");
  } finally { w.scrollTo = before[0]; location.hash = before[1]; }
});

test("Traffic history: steps to bars, names", async () => {
  const { barsOf, highest, flowName } = await import("../src/pages/unifitraffic");
  const now = new Date(2026, 5, 10, 13, 30).getTime();
  // A day: as they are; the one that still runs ends now.
  const day = barsOf([[90000, 300, 9, 9, 9, 9], [600, 300, 8, 4, 80, 40], [100, 100, 0, 0, 0, 0]], 1, now);
  assert.deepEqual(day, [{ from: 600, len: 300, avg: [8, 4], high: [80, 40] }, { from: 100, len: 100, avg: [0, 0], high: [0, 0] }]);
  assert.equal(highest(day, 0).from, 600); assert.equal(highest(day.slice(1), 0), null);
  assert.equal(barsOf([[7000, 3600, 1, 1, 1, 1]], 7, now)[0].len, 3600);
  // 30 days: 4 hours each by the clock; the average by what was measured.
  const month = barsOf([[6 * 3600, 3600, 10, 0, 50, 0], [2 * 3600 + 1800, 1800, 40, 2, 70, 5], [3600, 3600, 7, 1, 9, 1]], 30, now);
  assert.deepEqual(month.map((b) => [b.from, b.len]), [[9.5 * 3600, 4 * 3600], [5.5 * 3600, 4 * 3600], [1.5 * 3600, 1.5 * 3600]]);
  const two = barsOf([[3600, 3600, 10, 0, 50, 0], [1800, 1200, 50, 4, 20, 5]], 30, now);
  assert.deepEqual(two.map((b) => [b.avg, b.high]), [[[20, 1], [50, 5]]]);
  const f = (id: string) => flowName(id, "All", (n) => `P${n}`);
  assert.deepEqual(["all", "3", "na Home net", "ng ", "mesh na"].map(f), ["All", "P3", "Home net · 5 GHz", "no name · 2.4 GHz", "Mesh link · 5 GHz"]);
});

test("Traffic history: on the page of a device, of the port clicked", async () => {
  const g = globalThis as any, was = g.fetch, asked: string[] = [];
  const wait = () => new Promise((r) => setTimeout(r, 20));
  const port = (n: number, o = {}) => ({ port: n, up: true, speed: 1000, uplink: false, hosts: 0, ...o });
  let of = ["all", "1", "2"];
  g.fetch = async (path: string) => {
    const q = new URL("http://x" + path).searchParams; asked.push(`${q.get("of")} ${q.get("range")}`);
    const j = { saved: false, of, steps: q.get("of") === "2" ? [] : [[600, 300, 2e6, 1e6, 412e6, 3e6], [300, 290, 1e6, 0, 2e6, 0]] };
    return { ok: true, status: 200, headers: new Headers(), text: async () => JSON.stringify(j), json: async () => j };
  };
  const card = () => document.getElementById("unififlow") as any;
  try {
    const st = { ...on(), devices: [ours({ ports: [port(1, { uplink: true }), port(2)] })] };
    show(st); open(); await wait();
    assert.deepEqual(asked, ["all day"]);
    assert.match(card().textContent, /Highest: ↓ 412\.0 Mbit\/s.*↑ 3\.0 Mbit\/s/); assert.match(card().textContent, /in memory only/);
    assert.deepEqual([...card().querySelectorAll("option")].map((o: any) => o.textContent.slice(0, 9)), ["All ports", "Port 1 (t", "Port 2"]);
    assert.equal([...card().querySelectorAll("svg path")].filter((p: any) => p.getAttribute("d")).length, 4);
    // Not asked again with each status.
    show(st); await wait(); assert.equal(asked.length, 1);
    card().querySelectorAll(".seg button")[1].click(); await wait();
    assert.equal(asked.at(-1), "all null");
    // Another device starts anew.
    goTo(""); await wait(); assert.equal(card(), null);
    of = ["all", "1", "na Home"];
    show({ ...on(), devices: [ours({ mac: "02:00:00:00:00:77", radios: [{ band: "na", busy: 1 }], ports: [port(1)], wifis: [] })] });
    goTo("device/02:00:00:00:00:77"); await wait();
    assert.equal(asked.at(-1), "all day");
    assert.deepEqual([...card().querySelectorAll("option")].map((o: any) => o.textContent), ["All Wi-Fi", "Home · 5 GHz"], "not its cable");
  } finally { g.fetch = was; goTo(""); }
});

test("Spanning tree: priority, off, what the switch says", () => {
  const port = (n: number, o = {}) => ({ port: n, up: true, speed: 1000, uplink: n === 1, hosts: 0, ...o });
  const view = (stp: any, cfg = {}, o = {}) => { renderUnifiConfig([{ mac: MAC, ...cfg }]); show({ ...on(), devices: [ours({ stp, support: "tested", config: "applied", ports: [port(1), port(2, o)] })] }); open(); return adopted(); };
  const saved = () => { const { port: _, ...d } = readUnifi()[0]; return d; }, set = (k: string, v: any) => { const e = adopted().querySelector(`#unifistp [data-key="${k}"]`); if (typeof v === "boolean") e.checked = v; else e.value = v; e.dispatchEvent(new (window as any).Event("change", { bubbles: true })); };
  const v = view({ priority: 32768, root: MAC });
  assert.match(v.textContent, /Root now: this switch/); assert.doesNotMatch(v.textContent, /blocked|not stopped any more/);
  assert.deepEqual(saved(), { mac: MAC }, "the defaults are not in the config");
  set("spanning_tree_priority", "4096"); assert.deepEqual(saved(), { mac: MAC, spanning_tree_priority: 4096 });
  set("spanning_tree", false); assert.deepEqual(saved(), { mac: MAC, spanning_tree: false, spanning_tree_priority: 4096 });
  assert.match(adopted().textContent, /a loop is not stopped any more/);
  fillIn(MAC, { management: "", spanning_tree: true, spanning_tree_priority: 0, ports: [], notes: [] }); assert.deepEqual(saved(), { mac: MAC, spanning_tree_priority: 0 });
  fillIn(MAC, { management: "", spanning_tree: true, spanning_tree_priority: 32768, ports: [], notes: [] }); assert.deepEqual(saved(), { mac: MAC });
  assert.match(view({ priority: 4096, root: MAC }).textContent, /still reports priority 4096 instead of 32768/);
  assert.doesNotMatch(view({ priority: 4096, root: "02:00:00:00:00:99" }).textContent, /still reports/, "the root's priority, not its own");
  const w = view({ priority: 32768, root: "02:00:00:00:00:99" }, {}, { blocked: true });
  assert.match(w.textContent, /Root now: 02:00:00:00:00:99/); assert.match(w.textContent, /Port 2 is blocked by the spanning tree/);
  assert.match(w.querySelector('[data-port="2"]').textContent, /blocked/);
  assert.match(view(null).textContent, /This switch has none/);
  goTo("");
});

test("Newer firmware: on the device, in the list, what leatos could do with it", () => {
  const release = (o = {}) => ({ version: "7.7.1.18000", date: "2027-01-05", newer: true, support: "untested", ...o });
  const view = (r: any, support: string | null = "tested") => { show({ ...on(), firmware: { checked_s: 7200, error: null }, devices: [ours({ support, version: "7.6.11.17272", release: r })] }); return document.getElementById("unifinewer") as any; };
  goTo(""); view(release());
  assert.match(list().textContent, /firmware 7\.7\.1\.18000 available/);
  view(release({ newer: false })); assert.doesNotMatch(list().textContent, /available/);
  open();
  assert.match(view(release()).textContent, /^Firmware 7\.7\.1\.18000 is available \(from 2027-01-05\), this device has 7\.6\.11\.17272\. leatos was never tried with it: after an update you/);
  assert.match(view(release({ support: "tested" })).textContent, /leatos works with it/);
  assert.match(view(release({ support: null })).textContent, /could only be watched/);
  // One that loses nothing.
  assert.doesNotMatch(view(release(), "untested").textContent, /you would have to allow/);
  assert.doesNotMatch(view(release({ support: null }), null).textContent, /only be watched/);
  // Controls: up to date, and not known.
  assert.equal(view(release({ newer: false })), null); assert.match(adopted().textContent, /up to date/);
  for (const r of [null, undefined]) { assert.equal(view(r), null); assert.doesNotMatch(adopted().textContent, /up to date|available/); }
  goTo("");
  const card = document.getElementById("unififirmware") as any;
  assert.match(card.textContent, /Last look: 2h .*ago/);
  show({ ...on(), firmware: { checked_s: null, error: "cannot resolve" } }); assert.match(card.textContent, /failed: cannot resolve/);
  show({ ...on(), firmware: null }); assert.equal(card.textContent, "");
});
