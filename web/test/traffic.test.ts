// Traffic: the report drawn, its filters, its settings in the config.
import "./dom.mjs";
import { count, last, on, settle } from "./router";
import { test } from "node:test";
import assert from "node:assert/strict";
import { amount, openTraffic, readTrafficSkip, renderTrafficSkip } from "../src/pages/traffic";
import { fullStatus } from "./status-full";
import { poll, unlock } from "../src/api";
import { pageOf, route } from "../src/nav";

const box = () => document.getElementById("traffic") as any;
const report = (o = {}) => ({
  on: true, hours_per_step: 1, steps: 24, start: 1797897600,
  devices: [["tv", "main"], ["phone", "iot"]],
  cells: [[2, 0, 3e9, 1e6], [23, 0, 1e9, 2e6], [23, 1, 5e6, 7e6]], ...o,
});
const open = async (j: any) => { on("GET /api/traffic", () => ({ json: j })); openTraffic(true); await settle(); openTraffic(false); return box().textContent; };
const click = async (sel: string, text: string) => {
  const b = [...box().querySelectorAll(sel)].find((e: any) => e.textContent.includes(text)) as any;
  assert.ok(b, `${sel} ${text}`);
  b.dispatchEvent(new Event("click", { bubbles: true })); await settle();
};
const names = () => [...box().querySelectorAll(".use .nm b")].map((e: any) => e.textContent);

test("off and empty: says so; an older router too", async () => {
  assert.match(await open(report({ on: false, start: null, devices: [], cells: [] })), /not recorded.*Turn it on below/);
  assert.equal(pageOf("traffic.exclude"), "traffic");
});

const bars = () => box().querySelector(".chart").querySelectorAll("rect").length; // all traffic
const own = () => box().querySelectorAll(".usemore rect").length; // the opened device's

test("sums, a bar down and one up per step with traffic, the devices by size", async () => {
  assert.match(await open(report()), /Downloaded4\.0 GBUploaded10 MB/);
  assert.equal(bars(), 4);
  assert.deepEqual(names(), ["tv", "phone"]);
  assert.match(last("/api/traffic").path, /range=day&tz=-?\d+$/);
});

test("a device opens its own chart under its row, the one of all traffic stays, and off again", async () => {
  await open(report());
  await click(".use", "phone");
  assert.match(box().textContent, /Downloaded4\.0 GBUploaded10 MB/);
  assert.deepEqual([bars(), own(), names()], [4, 2, ["tv", "phone"]]);
  await click(".use", "tv"); // one at a time
  assert.deepEqual([own(), box().querySelectorAll(".usemore").length], [4, 1]);
  await click(".use", "tv");
  assert.equal(own(), 0);
  await click(".seg button", "iot");
  assert.deepEqual([bars(), names()], [2, ["phone"]]);
  await click(".seg button", "All networks");
});

test("one known by its MAC address only: its UniFi name, else a guess, else the address", async () => {
  unlock();
  const ap = "9c:05:d6:00:00:01", phone = "da:a1:19:00:12:34", other = "a0:b1:c2:00:00:01";
  on("GET /api/makers", () => ({ status: 404, json: { error: "none" } }));
  on("GET /api/status", () => ({ json: fullStatus(100, { dhcp_leases: [{ mac: other, ip: "10.10.0.9", hostname: null, network: "main", bound: true }], unifi: { networks: ["main"], can_adopt: true, reports: 1, announcements: 1, waiting: [],
    devices: [{ mac: ap, hostname: "Garden AP", model: "U7UKU", state: "adopted", seen_s: 1, ports: [], wifis: [] }] } }) }));
  await poll(); await settle();
  await open(report({ devices: [[ap, "main", ap], [phone, "main", phone], [other, "main", other], ["tv", "main", "a0:b1:c2:00:00:02"]], cells: [[1, 0, 9, 9], [1, 1, 8, 8], [1, 2, 7, 7], [1, 3, 6, 6]] }));
  assert.deepEqual(names(), ["Garden AP", "private address · 12:34", other, "tv"]);
  // Looked for on the Clients page by its address.
  await click(".use", other);
  box().querySelector(".usemore a").dispatchEvent(new Event("click", { bubbles: true })); await settle();
  assert.equal((document.getElementById("clientq") as any).value, other);
  await click(".use", other);
});

test("two access points of one model: a line each, by its name, leading to its page; others of one name share a line", async () => {
  unlock();
  const [a, b, c, d] = ["01", "02", "03", "04"].map((n) => `9c:05:d6:00:00:${n}`);
  let hostname = "U6-Pro";
  // Without leases, as the page has them: it does not ask for them.
  on("GET /api/status", () => ({ json: fullStatus(100, { dhcp_leases: null, unifi: { networks: ["main"], can_adopt: true, reports: 1, announcements: 1, waiting: [],
    devices: [a, b].map((mac) => ({ mac, hostname, model: "UAP6MP", state: "adopted", seen_s: 1, ports: [], wifis: [] })) } }) }));
  await poll(); await settle();
  const j = report({ devices: [["u6-pro", "main", a], ["u6-pro", "main", b], ["phone", "main", c], ["phone", "main", d], ["far", "main", null]], cells: [[1, 0, 9, 9], [1, 1, 8, 8], [1, 2, 4, 4], [1, 3, 3, 3], [1, 4, 1, 1]] });
  await open(j);
  assert.deepEqual(names(), ["U6-Pro", "U6-Pro", "phone", "far"]);
  const links = async (name: string) => { await click(".use", name); const x = [...box().querySelectorAll(".usemore a")].map((e: any) => e.getAttribute("href")); await click(".use", name); return x; };
  assert.deepEqual([await links("U6-Pro"), await links("phone")], [["#/clients", `#/unifi/device/${a}`], ["#/clients"]]);
  // A new name shows with the next status.
  openTraffic(true); await settle();
  hostname = "Office"; await poll(); await settle(); openTraffic(false);
  assert.deepEqual(names(), ["Office", "Office", "phone", "far"]);
});

test("a device leads to its line on the Clients page, a peer to WireGuard, the rest nowhere", async () => {
  await open(report({ devices: [["peer", "wireguard"], ["phone", "iot"], ["Other devices", ""]], cells: [[1, 0, 3, 3], [1, 1, 2, 2], [1, 2, 1, 1]] }));
  const link = () => box().querySelector(".usemore a") as any;
  await click(".use", "peer");
  assert.equal(link().getAttribute("href"), "#/wireguard");
  await click(".use", "Other devices");
  assert.equal(link(), null);
  await click(".use", "phone");
  assert.equal(link().getAttribute("href"), "#/clients");
  link().dispatchEvent(new Event("click", { bubbles: true }));
  assert.equal((document.getElementById("clientq") as any).value, "phone");
  await click(".use", "phone");
});

test("another period is asked for; names are text, never markup", async () => {
  await open(report());
  const n = count("/api/traffic");
  on("GET /api/traffic", () => ({ json: report({ devices: [["<img src=x>", "main"], ["b", "main"]], hours_per_step: 6, steps: 28 }) }));
  await click(".seg button", "7 days");
  assert.equal(count("/api/traffic"), n + 1);
  assert.match(last("/api/traffic").path, /range=week/);
  assert.equal(box().querySelector("img"), null);
  assert.equal(names()[0], "<img src=x>");
});

test("the settings: only what is not the default is written", () => {
  const skip = (c: any) => { renderTrafficSkip(c); readTrafficSkip(c); return c.traffic; };
  const network = [{ name: "lan" }, { name: "guest" }];
  assert.equal(skip({ network, traffic: { enabled: false, keep_days: 30 } }), undefined);
  assert.deepEqual(skip({ network, traffic: { enabled: true, keep_days: 30 } }), { enabled: true });
  assert.deepEqual(skip({ network, traffic: { enabled: true, keep_days: 7, exclude: ["guest"] } }), { enabled: true, keep_days: 7, exclude: ["guest"] });
});

test("amounts", () => {
  assert.deepEqual([0, 5, 1500, 2.5e6, 42e6, 42e9, 420e9, 1.2e12].map(amount), ["0", "<1 kB", "1.5 kB", "2.5 MB", "42 MB", "42.0 GB", "420 GB", "1.2 TB"]);
});

test("the recorded networks are offered without traffic too", async () => {
  const network = [{ name: "main" }, { name: "iot" }, { name: "guest" }];
  renderTrafficSkip({ network, wireguard: {}, traffic: { enabled: true, exclude: ["guest"] } } as any);
  const lan = report({ devices: [["tv", "main"], ["old", "gone"]], cells: [[2, 0, 3e9, 1e6]] });
  await open(lan);
  const offered = () => [...box().querySelectorAll('.seg[aria-label="Network"] button')].map((e: any) => e.textContent);
  assert.deepEqual(offered(), ["All networks", "main", "iot", "WireGuard"]);
  // One no longer in the config: as long as it has traffic.
  await open({ ...lan, cells: [...lan.cells, [3, 1, 5, 5]] });
  assert.deepEqual(offered(), ["All networks", "main", "iot", "WireGuard", "gone"]);
});

test("the page is where it was left; the others start at their top", async () => {
  const g = globalThis as any, w = g.window, before = [w.scrollTo, w.scrollY];
  w.scrollTo = (_: number, y: number) => { w.scrollY = y; };
  const go = (h: string) => { g.location.hash = "#/" + h; route(); return w.scrollY; };
  try {
    on("GET /api/traffic", () => ({ json: report() }));
    go("traffic");
    w.scrollY = 420;
    assert.equal(go("wan"), 0);
    w.scrollY = 77;
    assert.deepEqual([go("clients"), go("traffic"), go("wan")], [0, 420, 0]);
    await settle();
  } finally { [w.scrollTo, w.scrollY] = before; }
});

test("switched on: the page says so with the next status, not a minute later", async () => {
  unlock();
  const empty = { start: null, devices: [], cells: [] };
  on("GET /api/traffic", () => ({ json: report({ on: false, ...empty }) }));
  on("GET /api/status", () => ({ json: fullStatus(100, { traffic: { on: true } }) }));
  openTraffic(true);
  try {
    await settle();
    assert.match(box().textContent, /not recorded/);
    on("GET /api/traffic", () => ({ json: report({ on: true, ...empty }) }));
    await poll(); await settle();
    assert.match(box().textContent, /being recorded On/);
    const n = count("/api/traffic");
    await poll(); await settle();
    assert.equal(count("/api/traffic"), n, "empty: again only after some seconds");
  } finally { openTraffic(false); } // its timer would keep the test running
});
