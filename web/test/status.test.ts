// The live status on the page (status.ts): the bar, the overview's tiles, offline, trials.
import "./dom.mjs";
import { byId, fakeClock, on, settle } from "./router";
import { after, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { fullStatus } from "./status-full";
import { poll, setToken, unlock } from "../src/api";
import "../src/status";

const text = (id: string) => byId(id).textContent;
let up = 100;
const show = async (more = {}) => { on("GET /api/status", () => ({ json: fullStatus(++up, more) })); await poll(); };
const clock = fakeClock();
after(() => clock.restore());
beforeEach(() => {
  on("GET /api/config.json", () => ({ json: { version: 2 } }));
  unlock(); setToken("t1");
});

test("the bar and the tiles", async () => {
  up = 93783; // the next: 1 d 2 h 3 m 4 s
  await show();
  assert.equal(text("up"), "up 1d 2h 3m 4s");
  assert.equal(text("ver"), "v0.1.0 · abc1234 · aarch64");
  assert.equal(text("wanstate"), "WAN 203.0.113.50/24");
  assert.equal(text("t-wan"), "Online");
  assert.equal(text("t-wan2"), "203.0.113.50/24");
  assert.equal(text("t-clients"), "5", "all networks together");
  assert.equal(text("t-conns"), "42");
  assert.match(text("t-fwd"), /1.234 forwarded, 5 dropped$/);
  assert.equal(text("t-down2"), "WAN receive · shaped 90.0 Mbit/s");
  assert.equal(text("t-upl2"), "WAN send · shaped 18.0 Mbit/s");
  assert.equal(text("t-time"), "10:11:12");
  assert.equal(text("t-time2"), "2026-12-22 · NTP stratum 2");
  assert.equal(text("wanwarn"), "");
});

test("the WAN: down without a lease or a link, IPv6 as far as it got", async () => {
  await show({ wan_lease: null });
  assert.deepEqual([text("wanstate"), text("t-wan"), text("t-wan2")], ["WAN down", "Offline", "no lease"]);
  await show({ wan_lease: null, pppoe: { state: "discovery", sessions: 0, last_error: null, ipv6cp_offered: 0 } });
  assert.equal(text("t-wan2"), "PPPoE: discovery");
  const s = fullStatus();
  s.interfaces[0].link.up = false;
  await show({ interfaces: s.interfaces });
  assert.equal(text("t-wan"), "Offline", "a lease, but the cable is out");
  const v6 = { source: "dhcpv6-pd", state: "soliciting", gateway: null, router_from: null, prefix: null, preferred: 0, valid: 0, addr: null, dns: [] };
  await show({ wan_ipv6: v6 });
  assert.equal(text("t-wan2"), "203.0.113.50/24IPv6: soliciting");
  await show({ wan_ipv6: { ...v6, state: "bound", prefix: "2001:db8:1::/60" }, wan_lease: { addr: "203.0.113.50/32", gateway: null, dns: [], mtu: 1492, via: "ppp" },
    pppoe: { state: "up", sessions: 1, last_error: null, ipv6cp_offered: 0 } });
  assert.equal(text("t-wan2"), "203.0.113.50 · PPPoE2001:db8:1::/60");
});

test("no clock yet; management on the WAN is a warning; nothing shaped", async () => {
  const s = fullStatus();
  s.interfaces[0].qdisc.shaped_kbit = null;
  await show({ time: { ...s.time, utc: null, servers: [] }, mgmt: { ...s.mgmt, on_wan: true }, ingress: null, interfaces: s.interfaces });
  assert.deepEqual([text("t-time"), text("t-time2")], ["not synced", "no NTP servers"]);
  assert.equal(text("wanwarn"), "management open on the WAN");
  assert.deepEqual([text("t-down2"), text("t-upl2")], ["WAN receive", "WAN send"]);
});

test("WAN rates from the counters of two statuses", async () => {
  const at = (rx: number, tx: number) => {
    const s = fullStatus();
    Object.assign(s.interfaces[0], { rx_bytes: rx, tx_bytes: tx });
    return { interfaces: s.interfaces };
  };
  let t = performance.now() + 1e6;
  const clock = (now: () => number) => Object.defineProperty(performance, "now", { configurable: true, writable: true, value: now });
  const real = performance.now.bind(performance);
  clock(() => t);
  try {
    await show(at(1000, 1000));
    t += 2000; up += 1; // two seconds later
    await show(at(1000 + 2_500_000, 1000 + 250_000));
    assert.deepEqual([text("t-down"), text("t-upl")], ["10.0 Mbit/s", "1.0 Mbit/s"]);
  } finally { clock(real); }
});

test("offline is shown and goes away", async () => {
  await show();
  assert.equal(byId("offline").hidden, true);
  on("GET /api/status", () => { throw new TypeError("network"); });
  await poll(); await clock.tick(700);
  assert.equal(byId("offline").hidden, false);
  assert.equal(text("up"), "offline");
  await show();
  assert.equal(byId("offline").hidden, true);
  assert.match(text("up"), /^up /);
});

test("trials of a config and of a kernel show the time left", async () => {
  await show({ trial: { seq: 7, remaining_s: 55 } });
  assert.deepEqual([byId("trialbar").hidden, text("trialleft"), byId("ktrialbar").hidden], [false, "55", true]);
  await show({ image: { source: "store slot B", trial: { seq: 8, remaining_s: 44 } } });
  assert.deepEqual([byId("trialbar").hidden, byId("ktrialbar").hidden, text("ktrialleft"), text("ksrc")], [true, false, "44", "store slot B"]);
  await show();
  assert.ok(byId("trialbar").hidden && byId("ktrialbar").hidden);
});

test("a kernel cannot be stored without a store", async () => {
  const s = fullStatus();
  byId("persist").checked = true;
  await show({ mgmt: { ...s.mgmt, persist: false } });
  assert.deepEqual([byId("persist").disabled, byId("persist").checked], [true, false]);
  await show();
  assert.equal(byId("persist").disabled, false);
  await settle();
});
