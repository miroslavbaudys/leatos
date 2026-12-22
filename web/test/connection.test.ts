// Connection quality: its page, its tile on the Overview, and its history across polls.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { drawConnection, renderConnection, when } from "../src/pages/connection";
import { pageOf } from "../src/nav";
import { mergeStatus } from "../src/lib/statusmerge";
import { fullStatus } from "./status-full";

const card = () => document.getElementById("connectioncard") as any;
const ping = (o = {}) => ({ usual_us: 8000, worst_us: 95000, lost: 0, ...o });
const event = (o = {}) => ({ id: 1, at_s: 50, secs: 6, v4: ping(), v6: null, cause: "isp", ...o });
const quality = (o = {}) => ({
  targets: ["203.0.113.1", "1.1.1.1", null], usual_us: [3000, 8000, null], current: null, events: [],
  history_us: [[3000, 8000, null], [3100, 8200, null]], ...o,
});
const events = () => document.getElementById("connectionevents") as any;
const tile = () => document.getElementById("connectiontile") as any;
// The page is not the one in view here: drawn as opening it does.
const show = (l: any) => { renderConnection(fullStatus(100, { connection: l })); drawConnection(); return card().textContent + " " + events().textContent; };

test("off: what it does, no list, no tile; the switch on its page", () => {
  for (const off of [null, undefined /* a router from before it */]) {
    show(quality());
    assert.match(show(off), /Off.*Turn it on below/);
    assert.ok(events().hidden && tile().hidden);
  }
  assert.ok(document.querySelector('.page[data-page="connection"] [data-path="connection_quality.enabled"]'));
  assert.equal(pageOf("connection_quality.target"), "connection");
});

test("the Overview's tile: state, ping, the last problem", () => {
  show(quality());
  const shown = () => [...document.querySelectorAll(".tiles > *")].filter((t: any) => !t.hidden).length;
  assert.ok(!tile().hidden);
  assert.equal(shown(), 6);
  show(null);
  assert.equal(shown(), 6);
  show(quality());
  assert.match(tile().textContent, /^InternetGood8\.2 msno problems seen/);
  show(quality({ events: [event()] }));
  assert.match(tile().textContent, /last problem \d.*\d/);
  show(quality({ current: event() }));
  assert.equal(tile().querySelector(".down").textContent, "Problem");
  show(quality({ targets: ["203.0.113.1", null, "2606:4700:4700::1111"], history_us: [[3000, null, 9100]] }));
  assert.match(tile().textContent, /9\.1 ms/, "IPv6 only");
});

test("all 50 events are listed, and where older ones are", () => {
  const n = (k: number) => Array.from({ length: k }, (_, i) => event({ id: i + 1 }));
  assert.doesNotMatch(show(quality({ events: n(49) })), /older ones/);
  assert.match(show(quality({ events: n(50) })), /older ones are in the log/);
  assert.equal(events().querySelectorAll("tbody tr").length, 50);
});

test("the pings now, and no events", () => {
  const t = show(quality());
  assert.match(t, /Good/);
  assert.match(t, /8\.2 ms internet, IPv4, usually 8\.0 ms/);
  assert.match(t, /3\.1 ms ISP's gateway, usually 3\.0 ms/);
  assert.match(t, /None since the monitor started/);
  assert.doesNotMatch(t, /IPv6/, "the WAN has none");
});

test("states", () => {
  assert.match(show(quality({ usual_us: [null, null, null] })), /Learning/);
  assert.match(show(quality({ usual_us: [null, null, null], history_us: [[null, -1, null]] })), /1\.1\.1\.1 does not answer/);
  assert.match(show(quality({ targets: [null, null, null] })), /No internet connection/);
  assert.match(show(quality({ current: event() })), /Problem now/);
});

test("events: ping, losses and cause; lost replies marked and no line through them", () => {
  const t = show(quality({ events: [event({ id: 2, v4: ping({ lost: 2 }) }), event({ v4: ping({ worst_us: 0, lost: 6 }), cause: "beyond" })],
    history_us: [[3000, 8000, null], [3000, -1, null], [3000, 9000, null]] }));
  assert.match(t, /8\.0 ms → 95 ms · 2 lost/);
  assert.match(t, /no replies/);
  assert.match(t, /Your line or ISP/);
  assert.match(t, /Beyond your ISP's gateway/);
  assert.equal(card().querySelectorAll(".lostping").length, 1);
  assert.equal(card().querySelectorAll("path")[1].getAttribute("d").match(/M/g).length, 2);
});

test("with IPv6: its ping and line, and which of the two an event was about", () => {
  const six = { targets: ["203.0.113.1", "1.1.1.1", "2606:4700:4700::1111"], usual_us: [3000, 8000, 9000], history_us: [[3000, 8000, 9000], [3000, 8000, 9100]] };
  let t = show(quality(six));
  assert.match(t, /9\.1 ms internet, IPv6, usually 9\.0 ms/);
  assert.match(t, /Good/);
  t = show(quality({ ...six, events: [event({ v4: null, v6: ping({ worst_us: 0, lost: 6 }), cause: "beyond" })] }));
  assert.match(t, /IPv6 no replies/);
  assert.match(t, /Only IPv6 was affected/);
  t = show(quality({ ...six, events: [event({ v6: ping() })] }));
  assert.doesNotMatch(t, /Only IPv/);
  assert.match(show(quality({ ...six, usual_us: [3000, 8000, null], history_us: [[3000, 8000, -1]] })), /2606:4700:4700::1111 does not answer/);
});

test("the chart's popup: the sample under the mouse, kept across polls, gone after", () => {
  const h = [[3000, 8000, null], [3100, -1, 9000], [3200, 8200, 9100]];
  Object.defineProperty(card(), "clientWidth", { value: 834, configurable: true });
  show(quality({ history_us: h }));
  const svg = document.getElementById("connectionchart") as any, tip = () => document.getElementById("connectiontip") as any;
  assert.ok(tip().hidden);
  const W = +svg.getAttribute("viewBox").split(" ")[2];
  svg.getBoundingClientRect = () => ({ left: 0, width: W });
  const move = (x: number) => { const e = new window.Event("pointermove") as any; e.clientX = x; svg.dispatchEvent(e); };
  move(W - 6);
  assert.equal(tip().textContent, "nowIPv4: 8.2 msIPv6: 9.1 msISP's gateway: 3.2 ms");
  move(W - 6 - (W - 62) / 299);
  assert.match(tip().textContent, /1 s ago.*IPv4: no reply/);
  move(0);
  assert.equal(tip().textContent, "2 s agoIPv4: 8.0 msISP's gateway: 3.0 ms", "left of the samples: the oldest");
  move(W - 6);
  show(quality({ history_us: [...h, [3000, 95000, 9000]] }));
  assert.match(tip().textContent, /now.*95 ms/);
  assert.equal(document.getElementById("connectionhair")!.getAttribute("visibility"), "visible");
  svg.dispatchEvent(new window.Event("pointerleave"));
  assert.ok(tip().hidden);
});

test("when: by this clock, the date only for another day", () => {
  const noon = new Date(2026, 11, 22, 12, 0, 0);
  assert.equal(when(40, 100, noon), new Date(2026, 11, 22, 11, 59, 0).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }));
  assert.match(when(0, 86400, noon), /21/);
});

test("the history is joined across polls; turned on in between: only the new samples", () => {
  const at = (seq: number, since: number | null, l: any) => {
    const s = fullStatus(100 + seq, { connection: l });
    return { ...s, cpu: { ...s.cpu, seq, since, cores: [Array(since == null ? 2 : seq - since).fill([1, 1, 1])] },
      memory: { ...s.memory, history_used_kib: Array(since == null ? 2 : seq - since).fill(1) } };
  };
  const first = at(2, null, quality());
  const m = mergeStatus(first, at(3, 2, quality({ history_us: [[1, 2, 3]] })));
  assert.deepEqual(m.connection!.history_us, [[3000, 8000, null], [3100, 8200, null], [1, 2, 3]]);
  const on = mergeStatus(at(2, null, null), at(3, 2, quality({ history_us: [[1, 2, 3]] })));
  assert.deepEqual(on.connection!.history_us, [[1, 2, 3]]);
  assert.equal(mergeStatus(first, at(3, 2, null)).connection, null);
});
