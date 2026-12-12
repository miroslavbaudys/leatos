// Smaller status polls (docs/web-ui.md §5 A): the query, and answers merged into a whole status.
import { test } from "node:test";
import assert from "node:assert/strict";
import { join, KEEP, mergeStatus, statusQuery } from "../src/lib/statusmerge";

const range = (a: number, b: number) => Array.from({ length: b - a + 1 }, (_, i) => a + i);
// A status whose histories hold samples from..to (the value of a sample = its number).
function status(uptime: number, from: number, to: number, since: number | null, rate: [number, number, number | null], leases = null) {
  const h = range(from, to);
  const [rfrom, rto, rsince] = rate;
  return {
    uptime_s: uptime,
    cpu: { interval_s: 1, seq: to, since, cores: [h.map((x) => [x, 0, 0]), h.map((x) => [x, 1, 1])] },
    temp: { cpu_mc: 1, htc_mc: null, history_mc: [...h] },
    memory: { ram: 1, kernel: 1, staging: 1, heap: 1, history_used_kib: [...h] },
    interfaces: [{ name: "wan0", rate_seq: rto, rate_since: rsince, rate_history_kbit: range(rfrom, rto).map((x) => [x, x]) }, { name: "lan0" }],
    dhcp_leases: leases,
  } as any;
}

test("query: everything first, then since / rate_since; leases only when wanted", () => {
  assert.equal(statusQuery(null, true), "");
  assert.equal(statusQuery(null, false), "?leases=0");
  const s = status(100, 1, 90, null, [1, 95, null], []);
  assert.equal(statusQuery(s, false), "?since=90&rate_since=95&leases=0");
  assert.equal(statusQuery(s, true), "?since=90&rate_since=95");
  // Not whole (could not be merged): ask for the whole histories again.
  assert.equal(statusQuery(status(100, 89, 90, 88, [94, 95, 93]), true), "");
});

test("merge: new samples appended, the result whole", () => {
  const prev = status(100, 1, 90, null, [1, 95, null], [{ ip: "x" }]);
  const next = status(102, 91, 92, 90, [96, 97, 95]);
  const m = mergeStatus(prev, next);
  assert.deepEqual(m.cpu.cores[0].map((x) => x[0]), range(1, 92));
  assert.deepEqual(m.cpu.cores[1][91], [92, 1, 1]);
  assert.deepEqual(m.temp.history_mc, range(1, 92));
  assert.deepEqual(m.memory.history_used_kib, range(1, 92));
  assert.deepEqual(m.interfaces[0].rate_history_kbit.map((x) => x[0]), range(1, 97));
  assert.equal(m.interfaces[1].name, "lan0");
  assert.equal(m.cpu.since, null);
  assert.equal(m.interfaces[0].rate_since, null);
  // Leases left out: the last list kept.
  assert.deepEqual(m.dhcp_leases, [{ ip: "x" }]);
  assert.equal(statusQuery(m, false), "?since=92&rate_since=97&leases=0");
  // Neither argument changed.
  assert.equal(prev.cpu.cores[0].length, 90);
  assert.equal(next.cpu.since, 90);
});

test("merge: an answer with nothing new; no more than KEEP samples", () => {
  const prev = status(400, 1, 300, null, [1, 300, null]);
  assert.deepEqual(mergeStatus(prev, status(400, 301, 300, 300, [301, 300, 300])).temp.history_mc, range(1, 300));
  const m = mergeStatus(prev, status(405, 301, 305, 300, [301, 305, 300]));
  assert.equal(m.temp.history_mc.length, KEEP);
  assert.deepEqual(m.temp.history_mc.slice(-2), [304, 305]);
});

test("join: overlapping and disjoint ranges", () => {
  assert.deepEqual(join([1, 2, 3], 3, 2, [3, 4]), [1, 2, 3, 4]);
  assert.equal(join([1, 2, 3], 3, 4, [5]), null); // a gap
  assert.equal(join([2, 3], 3, 0, [1, 2, 3, 4]), null); // starts before what is held
});

test("merge: a router that restarted keeps nothing of before", () => {
  const prev = status(1000, 700, 999, null, [700, 999, null], [{ ip: "old" }]);
  // The new boot is 600 s up: since=999 was beyond its tick, so it sent everything.
  const m = mergeStatus(prev, status(600, 300, 600, null, [300, 600, null]));
  assert.deepEqual(m.temp.history_mc, range(300, 600));
  assert.deepEqual(m.dhcp_leases, []);
  // Since applied by chance (uptime went back): not merged, and the next poll asks for all.
  const m2 = mergeStatus(prev, status(5, 1, 5, 2, [1, 5, 2]));
  assert.deepEqual(m2.temp.history_mc, [1, 2, 3, 4, 5]);
  assert.equal(statusQuery(m2, true), "");
});

test("patch: objects member by member, the rest replaced, null a value", async () => {
  const { applyPatch } = await import("../src/lib/statusmerge");
  const doc = { a: 1, b: { x: [1, 2], y: "s", z: { q: 1 } }, c: [{ q: 1 }], t: { c: 1 } };
  const p = { b: { y: "t", z: { q: 2 } }, c: [{ q: 2 }], t: null };
  assert.deepEqual(applyPatch(doc, p), { a: 1, b: { x: [1, 2], y: "t", z: { q: 2 } }, c: [{ q: 2 }], t: null });
  assert.deepEqual(applyPatch({ t: null }, { t: { c: 1 } }), { t: { c: 1 } });
  assert.deepEqual(applyPatch(doc, {}), doc);
  assert.equal(doc.b.y, "s"); // unchanged
});

test("patch: arrays item by item, by index", async () => {
  const { applyPatch } = await import("../src/lib/statusmerge");
  const doc = { t: [{ name: "svc", ms: 100 }, { name: "dp", ms: 7 }], c: [[[1, 2, 3]], [[4, 5, 6]]], a: [1, 2] };
  const p = { t: { 0: { ms: 101 } }, c: { 1: [[4, 5, 7]] }, a: [1, 3] };
  assert.deepEqual(applyPatch(doc, p), { t: [{ name: "svc", ms: 101 }, { name: "dp", ms: 7 }], c: [[[1, 2, 3]], [[4, 5, 7]]], a: [1, 3] });
  assert.equal(doc.t[0].ms, 100); // unchanged
  assert.deepEqual(applyPatch({ a: [{ x: 1 }, { y: 2 }] }, { a: { 1: null } }), { a: [{ x: 1 }, null] });
});
