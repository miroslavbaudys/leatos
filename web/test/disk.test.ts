// Disk page: the cards that were on the System page, or a line that there is no disk.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { showData, showDisk } from "../src/pages/disk";

const $ = (id: string) => document.getElementById(id) as any;
const hidden = () => ["diskcard", "datacard", "nodisk"].map((id) => $(id).hidden);

test("a page of its own, with a place in the menu", () => {
  for (const id of ["diskcard", "datacard", "nodisk"]) assert.equal($(id).closest(".page").dataset.page, "disk");
  assert.ok(document.querySelector('nav a[href="#/disk"]'));
  assert.ok(document.querySelectorAll('main a[href="#/disk"]').length >= 3, "where a data partition is asked for");
});

test("only what the router has; nothing at all is said", () => {
  const health = [{ name: "sata0", desc: "Example SSD", store: true, verdict: "passed", findings: [], problem: null, temperature_c: 38, temperature_warn_c: 70, percentage_used: 3, used_estimated: false, power_on_hours: 4210, power_cycles: 31, read_s_ago: 600, last_self_test: null }] as any;
  const data = { disk_mib: 1000, partitions: [{ n: 1, kind: "0x0c", from_mib: 1, mib: 99 }, { n: 2, kind: "0xda", from_mib: 100, mib: 48 }], store: [], used: false, note: "none", create: null, create_refused: "no room" } as any;
  assert.deepEqual(hidden(), [true, true, true], "before the first status");
  showDisk([]); showData(null); assert.deepEqual(hidden(), [true, true, false]);
  showData(data); assert.deepEqual(hidden(), [true, false, true]); assert.match($("datast").textContent, /not possible: no room/);
  showDisk(health); showData(null); assert.deepEqual(hidden(), [false, true, true]); assert.match($("disks").textContent, /passed.*38 °C/);
});
