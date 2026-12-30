// The Logs page: following a log leaves the place being read, and a late answer of the log
// chosen before does not replace the one chosen now.
import "./dom.mjs";
import { byId, fakeClock, on, settle } from "./router";
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { setAuthAvailable, setToken } from "../src/api";
import { route } from "../src/nav";
import "../src/status";

const clock = fakeClock();
after(() => clock.restore());
const pre = byId("logtext");
let text = "a\nb"; // 100 px a line, as drawn now
const grow = () => { text += "\nc"; };
Object.defineProperty(pre, "scrollHeight", { configurable: true, get: () => 100 * pre.textContent.split("\n").length });
Object.defineProperty(pre, "clientHeight", { configurable: true, get: () => 100 });
pre.scrollTop = 0;
const choose = (log: string) => byId("logwhich").onclick({ target: document.querySelector(`[data-log="${log}"]`) });
setAuthAvailable(true); setToken("t1");

test("following: at the end it stays there, above it the place is kept", async () => {
  on("GET /api/log", () => ({ json: { text, dropped: 0, ram: true } }));
  byId("logfollow").checked = true;
  location.hash = "#/logs"; route(); await settle();
  assert.equal(pre.scrollTop, 200, "opened at the end");
  pre.scrollTop = 100; grow();
  await clock.tick(3000);
  assert.equal(pre.scrollTop, 300, "followed");
  pre.scrollTop = 50; grow();
  await clock.tick(3000);
  assert.equal(pre.scrollTop, 50, "reading further up");
  byId("logload").onclick(); await settle();
  assert.equal(pre.scrollTop, 400, "loaded by hand: the newest");
});

test("a late answer of the log chosen before is dropped", async () => {
  let late: (v: unknown) => void;
  on("GET /api/log", () => new Promise((r) => { late = r; }));
  on("GET /api/log/boot", () => ({ json: { text: "boot line", took_ms: 5, dropped: 0 } }));
  on("GET /api/log/disk", () => ({ json: { text: "disk line", older: null } }));
  byId("logload").onclick(); await settle();
  choose("boot"); await settle();
  late!({ json: { text: "ram line", dropped: 0, ram: true } }); await settle();
  assert.equal(pre.textContent, "boot line");
  assert.match(byId("loginfo").textContent, /^Boot log/);
  // The same with the log on disk.
  on("GET /api/log/disk", () => new Promise((r) => { late = r; }));
  choose("disk"); await settle();
  choose("boot"); await settle();
  late!({ json: { text: "disk line", older: 5 } }); await settle();
  assert.equal(pre.textContent, "boot line");
  assert.equal(byId("logolder").hidden, true);
});
