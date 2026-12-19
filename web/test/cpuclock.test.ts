// System page: the CPU clock card shows only on a machine whose clock the router can set, offers
// that board's rates, and a rate it does not offer is never lost.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { showClock } from "../src/config";

const $ = (id: string) => document.getElementById(id) as any;
const cpu = (clock: any, mhz: any[] = [1500, 1499]) => ({ clock, mhz }) as any;
const values = () => [...$("cpumhz").options].map((o: any) => o.value);

test("hidden where the clock is not ours to set", () => {
  assert.equal($("clockcard").hidden, true, "before the first status");
  showClock(cpu(null)); // apu4, virtual machines, cpu_clock=0
  assert.equal($("clockcard").hidden, true);
  showClock(cpu(undefined)); // a router from before the setting
  assert.equal($("clockcard").hidden, true);
  showClock(cpu({ min: 700, max: 700, set: 700 })); // no choice
  assert.equal($("clockcard").hidden, true);
});

test("shown with the board's range, full speed first", () => {
  showClock(cpu({ min: 600, max: 1500, set: 1500 }));
  assert.equal($("clockcard").hidden, false);
  assert.deepEqual(values(), ["", "1400", "1300", "1200", "1100", "1000", "900", "800", "700", "600"]);
  assert.match($("cpumhz").options[0].textContent, /Full speed \(1500 MHz\)/);
  assert.match($("clocknow").textContent, /Now 1500 MHz/);
  showClock(cpu(null));
  assert.equal($("clockcard").hidden, true, "hidden again");
});
