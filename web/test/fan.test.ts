// System page: the fan card shows only where the router drives a fan, and says how it runs.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { showFan } from "../src/config";

const $ = (id: string) => document.getElementById(id) as any;
const fan = (o = {}) => ({ rpm: 1240, percent: 30, stopped: false, failed: false, ...o });

test("hidden without a fan controller", () => {
  assert.equal($("fancard").hidden, true, "before the first status");
  showFan(null);
  assert.equal($("fancard").hidden, true);
  showFan(undefined); // a router from before the setting
  assert.equal($("fancard").hidden, true);
});

test("the speed, and what is wrong with it", () => {
  showFan(fan());
  assert.equal($("fancard").hidden, false);
  assert.match($("fannow").textContent, /^Now 1240 rpm, set to 30 %/);
  showFan(fan({ rpm: null }));
  assert.match($("fannow").textContent, /^Now set to 30 %/);
  showFan(fan({ rpm: null, percent: 100, stopped: true }));
  assert.match($("fannow").textContent, /No turn seen.*100 %/);
  showFan(fan({ failed: true }));
  assert.match($("fannow").textContent, /does not answer/);
  showFan(null);
  assert.equal($("fancard").hidden, true, "hidden again");
});

test("automatic first, then the speeds the config takes", () => {
  const values = [...$("fanspeed").options].map((o: any) => o.value);
  assert.deepEqual(values, ["", "100", "90", "80", "70", "60", "50", "40", "30", "20"]);
});
