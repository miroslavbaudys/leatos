// WAN page: the connection type's buttons set the hidden wan.mode <select> (what the form reader
// and the change marks use) and show that type's fields; a filled form presses its button.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { pppoeVisibility } from "../src/pages/wan";

const $ = (id: string) => document.getElementById(id) as any;
const pressed = () => [...$("wanseg").children].filter((b: any) => b.getAttribute("aria-pressed") === "true").map((b: any) => b.dataset.mode);

test("a button sets wan.mode, fires change, and shows only its fields", () => {
  let changes = 0;
  const count = () => { changes++; };
  $("wanmode").addEventListener("change", count);
  $("wanseg").querySelector('[data-mode="pppoe"]').dispatchEvent(new Event("click", { bubbles: true }));
  assert.equal($("wanmode").value, "pppoe");
  assert.equal(changes, 1);
  assert.deepEqual(pressed(), ["pppoe"]);
  assert.equal($("pppoefields").hidden, false);
  assert.equal($("staticfields").hidden, true);
  // The pressed one again: nothing changes.
  $("wanseg").querySelector('[data-mode="pppoe"]').dispatchEvent(new Event("click", { bubbles: true }));
  assert.equal(changes, 1);
  $("wanseg").querySelector('[data-mode="static"]').dispatchEvent(new Event("click", { bubbles: true }));
  assert.equal($("wanmode").value, "static");
  assert.equal($("pppoefields").hidden, true);
  assert.equal($("staticfields").hidden, false);
  $("wanmode").removeEventListener("change", count);
});

test("a value set by the form filler presses its button", () => {
  $("wanmode").value = "dhcp";
  pppoeVisibility();
  assert.deepEqual(pressed(), ["dhcp"]);
  assert.equal($("pppoefields").hidden, true);
  assert.equal($("staticfields").hidden, true);
  assert.match($("wanmodehint").textContent, /DHCP/);
});
