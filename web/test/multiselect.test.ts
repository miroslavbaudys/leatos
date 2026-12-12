// multiSelect(): the drop-down of check boxes every multi-pick uses.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { multiSelect } from "../src/components/multiselect";

const items: [string, string, string][] = [["lan", "lan (untagged)", "lan"], ["iot", "iot (VLAN 2)", "iot"], ["guest", "guest (VLAN 3)", "guest"]];
const boxes = (m) => [...m.querySelectorAll("input[type=checkbox]")];
const picked = (m) => boxes(m).filter((b) => b.checked).map((b) => b.value);
const shown = (m) => m.querySelector(".msel-btn span").textContent;
const panel = (m) => m.querySelector(".msel-panel");
const links = (m) => [...m.querySelectorAll(".msel-link")];
// As a click does: the box flips, then "change" bubbles from it.
const tickBox = (b, on) => { b.checked = on; b.dispatchEvent(new Event("change", { bubbles: true })); };

test("the button shows the chosen values' short names, or the empty text", () => {
  assert.equal(shown(multiSelect({ key: "to", items, chosen: ["iot", "lan"] })), "lan, iot");
  const none = multiSelect({ key: "to", items, empty: "All networks" });
  assert.equal(shown(none), "All networks");
  assert.equal(none.querySelector(".msel-btn span").className, "none");
});

test("a chosen value no longer offered stays ticked, marked as gone", () => {
  const m = multiSelect({ key: "to", items, chosen: ["old"] });
  assert.deepEqual(picked(m), ["old"]);
  const label = boxes(m).find((b) => b.value === "old").parentNode.textContent;
  assert.match(label, /old \(gone\)/);
  const wg = multiSelect({ key: "to", items, chosen: ["wireguard"] });
  assert.match(boxes(wg)[3].parentNode.textContent, /WireGuard off/);
});

test("ticking a box updates the button and fires one change on the picker", () => {
  const m = multiSelect({ key: "to", items });
  let changes = 0;
  m.addEventListener("change", () => changes++);
  tickBox(boxes(m)[1], true);
  assert.equal(shown(m), "iot");
  links(m)[0].click(); // Select all
  assert.deepEqual(picked(m), ["lan", "iot", "guest"]);
  assert.equal(shown(m), "lan, iot, guest");
  links(m)[1].click(); // Clear
  assert.deepEqual(picked(m), []);
  assert.equal(changes, 3); // the box's own change bubbles too, then one per link
});

test("with `all`, one link clears every box (nothing ticked = all)", () => {
  const m = multiSelect({ key: "n", items, chosen: ["lan"], empty: "All networks", all: "All networks" });
  assert.equal(links(m).length, 1);
  links(m)[0].click();
  assert.deepEqual(picked(m), []);
  assert.equal(shown(m), "All networks");
  assert.equal(panel(m).hidden, true);
});

test("the button opens and closes the panel; search hides what does not match", () => {
  const m = multiSelect({ key: "to", items });
  document.body.append(m);
  const btn = m.querySelector(".msel-btn");
  btn.click();
  assert.equal(panel(m).hidden, false);
  const search = m.querySelector("input[type=search]");
  search.value = "vlan 2";
  search.dispatchEvent(new Event("input"));
  assert.deepEqual(boxes(m).filter((b) => !b.parentNode.hidden).map((b) => b.value), ["iot"]);
  search.value = "nothing like it";
  search.dispatchEvent(new Event("input"));
  assert.equal(m.querySelector(".msel-list p").hidden, false); // "No match."
  btn.click();
  assert.equal(panel(m).hidden, true);
  m.remove();
});

test("a click outside closes an open panel; Escape closes it too", () => {
  const m = multiSelect({ key: "to", items });
  document.body.append(m);
  m.msel.open(true);
  document.body.dispatchEvent(new Event("click", { bubbles: true }));
  assert.equal(panel(m).hidden, true);
  m.msel.open(true);
  const esc = new Event("keydown", { bubbles: true }) as any;
  esc.key = "Escape";
  m.dispatchEvent(esc);
  assert.equal(panel(m).hidden, true);
  m.remove();
});

test("disable greys the button and closes the panel", () => {
  const m = multiSelect({ key: "to", items });
  m.msel.open(true);
  m.msel.disable(true);
  assert.equal(m.querySelector(".msel-btn").disabled, true);
  assert.equal(panel(m).hidden, true);
});
