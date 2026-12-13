// Every <select> opens our own list: a press opens it with the options, a choice sets the
// <select> and fires input and change on it; keys move through the list; Escape closes it.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import "../src/components/selectmenu";

function makeSelect() {
  const s = document.createElement("select");
  for (const [v, t, off] of [["a", "Alpha", false], ["b", "Bravo", true], ["c", "Charlie", false]] as const) {
    const o = document.createElement("option");
    o.value = v; o.textContent = t; o.disabled = off;
    s.append(o);
  }
  document.body.append(s);
  const fired: string[] = [];
  s.addEventListener("input", () => fired.push("input"));
  s.addEventListener("change", () => fired.push("change:" + s.value));
  return { s, fired };
}
const panel = () => document.querySelector(".smenu") as HTMLElement;
const press = (el: Element) => { const e = new Event("mousedown", { bubbles: true, cancelable: true }) as any; e.button = 0; el.dispatchEvent(e); return e; };
const key = (el: Element, k: string) => { const e = new Event("keydown", { bubbles: true, cancelable: true }) as any; e.key = k; el.dispatchEvent(e); return e; };

test("a press opens our list instead of the system's; a choice sets the value and fires change", () => {
  const { s, fired } = makeSelect();
  const e = press(s);
  assert.equal(e.defaultPrevented, true);
  assert.equal(panel().hidden, false);
  assert.deepEqual([...panel().querySelectorAll(".smenu-opt")].map((o) => o.textContent), ["Alpha", "Bravo", "Charlie"]);
  assert.equal(panel().querySelector('[aria-selected="true"]').textContent, "Alpha");
  (panel().querySelectorAll(".smenu-opt")[2] as HTMLElement).click();
  assert.equal(s.value, "c");
  assert.deepEqual(fired, ["input", "change:c"]);
  assert.equal(panel().hidden, true);
  s.remove();
});

test("keys: open, skip a disabled option, choose; Escape closes without a change", () => {
  const { s, fired } = makeSelect();
  key(s, "ArrowDown");
  assert.equal(panel().hidden, false);
  key(s, "ArrowDown"); // Bravo is disabled: to Charlie
  key(s, "Enter");
  assert.equal(s.value, "c");
  key(s, " ");
  key(s, "Home");
  key(s, "Escape");
  assert.equal(panel().hidden, true);
  assert.equal(s.value, "c");
  assert.deepEqual(fired, ["input", "change:c"]);
  s.remove();
});

test("a disabled option cannot be chosen; the same option fires nothing", () => {
  const { s, fired } = makeSelect();
  press(s);
  (panel().querySelectorAll(".smenu-opt")[1] as HTMLElement).click();
  assert.equal(s.value, "a");
  (panel().querySelectorAll(".smenu-opt")[0] as HTMLElement).click();
  assert.deepEqual(fired, []);
  s.remove();
});

test("in a modal dialog the list opens inside it (the dialog is drawn above the page)", () => {
  const d = document.createElement("dialog");
  document.body.append(d);
  const { s } = makeSelect();
  d.append(s);
  press(s);
  assert.equal(panel().parentElement, d);
  key(s, "Escape");
  s.remove(); d.remove();
  const { s: s2 } = makeSelect();
  press(s2);
  assert.equal(panel().parentElement, document.body);
  key(s2, "Escape");
  s2.remove();
});
