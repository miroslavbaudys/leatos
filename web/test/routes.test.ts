// Routes: the list drawn in Preact reads back the config it was given, edits included.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readRoutes, renderRoutes } from "../src/pages/routes";

const input = (row: number, key: string) => document.querySelectorAll("#routes tr")[row + 1].querySelector(`[data-key="${key}"]`) as HTMLInputElement;

test("routes read back as given; enabled = true is left out, unknown fields kept", () => {
  const list = [{ name: "lab", dst: "10.20.0.0/24", via: "192.168.1.2" }, { name: "off", dst: "10.30.0.0/24", via: "192.168.1.3", enabled: false, extra: 1 } as any];
  renderRoutes(list);
  assert.deepEqual(readRoutes(), list);
  assert.equal(input(1, "name").dataset.path, "route.off.name");
});

test("an edit in an input changes what is read back", () => {
  renderRoutes([{ name: "lab", dst: "10.20.0.0/24", via: "192.168.1.2" }]);
  const via = input(0, "via");
  via.value = " 192.168.1.9 ";
  via.dispatchEvent(new Event("input", { bubbles: true }));
  const on = input(0, "enabled");
  on.checked = false;
  on.dispatchEvent(new Event("change", { bubbles: true }));
  assert.deepEqual(readRoutes(), [{ name: "lab", dst: "10.20.0.0/24", via: "192.168.1.9", enabled: false }]);
});
