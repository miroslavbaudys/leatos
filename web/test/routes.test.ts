// Routes: the list drawn in Preact reads back the config it was given, edits included.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readRoutes, renderRoutes } from "../src/pages/routes";
import { field, rows } from "./rows";

const input = (row: number, key: string) => field(rows("routes")[row], key) as HTMLInputElement;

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

test("a refused setting opens its route; the row shows destination and router", async () => {
  const { openRouteIssues } = await import("../src/pages/routes");
  renderRoutes([{ name: "a", dst: "10.20.0.0/24", via: "192.168.1.2" }, { name: "b", dst: "10.30.0.0/24", via: "192.168.1.3" }]);
  const r = rows("routes");
  assert.match(r[1].textContent, /10\.30\.0\.0\/24.*192\.168\.1\.3/);
  assert.ok(!r[1].classList.contains("open"));
  openRouteIssues(["route.b.via"]);
  const now = rows("routes");
  assert.ok(now[1].classList.contains("open"));
  assert.ok(!now[0].classList.contains("open"));
});

test("the chevron is a button that opens and closes its row and says which", () => {
  renderRoutes([{ name: "lab", dst: "10.20.0.0/24", via: "192.168.1.2" }]);
  const chev = () => rows("routes")[0].querySelector("button.chev") as HTMLButtonElement;
  assert.equal(chev().getAttribute("aria-expanded"), "false");
  assert.match(chev().getAttribute("aria-label"), /^lab: open to edit/);
  chev().click();
  assert.ok(rows("routes")[0].classList.contains("open"));
  assert.equal(chev().getAttribute("aria-expanded"), "true");
  chev().click();
  assert.ok(!rows("routes")[0].classList.contains("open"));
});
