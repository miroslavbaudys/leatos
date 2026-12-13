// Interfaces, network cards: a summary row per port; every port's fields are drawn (closed
// editors hidden), so the form reader finds them by data-path; a click opens the editor.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { renderNicPorts } from "../src/pages/networks";
import { tick } from "./rows";

const st = {
  port_names: ["wan0", "lan0", "lan1"],
  interfaces: [
    { name: "wan0", model: "i211", mac: "00:0d:b9:00:00:01", rx_moderation_us: 0, tx_moderation_us: 50 },
    { name: "lan0", model: "i211", mac: "00:0d:b9:00:00:02", rx_moderation_us: null, tx_moderation_us: null },
  ],
} as any;

test("a row per port name, present or not; closed editors keep their fields", () => {
  renderNicPorts(st);
  const rows = [...document.querySelectorAll("#nicports tr.orow")] as HTMLElement[];
  assert.deepEqual(rows.map((r) => r.dataset.port), ["wan0", "lan0", "lan1"]);
  assert.match(rows[0].textContent, /off \/ 50 µs/);
  assert.match(rows[2].textContent, /none on this port now/);
  const f = document.querySelector('[data-path="port.lan1.rx_moderation_us"]') as HTMLElement;
  assert.ok(f, "fields of a closed port are drawn");
  assert.ok((f.closest("tr") as HTMLElement).hidden);
});

test("a click opens the port's editor; Close hides it again", async () => {
  renderNicPorts(st);
  const row = () => document.querySelector('#nicports tr.orow[data-port="wan0"]') as HTMLElement;
  row().dispatchEvent(new Event("click", { bubbles: true }));
  await tick();
  renderNicPorts(st);
  assert.ok(row().classList.contains("open"));
  assert.equal((row().nextElementSibling as HTMLElement).hidden, false);
  [...row().nextElementSibling.querySelectorAll("button")].find((b) => b.textContent === "Close").click();
  await tick();
  renderNicPorts(st);
  assert.ok((row().nextElementSibling as HTMLElement).hidden);
});
