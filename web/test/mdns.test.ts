// mDNS reflect and browse-over-DNS rules (Preact lists): read back as given; a device preset adds
// its service types once.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readMdns, readMdnsProxy, renderMdns, renderMdnsProxy } from "../src/pages/mdns";

import { form, rows } from "./rows";

const cell = (table: string, row: number, sel: string) => form(rows(table)[row]).querySelector(sel) as HTMLInputElement & HTMLSelectElement;

test("reflect rules read back as given; enabled = true left out", () => {
  const list = [{ name: "printers", from: "lan", to: ["lan"], services: ["_ipp._tcp", "_ipps._tcp"] },
    { name: "off", from: "lan", to: [], services: ["_hap._tcp"], enabled: false }];
  renderMdns(list);
  assert.deepEqual(readMdns(), list);
  assert.equal(cell("mdns", 1, '[data-key="services"]').dataset.path, "mdns.reflect.off.services");
});

test("a preset adds its service types once, after the ones there", () => {
  renderMdns([{ name: "tv", from: "lan", to: [], services: ["_airplay._tcp"] }]);
  const preset = cell("mdns", 0, "select[title]");
  preset.value = "AirPlay";
  preset.dispatchEvent(new Event("change", { bubbles: true }));
  assert.deepEqual(readMdns()[0].services, ["_airplay._tcp", "_raop._tcp"]);
});

test("browse rules keep a domain only when one is given", () => {
  const list = [{ name: "a", from: "lan", to: ["lan"], services: ["_ipp._tcp"], domain: "printers.home.arpa" },
    { name: "b", from: "lan", to: [], services: ["_ipp._tcp"] }];
  renderMdnsProxy(list);
  assert.deepEqual(readMdnsProxy(), list);
});

test("a rule's row names the devices whose types it holds, then the other types", async () => {
  const { serviceText } = await import("../src/pages/mdns");
  assert.equal(serviceText("_airplay._tcp, _raop._tcp, _foo._udp"), "AirPlay, _foo._udp");
  assert.equal(serviceText("_airplay._tcp"), "_airplay._tcp"); // half of AirPlay: the type itself
  renderMdns([{ name: "tv", from: "iot", to: ["lan"], services: ["_googlecast._tcp"] }]);
  const tr = rows("mdns")[0];
  assert.match(tr.textContent, /tv/);
  assert.match(tr.textContent, /iot → lan/);
  assert.match(tr.textContent, /Chromecast/);
  assert.ok(!tr.classList.contains("open"));
});
