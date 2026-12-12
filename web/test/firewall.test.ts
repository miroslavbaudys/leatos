// The firewall lists (Preact): what is shown reads back, edits, order, live hits.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFwds, readRedirs, readRules, readZones, renderFwds, renderRedirs, renderRules, renderZones } from "../src/pages/firewall";
import { status } from "../src/status";

const rows = (id) => [...document.getElementById(id).querySelectorAll("tr")].slice(1);
const field = (tr, key) => tr.querySelector(`[data-key="${key}"]`);
const type = (e, v) => { e.value = v; e.dispatchEvent(new Event("input", { bubbles: true })); };
const choose = (e, v) => { e.value = v; e.dispatchEvent(new Event("change", { bubbles: true })); };
const button = (tr, text) => [...tr.querySelectorAll("button")].find((b) => b.textContent === text);
const tick = () => new Promise((r) => setTimeout(r, 0)); // signals redraw after the event

const RULES = [
  { name: "web", from: "lan", to: "router", proto: "tcp" as const, dst_port: "80", action: "accept" as const },
  { name: "nope", enabled: false, from: "any", to: "any", src: "10.0.0.0/8", dst_iid: "::5054:ff:fe00:10", action: "reject" as const, comment: "kept" } as any,
];

test("rules read back as they were shown, unknown fields kept", () => {
  renderZones([]);
  renderRules(RULES);
  assert.equal(rows("rules").length, 2);
  assert.deepEqual(readRules(), RULES);
});

test("edits, the arrows and Remove; paths follow the name", () => {
  renderRules(RULES);
  type(field(rows("rules")[0], "name"), "web2");
  choose(field(rows("rules")[0], "proto"), "any");
  assert.equal(field(rows("rules")[0], "dst_port").dataset.path, "firewall.rule.web2.dst_port");
  button(rows("rules")[1], "↑").click();
  assert.deepEqual(readRules().map((r) => r.name), ["nope", "web2"]);
  assert.equal(readRules()[1].proto, undefined); // "any" is left out
  button(rows("rules")[0], "✕").click();
  assert.deepEqual(readRules().map((r) => r.name), ["web2"]);
});

test("a zone renamed: the rules' menus follow; a value no longer offered stays", async () => {
  renderZones([{ name: "guest", input: "drop", allow: ["dhcp", "dns"], forward_to: ["wan"] }]);
  renderRules([{ name: "g", from: "guest", to: "wan", action: "accept" }]);
  const opts = () => [...field(rows("rules")[0], "from").querySelectorAll("option")].map((o) => o.value);
  assert.ok(opts().includes("guest"));
  type(field(rows("zones")[0], "name"), "kids");
  await tick();
  assert.ok(opts().includes("kids"));
  assert.equal(field(rows("rules")[0], "from").value, "guest"); // kept, shown as is
  assert.deepEqual(readZones(), [{ name: "kids", input: "drop", allow: ["dhcp", "dns"], forward_to: ["wan"] }]);
});

test("hits come from /api/status by name; a rule not in effect shows –", async () => {
  renderRules(RULES);
  status.value = { rules: [{ name: "web", hits: 1234 }] } as any;
  await tick();
  const hits = rows("rules").map((tr) => tr.querySelector("td.num").textContent);
  assert.deepEqual(hits, [(1234).toLocaleString(), "–"]);
  status.value = null;
});

test("forwards and redirects: defaults left out, the rest read back", () => {
  renderFwds([{ name: "nas", wan_port: "8443", to: "192.168.1.10:443" }, { name: "game", proto: "udp", wan_port: "3074", to: "192.168.1.20", hairpin: false, src: "203.0.113.0/24" }]);
  assert.deepEqual(readFwds(), [{ name: "nas", wan_port: "8443", to: "192.168.1.10:443" }, { name: "game", proto: "udp", wan_port: "3074", to: "192.168.1.20", hairpin: false, src: "203.0.113.0/24" }]);
  type(field(rows("fwds")[0], "src"), "  ");
  assert.equal(readFwds()[0].src, undefined);
  renderRedirs([{ name: "ntp", from: "any", dst_port: "123", to: "router" }]);
  assert.deepEqual(readRedirs(), [{ name: "ntp", from: "any", dst_port: "123", to: "router" }]);
  assert.equal(field(rows("redirs")[0], "to").getAttribute("list"), "redirto");
});
