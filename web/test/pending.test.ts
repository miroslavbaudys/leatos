// The pending-changes diff: the config flattened to paths as the router names them, compared.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { diff, flatten } from "../src/config";

test("named lists are keyed by name, others by index; the name is not a field", () => {
  const f = flatten({
    network: [{ name: "lan", ipv4: "10.10.0.1/24", dhcp: { static: [{ mac: "52:54:00:00:00:05", ip: "10.10.0.5" }] } }],
    zone: [{ name: "iot", input: "drop", forward_to: ["wan", "lan"] }],
  });
  assert.deepEqual(f, {
    "network.lan.ipv4": "10.10.0.1/24",
    "network.lan.dhcp.static[0].mac": "52:54:00:00:00:05",
    "network.lan.dhcp.static[0].ip": "10.10.0.5",
    "zone.iot.input": "drop",
    "zone.iot.forward_to": "wan, lan",
  });
});

test("firewall rules: their order is one more entry (first match wins)", () => {
  const rule = (name) => ({ name, from: "lan", to: "wan", action: "accept" as const });
  const a = { firewall: { rule: [rule("a"), rule("b")] } }, b = { firewall: { rule: [rule("b"), rule("a")] } };
  assert.equal(flatten(a)["firewall.rule[order]"], "a, b");
  assert.deepEqual(diff(a, b), [{ path: "firewall.rule[order]", old: "a, b", new: "b, a" }]);
});

test("added, removed and changed values; the version is ignored", () => {
  const base = { version: 2, dns: { domain: "home.arpa", upstreams: ["9.9.9.9"] }, mgmt: { on_wan: false } };
  const cur = { version: 3, dns: { domain: "lan.example", tls: true }, mgmt: { on_wan: false } };
  assert.deepEqual(diff(base, cur), [
    { path: "dns.domain", old: "home.arpa", new: "lan.example" },
    { path: "dns.upstreams", old: "9.9.9.9", new: undefined },
    { path: "dns.tls", old: undefined, new: "true" },
  ]);
  assert.deepEqual(diff(base, structuredClone(base)), []);
});

test("a new password is never shown", () => {
  const d = diff({}, { mgmt: { password: "secret-1" }, wan: { pppoe: { password: "secret-2" } } });
  assert.deepEqual(d.map((c) => c.new), ["(new password)", "(new password)"]);
  assert.ok(!JSON.stringify(d).includes("secret"));
});
