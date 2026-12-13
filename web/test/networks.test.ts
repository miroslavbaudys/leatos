// The Networks page (Preact): networks read back as given, fields that hold their default left
// out; DHCP panel fields and reservations at their config paths; Clients' Reserve adds to the
// right network.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { addNetStatic, readNets, renderNets } from "../src/pages/networks";

const lan = { name: "lan", ipv4: "192.168.1.1/24" };
const q = (sel: string) => document.querySelector(sel) as HTMLInputElement;

test("networks read back as given; defaults stay out", () => {
  const list = [{ name: "guest", vlan: 20, ipv4: "10.20.0.1/24", zone: "lan" },
    { name: "iot", vlan: 2, ipv4: "10.2.0.1/24", zone: "lan", ports: ["lan0"], ipv6: false, domain: "iot.home.arpa",
      dhcp: { enabled: false, range: ["10.2.0.50", "10.2.0.99"], lease_secs: 7200, static: [{ mac: "aa:bb:cc:dd:ee:01", ip: "10.2.0.5" }] } }];
  renderNets([lan, ...list]);
  assert.deepEqual(readNets(), list);
  assert.equal(q('[data-skey="ip"]').dataset.path, "network.iot.dhcp.static[0].ip");
  assert.equal(q('[data-key="lo"]').dataset.path.replace(/^network\.guest/, ""), ".dhcp.range[0]");
});

test("a reservation typed in the panel is trimmed; an empty one is dropped", () => {
  renderNets([lan, { name: "guest", vlan: 20, ipv4: "10.20.0.1/24", zone: "lan" }]);
  assert.equal(addNetStatic("guest", { mac: "", ip: "" }), true);
  const ip = q('[data-skey="ip"]');
  ip.value = " 10.20.0.9 ";
  ip.dispatchEvent(new Event("input", { bubbles: true }));
  assert.deepEqual(readNets()[0].dhcp, { static: [{ ip: "10.20.0.9" }] });
  assert.equal(addNetStatic("guest", { mac: "", ip: "" }), true);
  assert.deepEqual(readNets()[0].dhcp, { static: [{ ip: "10.20.0.9" }] });
  assert.equal(addNetStatic("nosuch", { mac: "aa:bb:cc:dd:ee:02" }), false);
});
