// The Networks page (Preact): every network, the first included, reads back as given, fields
// that hold their default left out; editor fields and reservations at their config paths; one
// editor shown at a time; Clients' Reserve adds to the right network and shows it.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { addNetStatic, readNets, renderNets, setNetIssues, ula48 } from "../src/pages/networks";

const lan = { name: "lan", ipv4: "192.168.1.1/24", dhcp: { lease_secs: 43200, static: [{ mac: "aa:bb:cc:dd:ee:09", ip: "192.168.1.9", hostname: "nas" }] } };
const q = (sel: string) => document.querySelector(sel) as HTMLInputElement;
const shown = () => [...document.querySelectorAll<HTMLElement>(".netedit")].filter((e) => !e.hidden).map((e) => e.dataset.net);

test("networks read back as given, the first one too; defaults stay out", () => {
  const list = [lan, { name: "guest", vlan: 20, ipv4: "10.20.0.1/24", zone: "guest" },
    { name: "iot", vlan: 2, ipv4: "10.2.0.1/24", zone: "lan", ports: ["lan0"], ipv6: false, domain: "iot.home.arpa",
      dhcp: { enabled: false, range: ["10.2.0.50", "10.2.0.99"], lease_secs: 7200, static: [{ mac: "aa:bb:cc:dd:ee:01", ip: "10.2.0.5" }] } }];
  renderNets(list);
  assert.deepEqual(readNets(), list);
  assert.equal(q('[data-skey="ip"]').dataset.path, "network.lan.dhcp.static[0].ip");
  assert.equal(q('.netedit[data-net="iot"] [data-skey="ip"]').dataset.path, "network.iot.dhcp.static[0].ip");
  assert.equal(q('.netedit[data-net="guest"] [data-key="lo"]').dataset.path, "network.guest.dhcp.range[0]");
  // The first network is shown; the main one has no Remove network.
  assert.deepEqual(shown(), ["lan"]);
  assert.equal([...document.querySelectorAll('.netedit[data-net="lan"] button')].some((b) => b.textContent === "Remove network"), false);
});

test("a row picks the network shown", () => {
  renderNets([lan, { name: "guest", vlan: 20, ipv4: "10.20.0.1/24" }]);
  (document.querySelectorAll("#netlist tr")[2] as HTMLElement).click();
  assert.deepEqual(shown(), ["guest"]);
});

test("Reserve adds to its network and shows it; a reservation is trimmed, an empty one dropped", () => {
  renderNets([lan, { name: "guest", vlan: 20, ipv4: "10.20.0.1/24" }]);
  assert.equal(addNetStatic("guest", { mac: "", ip: "" }), true);
  assert.deepEqual(shown(), ["guest"]);
  const ip = q('.netedit[data-net="guest"] [data-skey="ip"]');
  ip.value = " 10.20.0.9 ";
  ip.dispatchEvent(new Event("input", { bubbles: true }));
  assert.deepEqual(readNets()[1].dhcp, { static: [{ ip: "10.20.0.9" }] });
  assert.equal(addNetStatic("guest", { mac: "", ip: "" }), true);
  assert.deepEqual(readNets()[1].dhcp, { static: [{ ip: "10.20.0.9" }] });
  assert.equal(addNetStatic("lan", { mac: "aa:bb:cc:dd:ee:03", ip: "192.168.1.3" }), true);
  assert.deepEqual(shown(), ["lan"]);
  assert.deepEqual(readNets()[0].dhcp.static.at(-1), { mac: "aa:bb:cc:dd:ee:03", ip: "192.168.1.3" });
  assert.equal(addNetStatic("nosuch", { mac: "aa:bb:cc:dd:ee:02" }), false);
});

test("a setting the router refused: its network is shown and its row marked", () => {
  renderNets([lan, { name: "guest", vlan: 20, ipv4: "10.20.0.1/24" }]);
  setNetIssues(["network.guest.ipv4"]);
  assert.deepEqual(shown(), ["guest"]);
  const marked = [...document.querySelectorAll("#netlist tr")].filter((t) => t.querySelector(".mk.bad")).map((t) => t.querySelector(".netpick").textContent);
  assert.deepEqual(marked, ["guest"]);
  setNetIssues([]);
});

test("the /48 in use comes from a network's unique local address", () => {
  assert.equal(ula48([null, "fd12:3456:789a::1/64"]), "fd12:3456:789a::/48");
  assert.equal(ula48(["fd12:3456:789a:2::1/64"]), "fd12:3456:789a::/48");
  assert.equal(ula48(["fd00:0034:0000:1::1/64"]), "fd00:34:0::/48");
  assert.equal(ula48(["2001:db8::1/64", null]), null);
  assert.equal(ula48([]), null);
});
