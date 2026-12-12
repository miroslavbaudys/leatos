// The WireGuard peers as cards: what renderWg shows, readWg reads back.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readWg, renderWg } from "../src/pages/wireguard";
import type { Wireguard } from "../src/types/config";

const KEY1 = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const KEY2 = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
const server = (peer): Wireguard => ({ listen_port: 51820, address: "10.99.0.1/24", zone: "lan", peer });
const cards = () => [...document.querySelectorAll("#wgpeers > .peer")];
const field = (card, key) => card.querySelector(`[data-key="${key}"]`);

test("peers read back as they were shown", () => {
  const peer = [
    { name: "phone", public_key: KEY1, allowed_ips: ["10.99.0.2/32"] },
    { name: "office", public_key: KEY2, allowed_ips: ["10.99.0.3/32", "192.168.50.0/24"], endpoint: "office.example.net:51820",
      keepalive: 25, zone: "vpn", uplink: true, uplink_networks: ["iot"] },
  ];
  renderWg(server(peer));
  assert.equal(cards().length, 2);
  assert.deepEqual(readWg(), server(peer));
});

test("the pre-shared key is never shown: left empty, the router keeps it", () => {
  renderWg(server([{ name: "phone", public_key: KEY1, allowed_ips: [], preshared_key: "stored" }]));
  assert.equal(field(cards()[0], "preshared_key").value, "");
  assert.equal(readWg().peer[0].preshared_key, undefined);
  field(cards()[0], "preshared_key").value = "new-psk";
  assert.equal(readWg().peer[0].preshared_key, "new-psk");
});

test("an edited card reads back edited, and its fields follow the new name", () => {
  renderWg(server([{ name: "phone", public_key: KEY1, allowed_ips: ["10.99.0.2/32"], keepalive: 25 }]));
  const c = cards()[0];
  field(c, "name").value = "tablet";
  field(c, "keepalive").value = "0";
  field(c, "allowed_ips").value = "10.99.0.4/32, fd00::4/128";
  document.querySelector("#wgpeers").dispatchEvent(new Event("input", { bubbles: true }));
  assert.equal(field(c, "public_key").dataset.path, "wireguard.peer.tablet.public_key");
  assert.deepEqual(readWg().peer, [{ name: "tablet", public_key: KEY1, allowed_ips: ["10.99.0.4/32", "fd00::4/128"] }]);
});

test("uplink off drops its networks; Remove drops the peer; no peers, no list", () => {
  renderWg(server([{ name: "office", public_key: KEY2, allowed_ips: [], uplink: true, uplink_networks: ["lan"] }]));
  field(cards()[0], "uplink").checked = false;
  const p = readWg().peer[0];
  assert.equal(p.uplink, undefined);
  assert.equal(p.uplink_networks, undefined);
  [...cards()[0].querySelectorAll("button")].find((b) => b.textContent === "Remove").onclick();
  assert.equal(cards().length, 0);
  assert.ok(document.querySelector("#wgpeers .nopeers"));
  assert.equal(readWg().peer, undefined);
});

test("WireGuard off reads as no [wireguard] section", () => {
  renderWg(undefined);
  assert.equal(readWg(), undefined);
});
