// The WireGuard peers as rows that open: what renderWg shows, readWg reads back.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readWg, renderWg } from "../src/pages/wireguard";
import type { Wireguard } from "../src/types/config";

const KEY1 = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const KEY2 = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
const server = (peer): Wireguard => ({ listen_port: 51820, address: "10.99.0.1/24", zone: "lan", peer });
const cards = () => [...document.querySelectorAll("#wgpeers tr.orow")] as HTMLElement[];
// A peer's form (opened by a click on its row), where its fields are.
const form = (tr: HTMLElement) => {
  if (!tr.classList.contains("open")) tr.dispatchEvent(new Event("click", { bubbles: true }));
  return document.querySelector(`#wgpeers tr.orow[data-id="${tr.dataset.id}"]`).nextElementSibling;
};
const field = (tr, key) => form(tr).querySelector(`[data-key="${key}"]`);
// As the browser does: the value changes, then the event.
const type = (e, v) => { e.value = v; e.dispatchEvent(new Event("input", { bubbles: true })); };
const tick = (e, on) => { e.checked = on; e.dispatchEvent(new Event("change", { bubbles: true })); };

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
  type(field(cards()[0], "preshared_key"), "new-psk");
  assert.equal(readWg().peer[0].preshared_key, "new-psk");
});

test("an edited card reads back edited, and its fields follow the new name", () => {
  renderWg(server([{ name: "phone", public_key: KEY1, allowed_ips: ["10.99.0.2/32"], keepalive: 25 }]));
  const c = cards()[0];
  type(field(c, "name"), "tablet");
  type(field(c, "keepalive"), "0");
  type(field(c, "allowed_ips"), "10.99.0.4/32, fd00::4/128");
  assert.equal(field(cards()[0], "public_key").dataset.path, "wireguard.peer.tablet.public_key");
  assert.deepEqual(readWg().peer, [{ name: "tablet", public_key: KEY1, allowed_ips: ["10.99.0.4/32", "fd00::4/128"] }]);
});

test("our address at a VPN server: as its config has it, a mark, and gone when emptied", () => {
  const vps = { name: "vps", public_key: KEY1, allowed_ips: ["172.16.0.0/24"], endpoint: "198.51.100.7:51820" };
  renderWg(server([{ ...vps, address: "172.16.0.10" }]));
  assert.deepEqual(readWg().peer, [{ ...vps, address: "172.16.0.10" }]);
  type(field(cards()[0], "address"), " 172.16.0.11/24 ");
  assert.deepEqual(readWg().peer, [{ ...vps, address: "172.16.0.11" }]);
  type(field(cards()[0], "address"), "");
  assert.deepEqual(readWg().peer, [vps]);
});

test("uplink off drops its networks; Remove drops the peer; no peers, no list", () => {
  renderWg(server([{ name: "office", public_key: KEY2, allowed_ips: [], uplink: true, uplink_networks: ["lan"] }]));
  tick(field(cards()[0], "uplink"), false);
  assert.equal(form(cards()[0]).querySelector(".msel-btn").disabled, true);
  const p = readWg().peer[0];
  assert.equal(p.uplink, undefined);
  assert.equal(p.uplink_networks, undefined);
  [...form(cards()[0]).querySelectorAll("button")].find((b) => b.textContent === "Remove peer").click();
  assert.equal(cards().length, 0);
  assert.match(document.getElementById("wgpeers").textContent, /No peers yet/);
  assert.equal(readWg().peer, undefined);
});

test("WireGuard off reads as no [wireguard] section", () => {
  renderWg(undefined);
  assert.equal(readWg(), undefined);
});

test("a peer's row: its name, uplink mark and allowed IPs without opening it", () => {
  renderWg(server([{ name: "office", public_key: KEY2, allowed_ips: ["10.99.0.3/32", "192.168.50.0/24"], uplink: true }]));
  const r = cards()[0];
  assert.equal(r.nextElementSibling?.classList.contains("oedit") ?? false, false);
  assert.match(r.textContent, /office.*uplink.*10\.99\.0\.3\/32, 192\.168\.50\.0\/24/);
});
