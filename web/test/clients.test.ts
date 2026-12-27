// Clients: the filter by network and by text.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { byId, count, on, settle } from "./router";
import { route } from "../src/nav";
import { fullStatus } from "./status-full";
import { filterLeases, findClient } from "../src/pages/clients";
import { poll, unlock } from "../src/api";
import "../src/status";
import { loadConfig } from "../src/config";
import { readFileSync } from "node:fs";

const lease = (hostname, ip, mac, network, ipv6 = []) => ({ hostname, ip, mac, network, ipv6, bound: true }) as any;
const ls = [
  lease("macbook", "10.10.0.112", "7c:d1:c3:4a:20:9f", "lan", ["2001:db8::5e1a"]),
  lease("vacuum", "10.20.0.14", "50:ec:50:2b:77:01", "iot"),
  lease(null, "10.20.0.15", "18:b4:30:5d:e2:44", "iot"),
];
const names = (x) => x.map((d) => d.ip);

test("no filter keeps every lease", () => assert.deepEqual(names(filterLeases(ls, "", "")), names(ls)));
test("a network keeps only its leases", () =>
  assert.deepEqual(names(filterLeases(ls, "", "iot")), ["10.20.0.14", "10.20.0.15"]));
test("text matches name, addresses and MAC; a lease without a name is no error", () => {
  assert.deepEqual(names(filterLeases(ls, "5e1a", "")), ["10.10.0.112"]);
  assert.deepEqual(names(filterLeases(ls, "18:b4", "")), ["10.20.0.15"]);
  assert.deepEqual(names(filterLeases(ls, "vac", "")), ["10.20.0.14"]);
});
test("network and text together", () => {
  assert.deepEqual(names(filterLeases(ls, "10.", "lan")), ["10.10.0.112"]);
  assert.deepEqual(names(filterLeases(ls, "macbook", "iot")), []);
});

test("a UniFi device without a hostname: by the name it told the router, not its maker", async () => {
  unlock();
  const mac = "9c:05:d6:00:00:01", unifi = (devices: any[]) => ({ networks: ["lan"], can_adopt: true, reports: 1, announcements: 1, waiting: [], devices });
  let hostname = null, devices = [{ mac, hostname: "Garden AP", model: "U7UKU", state: "adopted", seen_s: 1, ports: [], wifis: [] }];
  on("GET /api/status", () => ({ json: fullStatus(100, { dhcp_leases: [lease(hostname, "10.10.0.59", mac, "lan")], unifi: unifi(devices) }) }));
  await poll(); await settle();
  const a = byId("leases").querySelector("td a");
  assert.deepEqual([a.textContent, a.getAttribute("href")], ["Garden AP", `#/unifi/device/${mac}`]);
  assert.equal(filterLeases([lease(null, "10.10.0.59", mac, "lan")], "garden", "").length, 1);
  // With a hostname: found by that too, as DNS has it.
  hostname = "uk-ultra";
  await poll(); await settle();
  assert.deepEqual([byId("leases").querySelector("td a").textContent, byId("leases").querySelector("td a").getAttribute("href")], ["Garden AP", `#/unifi/device/${mac}`]);
  assert.equal(filterLeases([lease("uk-ultra", "10.10.0.59", mac, "lan")], "uk-ul", "").length, 1);
  // Not one of the router's (control).
  devices = [];
  await poll(); await settle();
  assert.equal(byId("leases").querySelector("td a"), null);
});

test("a Wi-Fi client leads to where it was: connected, or remembered; one on a cable does not", async () => {
  unlock();
  const [now, gone, cable, guess] = ["a0:b1:c2:00:00:01", "a0:b1:c2:00:00:02", "a0:b1:c2:00:00:03", "da:a1:19:00:12:34"];
  const asked = () => count("/api/unifi/clients");
  on("GET /api/unifi/clients", () => ({ json: { clients: [{ mac: gone }, { mac: guess }] } }));
  on("GET /api/status", () => ({ json: fullStatus(100, { dhcp_leases: [lease("phone", "10.10.0.1", now, "lan"), lease("laptop", "10.10.0.2", gone, "lan"), lease("tv", "10.10.0.3", cable, "lan"), lease(null, "10.10.0.4", guess, "lan")], unifi: { networks: ["lan"], can_adopt: true, reports: 1, announcements: 1, waiting: [],
    devices: [{ mac: "9c:05:d6:00:00:01", hostname: "Hall", model: "UAP6MP", state: "adopted", seen_s: 1, ports: [], wifis: [{ ssid: "Home", mesh: false, clients: [{ mac: now, hostname: "" }] }, { ssid: "", mesh: true, clients: [{ mac: cable, hostname: "" }] }] }] } }) }));
  const links = () => Object.fromEntries([...byId("leases").querySelectorAll("td a")].map((a: any) => [a.textContent, a.getAttribute("href")]));
  location.hash = ""; route(); await poll(); await settle();
  const before = asked();
  assert.deepEqual(links(), { phone: `#/unifi/client/${now}` }, "known from the status alone");
  location.hash = "#/clients"; route(); await poll(); await settle();
  assert.deepEqual(links(), { phone: `#/unifi/client/${now}`, laptop: `#/unifi/client/${gone}`, "private address · 12:34": `#/unifi/client/${guess}` });
  await poll(); await poll(); await settle();
  assert.equal(asked(), before + 1, "only while the page is open, once a minute");
  location.hash = ""; route();
});

test("two access points of one model: by the names the user saved for them", async () => {
  unlock();
  const [a, b, c] = ["01", "02", "03"].map((n) => `9c:05:d6:00:00:${n}`);
  const cfg = JSON.parse(readFileSync(new URL("../test/config-full.json", import.meta.url), "utf8"));
  cfg.unifi = { ...cfg.unifi, device: [{ mac: a, name: "Living room" }, { mac: b, name: "Office" }, { mac: c }] };
  on("GET /api/config.json", () => ({ json: cfg }));
  on("GET /api/status", () => ({ json: fullStatus(100, { dhcp_leases: [a, b, c].map((m, i) => lease("u6-pro", `10.10.0.${60 + i}`, m, "lan")), unifi: { networks: ["lan"], can_adopt: true, reports: 1, announcements: 1, waiting: [],
    devices: [a, b, c].map((mac) => ({ mac, hostname: "U6-Pro", model: "UAP6MP", state: "adopted", seen_s: 1, ports: [], wifis: [] })) } }) }));
  await loadConfig(); await poll(); await settle();
  assert.deepEqual([...byId("leases").querySelectorAll("td a")].map((x: any) => x.textContent), ["Living room", "Office", "U6-Pro"]);
});

test("a device looked for, whatever network was chosen; the leases come later", async () => {
  unlock();
  let dhcp_leases = ls;
  on("GET /api/status", () => ({ json: fullStatus(100, { dhcp_leases }) }));
  await poll(); await settle();
  byId("clientnets").onclick({ target: byId("clientnets").querySelector('[data-net="lan"]') });
  assert.equal(byId("clientcount").textContent, "1 of 3");
  findClient("vac");
  assert.equal(byId("clientcount").textContent, "1 of 3");
  assert.match(byId("leases").textContent, /10\.20\.0\.14/);
  assert.equal(byId("clientnets").querySelector('[aria-pressed="true"]').textContent, "All");
  dhcp_leases = [...ls, lease("printer", "10.10.0.9", "02:00:00:00:00:09", "lan")];
  await poll(); await settle();
  assert.equal(byId("clientcount").textContent, "1 of 4");
});
