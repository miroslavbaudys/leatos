// UniFi devices: the list from the status, and the switch that is left out of the config while off.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { renderUnifi } from "../src/pages/unifi";
import { pageOf } from "../src/nav";
import { fullStatus } from "./status-full";

const box = () => document.getElementById("unifidevices") as any;
const dev = (o = {}) => ({ mac: "02:00:00:00:00:08", model: "USC8", version: "7.6.11.1", hostname: "USC-8", ip: "192.0.2.61",
  network: "lan", factory: true, reports: true, seen_s: 2, ...o });
const show = (unifi: any) => { renderUnifi(fullStatus(1, { unifi })); return box().textContent; };
const on = (...waiting: any[]) => ({ networks: ["lan", "iot"], reports: 1, announcements: 1, waiting });

test("off, on without devices", () => {
  for (const off of [null, undefined /* a router from before it */]) assert.match(show(off), /^Off/);
  assert.match(show(on()), /No devices seen on lan, iot yet/);
  assert.ok(document.querySelector('.page[data-page="unifi"] [data-path="unifi.enabled"]'));
  assert.equal(pageOf("unifi.enabled"), "unifi");
});

test("devices: sorted, with what can be done with each", () => {
  show(on(dev({ mac: "02:00:00:00:00:0a", factory: false, model: "", version: "", hostname: "", seen_s: 65 }),
    dev({ mac: "02:00:00:00:00:09", reports: false }), dev()));
  const rows = [...box().querySelectorAll("tr")].slice(1).map((r: any) => r.textContent);
  assert.match(rows[0], /USC-8 02:00:00:00:00:08USC8192\.0\.2\.61lan7\.6\.11\.1Readynow/);
  assert.match(rows[1], /:09.*Found/);
  assert.match(rows[2], /no name.*:0a.*Managed elsewhere.* ago/);
});

test("a device's own texts are text, never HTML", () => {
  show(on(dev({ hostname: "<img src=x onerror=alert(1)>" })));
  assert.equal(box().querySelector("img"), null);
});
