// LAN & DHCP: the reservations list (Preact) reads back its config; paths follow the row index.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { addStatic, readStatics, renderStatics } from "../src/pages/lan";

const rows = () => [...document.querySelectorAll("#statics tr")].slice(1);
const field = (row: number, k: string) => rows()[row].querySelector(`[data-key="${k}"]`) as HTMLInputElement;

test("reservations read back as given, with their paths", () => {
  const list = [{ mac: "52:54:00:00:00:05", ip: "192.168.1.10", hostname: "nas" }, { mac: "52:54:00:00:00:06", ip: "192.168.1.11" }];
  renderStatics(list);
  assert.deepEqual(readStatics(), list);
  assert.equal(field(1, "ip").dataset.path, "network.lan.dhcp.static[1].ip");
});

test("fields are trimmed; an empty row is no reservation; Remove renumbers", () => {
  renderStatics([{ mac: "52:54:00:00:00:05", ip: "192.168.1.10" }]);
  addStatic({ mac: "", ip: "" });
  addStatic({ mac: " 52:54:00:00:00:07 ", ip: "192.168.1.12", hostname: "" });
  assert.deepEqual(readStatics(), [{ mac: "52:54:00:00:00:05", ip: "192.168.1.10" }, { mac: "52:54:00:00:00:07", ip: "192.168.1.12" }]);
  (rows()[0].querySelector("button") as HTMLButtonElement).click();
  assert.equal(rows().length, 2);
  assert.equal(field(1, "mac").dataset.path, "network.lan.dhcp.static[1].mac");
  assert.deepEqual(readStatics(), [{ mac: "52:54:00:00:00:07", ip: "192.168.1.12" }]);
});
