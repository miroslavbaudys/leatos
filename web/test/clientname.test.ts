// What a device is called: one rule for every page.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { h, render } from "preact";
import { ClientName, nameOf, nameText } from "../src/components/clientname";

const AP = "9c:05:d6:00:00:01", PHONE = "da:a1:19:00:12:34";
const st = (o: any = {}): any => ({ dhcp_leases: o.leases ?? [], unifi: { waiting: o.waiting ?? [], devices: [{ mac: AP, hostname: "Garden AP", model: "U7UKU", wifis: [{ clients: o.wifi ?? [] }] }] } });
const lease = (mac: string, hostname: string | null) => ({ mac, hostname, ip: "10.10.0.9" });

test("who chose it decides: the user, a UniFi device itself, its hostname, what was heard, a guess", () => {
  const wifi = [{ mac: PHONE, hostname: "by-wifi" }];
  assert.equal(nameOf(st({ leases: [lease(PHONE, "by-dhcp")], wifi }), PHONE, "told"), "by-dhcp");
  assert.equal(nameOf(st({ leases: [lease(PHONE, null)], wifi }), PHONE, "told"), "told");
  assert.equal(nameOf(st({ wifi }), PHONE), "by-wifi");
  assert.equal(nameOf(st({ leases: [lease(AP, "uk-ultra")] }), AP), "Garden AP");
  assert.equal(nameOf(st({ leases: [lease(AP, "uk-ultra")] }), AP, undefined, " By the pond "), "By the pond");
  assert.equal(nameOf(st(), AP, undefined, "  "), "Garden AP", "a name taken away");
  assert.equal(nameOf(st({ leases: [lease(AP, null)] }), AP), "Garden AP");
  assert.equal(nameOf(st({ waiting: [{ mac: PHONE, hostname: "", model: "USC8" }] }), PHONE), "USC8");
  assert.deepEqual([nameOf(st(), PHONE), nameText(st(), PHONE)], [undefined, "private address · 12:34"]);
  assert.equal(nameOf(null, PHONE), undefined, "no status yet");
});

test("drawn: a link only where asked for and to one of ours; a guess in grey", () => {
  const box = document.createElement("div"), html = (p: any) => { render(h(ClientName, p), box); return box.innerHTML; };
  assert.equal(html({ st: st(), mac: AP, link: true }), `<a href="#/unifi/device/${AP}">Garden AP</a>`);
  assert.equal(html({ st: st(), mac: AP }), "Garden AP");
  // Its hostname, by which DNS has it, if that is another one.
  render(h(ClientName, { st: st({ leases: [lease(AP, "uk-ultra")] }), mac: AP, link: true }), box);
  assert.equal((box.firstElementChild as any).getAttribute("title"), "Hostname: uk-ultra");
  render(h(ClientName, { st: st({ leases: [lease(AP, "GARDEN ap")] }), mac: AP, link: true }), box);
  assert.ok(!(box.firstElementChild as any).getAttribute("title"));
  assert.equal(html({ st: st({ leases: [lease(PHONE, "<i>")] }), mac: PHONE, link: true }), "&lt;i&gt;");
  html({ st: st(), mac: PHONE, link: true });
  const span = box.firstElementChild as any;
  assert.deepEqual([box.children.length, span.tagName, span.className, span.textContent], [1, "SPAN", "muted", "private address · 12:34"]);
});
