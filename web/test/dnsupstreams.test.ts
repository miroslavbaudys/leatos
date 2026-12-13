// DNS upstream servers (pages/dns.tsx): ip[:port][#name] split into fields and joined back as
// crates/config parses it; an entry not edited keeps its text as saved.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { joinUpstream, parseUpstream, readUpstreams, renderUpstreams } from "../src/pages/dns";

test("entries split into address, port and name", () => {
  assert.deepEqual(parseUpstream("1.1.1.1"), { ip: "1.1.1.1", port: "", name: "" });
  assert.deepEqual(parseUpstream("1.1.1.1:853#cloudflare-dns.com"), { ip: "1.1.1.1", port: "853", name: "cloudflare-dns.com" });
  assert.deepEqual(parseUpstream("[2606:4700:4700::1111]:853#cloudflare-dns.com"), { ip: "2606:4700:4700::1111", port: "853", name: "cloudflare-dns.com" });
  assert.deepEqual(parseUpstream("[2606:4700:4700::1111]#cloudflare-dns.com"), { ip: "2606:4700:4700::1111", port: "", name: "cloudflare-dns.com" });
  assert.deepEqual(parseUpstream("2620:fe::fe"), { ip: "2620:fe::fe", port: "", name: "" });
});

test("joined back: brackets only where a port needs them; spaces trimmed", () => {
  assert.equal(joinUpstream({ ip: " 2620:fe::fe ", port: "", name: "dns.quad9.net" }), "2620:fe::fe#dns.quad9.net");
  assert.equal(joinUpstream({ ip: "[2620:fe::fe]", port: "853", name: "" }), "[2620:fe::fe]:853");
  assert.equal(joinUpstream({ ip: "9.9.9.9", port: " 5353", name: "" }), "9.9.9.9:5353");
});

test("a saved list reads back exactly, also bracketed IPv6 without a port", () => {
  const list = ["1.1.1.1#cloudflare-dns.com", "[2606:4700:4700::1111]#cloudflare-dns.com", "8.8.8.8:53"];
  renderUpstreams(list);
  assert.deepEqual(readUpstreams(), list);
});

test("a provider replaces the list; an empty new row is left out", () => {
  renderUpstreams(["8.8.8.8"]);
  document.getElementById("addup").click();
  assert.deepEqual(readUpstreams(), ["8.8.8.8"]);
  const sel = document.getElementById("dnspreset") as HTMLSelectElement;
  sel.value = "Quad9";
  sel.dispatchEvent(new Event("change"));
  assert.deepEqual(readUpstreams(), ["9.9.9.9#dns.quad9.net", "149.112.112.112#dns.quad9.net", "2620:fe::fe#dns.quad9.net", "2620:fe::9#dns.quad9.net"]);
  assert.equal(sel.value, "");
});
