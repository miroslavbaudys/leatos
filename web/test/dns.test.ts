// The DNS lists (Preact): block lists and local names read back; live state and hits.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readBlocklists, readHosts, renderBlocklists, renderHosts } from "../src/pages/dns";
import { status } from "../src/status";

import { button, field, form, rows, tick, type } from "./rows";

test("block lists: read back; paths by index; no lists says so", () => {
  const ls = [{ url: "https://a.example/hosts" }, { url: "https://b.example/list", networks: ["lan"] }];
  renderBlocklists(ls);
  assert.deepEqual(readBlocklists(), ls);
  assert.equal(field(rows("blocklists")[1], "url").dataset.path, "dns.blocklist[1].url");
  button(form(rows("blocklists")[0]), "Remove list").click();
  assert.equal(field(rows("blocklists")[0], "url").dataset.path, "dns.blocklist[0].url");
  renderBlocklists([]);
  assert.equal(rows("blocklists")[0].textContent, "No lists.");
  assert.deepEqual(readBlocklists(), []);
});

test("a list's state follows /api/status by URL; an edited URL is not saved", async () => {
  renderBlocklists([{ url: "https://a.example/hosts" }]);
  status.value = { dns: { block: { sources: [{ name: "dns.block" }, { name: "https://a.example/hosts", state: "loaded", blocks: 5, bytes: 100, last_ok_secs_ago: 30, next_in_secs: null, hits: 7 }] } } } as any;
  await tick();
  const state = () => rows("blocklists")[0].children[2].textContent;
  assert.match(state(), /^loaded/);
  assert.match(state(), /5 names, 100 B · loaded 30 s ago · 7 hits/);
  type(field(rows("blocklists")[0], "url"), "https://other.example/");
  assert.equal(state(), "not saved");
  status.value = null;
});

test("local names: read back, trimmed; hits by name and address", async () => {
  renderHosts([{ name: "nas", ip: "10.0.0.5" }, { name: "files.example.com", ip: "10.0.0.6", networks: ["lan"] }]);
  type(field(rows("dnshosts")[0], "name"), " NAS ");
  assert.deepEqual(readHosts(), [{ name: "NAS", ip: "10.0.0.5" }, { name: "files.example.com", ip: "10.0.0.6", networks: ["lan"] }]);
  status.value = { dns: { hosts: [{ name: "nas", ip: "10.0.0.5", hits: 3 }] } } as any;
  await tick();
  assert.deepEqual(rows("dnshosts").map((tr) => tr.querySelector("td.num").textContent), ["3", "–"]);
  status.value = null;
});

test("a refused local name opens by its index", async () => {
  const { openDnsIssues } = await import("../src/pages/dns");
  renderHosts([{ name: "a", ip: "10.0.0.1" }, { name: "b", ip: "bad" }]);
  openDnsIssues(["dns.host[1].ip"]);
  assert.deepEqual(rows("dnshosts").map((tr) => tr.classList.contains("open")), [false, true]);
  assert.equal(field(rows("dnshosts")[1], "ip").dataset.path, "dns.host[1].ip");
});

test("upstream servers: how each is used, with its TLS connection (IPv4, IPv6, with a port)", async () => {
  const { renderDnsStatus } = await import("../src/pages/dns");
  const box = document.getElementById("dnsst") ?? document.body.appendChild(Object.assign(document.createElement("div"), { id: "dnsst" }));
  const srv = (ip: string, o = {}) => ({ ip, preferred: false, down_ms: null, rtt_ms: 12, asked: 5, answered: 4, failures: 0, ...o });
  const dot = (server: string, connects: number) => ({ server, port: 853, state: "open", tls: "TLSv1_3", queries: 1, answers: 1, dropped: 0, connects, failures: 0, error: null });
  renderDnsStatus({ dns: {
    source: "config", upstreams: [], hedged: 1, failovers: 2, copies: 3, switches: 4,
    servers: [srv("1.1.1.1", { down_ms: 1500, rtt_ms: null }), srv("2606:4700:4700::1111", { preferred: true }), srv("9.9.9.9")],
    tls: [dot("1.1.1.1#a.example", 11), dot("[2606:4700:4700::1111]:853#a.example", 22), dot("9.9.9.9:8853#b.example", 33)],
  } } as any);
  const trs = [...box.querySelectorAll("table tr")].filter((tr: any) => tr.querySelector("td.mono"));
  assert.deepEqual(trs.map((tr: any) => tr.querySelector(".pill").textContent), ["down", "preferred", "standby"]);
  assert.deepEqual(trs.map((tr: any) => tr.querySelectorAll("td")[2].textContent), ["–", "12 ms", "12 ms"]);
  assert.deepEqual(trs.map((tr: any) => tr.querySelectorAll("td")[7].textContent), ["11", "22", "33"]);
});
