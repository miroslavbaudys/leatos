// The DNS lists (Preact): block lists and local names read back; live state and hits.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readBlocklists, readHosts, renderBlocklists, renderHosts } from "../src/pages/dns";
import { status } from "../src/status";

const rows = (id) => [...document.getElementById(id).querySelectorAll("tr")].slice(1);
const field = (tr, key) => tr.querySelector(`[data-key="${key}"]`);
const type = (e, v) => { e.value = v; e.dispatchEvent(new Event("input", { bubbles: true })); };
const tick = () => new Promise((r) => setTimeout(r, 0));

test("block lists: read back; paths by index; no lists says so", () => {
  const ls = [{ url: "https://a.example/hosts" }, { url: "https://b.example/list", networks: ["lan"] }];
  renderBlocklists(ls);
  assert.deepEqual(readBlocklists(), ls);
  assert.equal(field(rows("blocklists")[1], "url").dataset.path, "dns.blocklist[1].url");
  [...rows("blocklists")[0].querySelectorAll("button")].find((b) => b.textContent === "Remove").click();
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
