// The maker of a device by its MAC address, for one that tells no name.
import "./dom.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { guess, madeUp, maker, parse } from "../src/lib/makers";

const TEXT = "Acme\ta0b1c2 1\nLittle\t\ta0b1c21\nTiny\t\t\ta0b1c2100 5\nZero\t5\n";
const wait = () => new Promise((r) => setTimeout(r, 20));

test("the table: differences added up, short prefixes filled with zeros", () => {
  assert.deepEqual([...parse(TEXT)], [["a0b1c2", "Acme"], ["a0b1c3", "Acme"], ["a0b1c21", "Little"], ["a0b1c2100", "Tiny"], ["a0b1c2105", "Tiny"], ["000005", "Zero"]]);
});

test("the table the router has", () => {
  const t = parse(readFileSync(new URL("../../kernel/src/net/makers.txt", import.meta.url), "utf8"));
  assert.ok(t.size > 50_000, String(t.size));
  assert.ok([...t].every(([k, name]) => /^([0-9a-f]{6}|[0-9a-f]{7}|[0-9a-f]{9})$/.test(k) && name.length > 0 && name.length <= 32));
  assert.deepEqual(["000393", "00000c", "240ac4"].map((k) => t.get(k)), ["Apple", "Cisco", "Espressif"]);
});

test("asked for once, and again a minute after it failed; the longest prefix wins; made-up addresses have none", async () => {
  const g = globalThis as any, was = g.fetch, now = Date.now;
  let asked = 0, ok = false;
  g.fetch = async (path: string) => { assert.equal(path, "/api/makers"); asked++; return { ok, status: ok ? 200 : 500, headers: new Headers(), text: async () => ok ? TEXT : "no" }; };
  try {
    assert.equal(guess("da:a1:19:00:12:34"), "private address · 12:34");
    assert.ok(madeUp("02:00:00:00:00:01") && !madeUp("a0:b1:c2:00:00:01"));
    assert.equal(asked, 0, "not needed for these");
    assert.equal(guess("a0:b1:c2:f0:00:01"), undefined); await wait();
    ok = true;
    maker("a0:b1:c2:f0:00:01"); await wait();
    assert.equal(asked, 1);
    Date.now = () => now() + 61_000;
    maker("a0:b1:c2:f0:00:01"); await wait();
    assert.equal(asked, 2);
    assert.deepEqual(["A0:B1:C2:F0:00:01", "a0:b1:c2:1f:00:01", "a0:b1:c2:10:5f:01", "a0:b1:c4:00:00:01"].map(maker), ["Acme", "Little", "Tiny", undefined]);
    assert.equal(guess("a0:b1:c3:00:be:ef"), "Acme · be:ef");
    assert.equal(asked, 2);
  } finally { g.fetch = was; Date.now = now; }
});
