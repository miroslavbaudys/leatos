// The config working copy (config.tsx) from GET /api/config.json to POST /api/config: a save
// sends what was loaded with only the edits changed; what the router refuses is shown at its
// field; what it answers is told.
import "./dom.mjs";
import { asked, byId, count, enter, fakeClock, last, login, on, page, settle } from "./router";
import { after, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fullStatus } from "./status-full";
import { changes, diff, loadConfig } from "../src/config";
import { locked, poll, setToken, token, unlock } from "../src/api";
import { route } from "../src/nav";
import "../src/status";

// Every section and nearly every field, as the router's own code wrote it.
const FULL = JSON.parse(readFileSync(new URL("../test/config-full.json", import.meta.url), "utf8"));
let stored: any;

const pmsg = () => byId("pmsg").textContent;
const paths = () => changes().map((c) => c.path);
const save = async () => { byId("save").onclick(); await settle(); };
const sent = () => JSON.parse(last("/api/config").body);
const field = (path: string): any => document.querySelector(`form.cfg [data-path="${path}"]`);
const accept = (more = {}) => on("POST /api/config", (a) => {
  // As the router: the secrets stay with it.
  if (a.headers["Content-Type"] === "application/json") {
    stored = JSON.parse(a.body);
    delete stored.wan?.pppoe?.password; delete stored.mgmt?.password;
  }
  return { json: { ok: true, detail: "saved as seq 5", ...more } };
});
const refuse = (issues: { path: string; msg: string }[], error = "invalid") =>
  on("POST /api/config", () => ({ status: 422, json: { ok: false, error, issues } }));
/** The router's state, as the next status tells it. */
let up = 100;
const live = async (more = {}) => { on("GET /api/status", () => ({ json: fullStatus(++up, more) })); await poll(); };

const clock = fakeClock();
after(() => clock.restore());
beforeEach(async () => {
  await clock.tick(10000); // the notes and retries of the test before
  stored = structuredClone(FULL);
  on("GET /api/config.json", () => ({ json: stored }));
  accept();
  unlock(); setToken("t1");
  await loadConfig();
  await live();
  byId("reviewdlg").close();
  asked.length = 0;
});

test("a loaded config has no changes, and nothing can be saved", async () => {
  assert.deepEqual(changes(), []);
  assert.equal(byId("save").disabled, true);
  assert.equal(byId("pending").hidden, true);
  await save();
  assert.equal(count("/api/config"), 0);
});

test("a save sends the config as loaded with only the edits changed", async () => {
  enter("shaping.up_kbit", "20000");
  enter("shaping.ack_filter", false);
  enter("wan.vlan", ""); // optional: left out
  byId("ntp").value = " a.example , ,b.example"; enter("time.ntp_servers", byId("ntp").value);
  assert.deepEqual(paths().sort(), ["shaping.ack_filter", "shaping.up_kbit", "time.ntp_servers", "wan.vlan"]);
  assert.equal(byId("pcount").textContent, "4 unsaved changes");
  assert.equal(byId("save").disabled, false);
  assert.ok(field("shaping.up_kbit").classList.contains("changed"));
  assert.ok(!field("shaping.down_kbit").classList.contains("changed"));
  const marked = [...document.querySelectorAll("nav a .mark")].map((m) => m.parentElement!.getAttribute("href"));
  assert.deepEqual(marked.sort(), ["#/shaping", "#/system", "#/wan"]);
  await save();
  const want = structuredClone(FULL);
  want.shaping.up_kbit = 20000; want.shaping.ack_filter = false; delete want.wan.vlan;
  want.time.ntp_servers = ["a.example", "b.example"];
  assert.deepEqual(sent(), want);
  assert.equal(last("/api/config").headers.Authorization, "Bearer t1");
  // Saved: the page holds the new config, and the note goes away by itself.
  assert.equal(pmsg(), "Saved as seq 5: in effect now.");
  assert.deepEqual(changes(), []);
  await clock.tick(6000);
  assert.equal(pmsg(), "");
  assert.equal(byId("pending").hidden, true);
});

test("an untouched config is sent back as it came (every section)", async () => {
  // The one edit, taken out again below: the rest must be what the router wrote.
  enter("shaping.overhead", "21");
  await save();
  const got = sent();
  assert.equal(got.shaping.overhead, 21);
  got.shaping.overhead = FULL.shaping.overhead;
  assert.deepEqual(got, FULL);
});

test("a new router's config, mostly defaults, gains nothing", async () => {
  stored = { version: 2, network: [{ name: "lan", ports: ["lan0"], ipv4: "192.168.1.1/24", zone: "lan", dhcp: { lease_secs: 43200 } }],
    dns: { cache_entries: 4096, rebind_protection: true, domain: "home.arpa" }, shaping: { overhead: 0, ecn_up: false, ecn_down: true, qdisc: "cake", isolation: "triple-isolate" },
    mgmt: { on_wan: false }, time: { ntp_servers: ["pool.ntp.org"] } };
  await loadConfig();
  assert.deepEqual(changes(), []);
  enter("shaping.down_kbit", "90000");
  assert.deepEqual(changes(), [{ path: "shaping.down_kbit", old: undefined, new: "90000" }]);
  // Back to empty: no change left.
  enter("shaping.down_kbit", "");
  assert.deepEqual(changes(), []);
  // A save writes some defaults out that the router leaves out: only these, with the router's
  // own values (crates/config), so nothing else changes with it.
  const want = structuredClone(stored);
  want.shaping.down_kbit = 90000;
  enter("shaping.down_kbit", "90000");
  await save();
  assert.deepEqual(Object.fromEntries(diff(want, sent()).map((c) => [c.path, c.new])), {
    "dns.strict_order": "false", "dns.stale_secs": "86400", "dns.prefetch": "true", "shaping.ack_filter": "false",
    "time.serve": "true", "ipv6.enabled": "true", "wan.mode": "dhcp", "wan.pppoe.username": "", "wan.pppoe.service": "", "wan.pppoe.ac_name": "",
  });
});

test("a value put back is no change", () => {
  enter("dns.domain", "other.example");
  assert.deepEqual(paths(), ["dns.domain"]);
  enter("dns.domain", " home.example ");
  assert.deepEqual(changes(), []);
});

test("a required number left empty reaches the router as wrong, not as 0", async () => {
  enter("shaping.overhead", "");
  await save();
  assert.equal(sent().shaping.overhead, null);
});

test("what the router refuses is marked at its field and listed; the edit stays", async () => {
  enter("shaping.up_kbit", "1"); enter("dns.domain", "x y");
  refuse([{ path: "shaping.up_kbit", msg: "must be 64 to 10000000" }, { path: "dns.domain", msg: "not a domain name" }]);
  await save();
  assert.equal(pmsg(), "Not saved (422): 2 problem(s), see Review.");
  assert.ok(byId("pmsg").className.includes("err"));
  assert.ok(field("shaping.up_kbit").classList.contains("bad") && field("dns.domain").classList.contains("bad"));
  assert.ok(!field("shaping.down_kbit").classList.contains("bad"));
  assert.equal(byId("reviewdlg").open, true);
  assert.match(byId("issues").textContent, /shaping\.up_kbit: must be 64 to 10000000.*dns\.domain: not a domain name/);
  assert.deepEqual([...byId("issues").querySelectorAll("a")].map((a: any) => a.getAttribute("href")), ["#/shaping", "#/dns"]);
  assert.deepEqual(paths(), ["dns.domain", "shaping.up_kbit"]);
  // Editing takes the error away; the next save the marks.
  enter("shaping.up_kbit", "100");
  assert.equal(pmsg(), "");
  accept();
  await save();
  assert.equal(document.querySelectorAll("form.cfg .bad").length, 0);
});

test("a problem inside a list is marked in its row", async () => {
  enter("shaping.up_kbit", "100");
  refuse([{ path: "firewall.rule.printer.dst", msg: "host bits set" }, { path: "network.guest.ipv4", msg: "overlaps" }]);
  await save();
  assert.ok([...document.querySelectorAll('[data-path="firewall.rule.printer.dst"]')].length, "the rule's form is open");
  assert.match(byId("issues").textContent, /firewall\.rule\.printer\.dst: host bits set/);
});

test("an error without fields, and no answer at all: said, and nothing is lost", async () => {
  enter("shaping.up_kbit", "100");
  refuse([], "store write failed");
  await save();
  assert.equal(pmsg(), "Not saved (422): store write failed");
  assert.equal(byId("reviewdlg").open, false);
  on("POST /api/config", () => { throw new TypeError("network"); });
  await save();
  assert.match(pmsg(), /^Request failed: .*network/);
  on("POST /api/config", () => ({ status: 502, text: "<html>" }));
  await save();
  assert.equal(pmsg(), "Not saved (502): HTTP 502");
  assert.deepEqual(paths(), ["shaping.up_kbit"]);
  assert.equal(byId("save").disabled, false);
});

test("the session ends at a save: after the login the same change is saved", async () => {
  enter("shaping.up_kbit", "100");
  let session = "t2";
  on("POST /api/login", () => ({ json: { ok: true, token: session } }));
  on("POST /api/config", (a) => a.headers.Authorization === `Bearer ${session}`
    ? (stored = JSON.parse(a.body), { json: { ok: true, detail: "saved" } }) : { status: 401, json: {} });
  await save();
  assert.equal(locked(), true);
  await login("heslo");
  assert.equal(count("/api/config"), 2);
  assert.equal(stored.shaping.up_kbit, 100);
  assert.equal(pmsg(), "Saved: in effect now.");
});

test("reboot and trial answers say what happens next", async () => {
  enter("shaping.up_kbit", "100");
  accept({ reboot: true });
  await save();
  assert.match(pmsg(), /the router is back in a few seconds/);
  accept({ reboot: true, trial: true, lan: "10.11.0.1", confirm_within_s: 120 });
  await save();
  assert.match(pmsg(), /now 10\.11\.0\.1: open http:\/\/10\.11\.0\.1\/ .*Confirm within 120 s/);
  // Not in effect yet: the forms still count the change, until the router is back.
  assert.deepEqual(paths(), ["shaping.up_kbit"]);
  up = 0;
  await live();
  await settle();
  assert.deepEqual(changes(), []);
  assert.equal(byId("save").disabled, true);
});

test("a new password: only when both fields agree, never shown, and a new login after it", async () => {
  byId("newpass").value = "heslo-123"; byId("newpass2").value = "heslo-12"; enter("mgmt.password", "heslo-123");
  assert.deepEqual(changes(), []);
  assert.equal(byId("passhint").textContent, "The two passwords differ.");
  byId("newpass2").value = "heslo-123"; enter("mgmt.password", "heslo-123");
  byId("review").onclick();
  assert.match(byId("difftab").textContent, /mgmt\.password.*\(new password\)/);
  assert.ok(!byId("difftab").textContent.includes("heslo"));
  // The router ends every session with it.
  on("GET /api/config.json", (a) => a.headers.Authorization === "Bearer t1" ? { status: 401, json: {} } : a.headers.Authorization ? { json: stored } : { status: 401, json: {} });
  on("POST /api/login", () => ({ json: { ok: true, token: "t2" } }));
  await save();
  assert.equal(sent().mgmt.password, "heslo-123");
  assert.equal(locked(), true);
  assert.equal(token, null);
  assert.equal(byId("newpass").value + byId("newpass2").value, "");
  await login("heslo-123");
  assert.deepEqual(changes(), []);
});

// The reload of the config right after it gets a 401, with no reason of its own to give.
test("a new password: the login screen says why", async () => {
  byId("newpass").value = byId("newpass2").value = "heslo-123"; enter("mgmt.password", "heslo-123");
  on("GET /api/config.json", (a) => a.headers.Authorization === "Bearer t2" ? { json: stored } : { status: 401, json: {} });
  on("POST /api/login", () => ({ json: { ok: true, token: "t2" } }));
  await save();
  const why = byId("loginmsg").textContent;
  await login("heslo-123");
  assert.equal(why, "The password changed: log in with the new one.");
});

test("the PPPoE password is sent only when typed, and not shown", async () => {
  enter("shaping.up_kbit", "100");
  await save();
  assert.ok(!("password" in sent().wan.pppoe));
  enter("wan.pppoe.password", "ppp-heslo");
  assert.deepEqual(changes().map((c) => [c.path, c.new]), [["wan.pppoe.password", "(new password)"]]);
  await save();
  assert.equal(sent().wan.pppoe.password, "ppp-heslo");
  assert.equal(field("wan.pppoe.password").value, "", "gone from the page once saved");
});

test("saving is off, and says why, while the router cannot take it", async () => {
  enter("shaping.up_kbit", "100");
  const base = fullStatus();
  for (const [s, why] of [
    [{ store: false }, /no store/],
    [{ trial: { seq: 4, remaining_s: 60 } }, /the trial first/],
    [{ image: { source: "slot B", trial: { seq: 4, remaining_s: 60 } } }, /trial kernel/],
    [{ mgmt: { ...base.mgmt, auth: false } }, /read-only/],
  ] as [object, RegExp][]) {
    await live(s);
    assert.match(byId("save").title, why);
    assert.equal(byId("save").disabled, true);
    assert.equal(byId("rsave").disabled, true);
  }
  await live();
  assert.equal(byId("save").disabled, false);
});

test("discard asks first; cancelled, the edits stay", async () => {
  enter("shaping.up_kbit", "100");
  let done = byId("discard").onclick();
  byId("askcancel").onclick(); await done; await settle();
  assert.deepEqual(paths(), ["shaping.up_kbit"]);
  done = byId("discard").onclick();
  byId("askok").onclick(); await done; await settle();
  assert.deepEqual(changes(), []);
  assert.equal(field("shaping.up_kbit").value, "18000");
});

test("a config that does not load is said, and cannot be saved over the router's", async () => {
  on("GET /api/config.json", () => ({ status: 500, json: {} }));
  await loadConfig();
  assert.match(pmsg(), /Could not load the configuration: .*HTTP 500/);
  await save();
  assert.equal(count("/api/config"), 0);
});

test("the values in effect go into the forms as changes to save", async () => {
  const eff = structuredClone(FULL);
  eff.wan.vlan = 7; eff.shaping.qdisc = "codel";
  on("GET /api/config/effective.json", () => ({ json: eff }));
  await byId("effective").onclick();
  assert.deepEqual(paths().sort(), ["shaping.qdisc", "wan.vlan"]);
  await save();
  assert.deepEqual(sent(), eff);
});

test("importing a file sends it as it is, once confirmed", async () => {
  const toml = "version = 2\n[wan]\nvlan = 5\n", input = byId("import");
  Object.defineProperty(input, "files", { configurable: true, value: [{ name: "a.toml", text: async () => toml }] });
  let done = input.onchange(); await settle();
  byId("askcancel").onclick(); await done;
  assert.equal(count("/api/config"), 0);
  accept({ new_wireguard_key: "PUB=" });
  done = input.onchange(); await settle();
  byId("askok").onclick(); await done;
  assert.equal(last("/api/config").body, toml);
  assert.equal(last("/api/config").headers["Content-Type"], "application/toml");
  assert.match(byId("bkmsg").textContent, /a\.toml imported\..*new public key: PUB=/);
});

// ---- Boot arguments and the live status at the forms
test("a field a boot argument sets says so, once, while it does", async () => {
  // The paths the router names (crates/config bootargs.rs `overrides`).
  const every = ["wan.vlan", "wan.vlan_pcp", "wan.pppoe.username", "wan.pppoe.password", "wan.pppoe.service", "wan.pppoe.ac_name",
    "wan.pppoe.mtu", "wan.pppoe.lcp_echo_interval", "wan.static.ipv4", "wan.static.gateway", "wan.static.dns", "shaping.up_kbit",
    "shaping.down_kbit", "shaping.overhead", "shaping.ecn_up", "shaping.ecn_down", "shaping.qdisc", "shaping.isolation",
    "shaping.queue_ms", "shaping.ack_filter", "time.ntp_servers", "time.serve", "dns.tls", "dns.prefetch", "dns.stale_secs",
    "dns.strict_order", "ipv6.enabled", "system.cpu_mhz", "mgmt.on_wan", "network.lan.ipv4"];
  const overrides = Object.fromEntries(every.map((p) => [p, `arg-${p}=1`]));
  await live({ overrides }); await live({ overrides });
  const missing = every.filter((p) => ![...document.querySelectorAll("form.cfg .ovr")].some((e) => e.textContent!.includes(`arg-${p}=1`)));
  assert.deepEqual(missing, []);
  assert.equal(document.querySelectorAll("form.cfg .ovr").length, every.length);
  assert.equal(byId("effective").hidden, false);
  await live();
  assert.equal(document.querySelectorAll("form.cfg .ovr").length, 0);
  assert.equal(byId("effective").hidden, true);
});

// Neither has a <label> around a field with that path: the mode is buttons, the servers a table.
test("the WAN's type and the DNS servers from a boot argument say so too", async () => {
  await live({ overrides: { "wan.mode": "wan_mode=pppoe", "dns.upstreams": "dns=9.9.9.9" } });
  const notes = [...document.querySelectorAll("form.cfg .ovr")].map((e) => e.textContent).join();
  assert.match(notes, /wan_mode=pppoe/);
  assert.match(notes, /dns=9\.9\.9\.9/);
  await live();
  assert.equal(document.querySelectorAll("form.cfg .ovr").length, 0);
});

test("a restarted router: the forms are loaded again, but unsaved edits stay", async () => {
  enter("shaping.up_kbit", "100");
  up = 0;
  await live(); await settle();
  assert.equal(count("/api/config.json"), 0);
  assert.deepEqual(paths(), ["shaping.up_kbit"]);
  enter("shaping.up_kbit", "18000");
  stored.dns.domain = "elsewhere.example"; // the rollback of a trial, say
  up = 200;
  await live();
  up = 0;
  await live(); await settle();
  assert.equal(field("dns.domain").value, "elsewhere.example");
});

test("a new page from the router: reloaded, unless that would lose edits", async () => {
  enter("shaping.up_kbit", "100");
  await live({ page: "p2", build: "def5678" });
  assert.equal(page.reloads, 0);
  assert.equal(byId("newpage").hidden, false);
  assert.equal(byId("newbuild").textContent, "def5678");
  enter("shaping.up_kbit", "18000");
  await live({ page: "p2", build: "def5678" });
  assert.equal(page.reloads, 1);
});

// Seen 2026-12-25: a second tab, open since before two saves, undid both with its own.
test("a config saved in another tab: loaded by itself, and never undone from here", async () => {
  let rev = "r1";
  on("GET /api/config.json", () => ({ json: stored, headers: { "X-Config-Rev": rev } }));
  await loadConfig();
  await live({ config_rev: rev });
  assert.equal(count("/api/config.json"), 1);
  // Saved elsewhere, nothing edited here: the forms follow.
  stored.dns.domain = "elsewhere.example"; rev = "r2";
  await live({ config_rev: rev }); await settle();
  assert.equal(field("dns.domain").value, "elsewhere.example");
  // Edited here: the edit stays, and is said once not to be saveable.
  enter("shaping.up_kbit", "100");
  stored.dns.domain = "again.example"; rev = "r3";
  await live({ config_rev: rev }); await settle();
  assert.match(pmsg(), /changed elsewhere/);
  assert.equal(field("dns.domain").value, "elsewhere.example");
  assert.deepEqual(paths(), ["shaping.up_kbit"]);
  // Saved all the same: it names the config it was made from, and the router refuses.
  on("POST /api/config", (a) => a.headers["X-Config-Rev"] === rev ? { json: { ok: true, detail: "saved" } }
    : { status: 409, json: { ok: false, error: "the configuration was changed elsewhere since this page loaded it" } });
  await save();
  assert.equal(last("/api/config").headers["X-Config-Rev"], "r2");
  assert.match(pmsg(), /^Not saved\. .*press Discard/);
  assert.equal(stored.dns.domain, "again.example");
  // Discard, and once more.
  const done = byId("discard").onclick(); byId("askok").onclick(); await done; await settle();
  enter("shaping.up_kbit", "100");
  await save();
  assert.equal(last("/api/config").headers["X-Config-Rev"], "r3");
  assert.equal(sent().dns.domain, "again.example");
  assert.match(pmsg(), /^Saved/);
});

test("the pages that name clients ask for the lease list, the others do not", async () => {
  const asks = async (hash: string) => { location.hash = hash; route(); await live(); return !last("/api/status").path.includes("leases=0"); };
  assert.deepEqual([await asks("#/dns"), await asks("#/unifi"), await asks("#/unifi/device/02:00:00:00:00:01"), await asks("#/clients"), await asks("")], [false, true, true, true, false]);
});

test("unifi.firmware_check is only in the config when off: a kernel from before it refuses it", async () => {
  stored.unifi = { enabled: true };
  await loadConfig();
  assert.equal(field("unifi.firmware_check").checked, true); assert.deepEqual(changes(), []);
  enter("unifi.country", "CZ"); await save();
  assert.equal("firmware_check" in sent().unifi, false);
  enter("unifi.firmware_check", false); assert.deepEqual(paths(), ["unifi.firmware_check"]); await save();
  assert.equal(sent().unifi.firmware_check, false);
  // On again: left out again, also without [unifi].
  enter("unifi.firmware_check", true); await save(); assert.equal("firmware_check" in sent().unifi, false);
  enter("unifi.enabled", false); enter("unifi.country", ""); await save(); assert.equal(sent().unifi, undefined);
});

// ---- Found by a review, 2026-12-30
test("discard takes a typed password away too: the next save does not change it", async () => {
  byId("newpass").value = byId("newpass2").value = "heslo-123"; enter("mgmt.password", "heslo-123");
  assert.deepEqual(paths(), ["mgmt.password"]);
  const done = byId("discard").onclick(); byId("askok").onclick(); await done; await settle();
  assert.equal(byId("newpass").value + byId("newpass2").value, "");
  enter("shaping.up_kbit", "100");
  await save();
  assert.equal("password" in sent().mgmt, false);
});

test("no secret is shown in Review: Wi-Fi, mesh, pre-shared keys", () => {
  const cur = structuredClone(FULL);
  cur.wireguard.peer[0].preshared_key = "SECRET1";
  cur.wireguard.private_key = "SECRET2";
  cur.unifi = { enabled: true, ssh_password: "SECRET3", mesh: { ssid: "m", password: "SECRET4" }, wifi: [{ ssid: "home", password: "SECRET5" }] };
  const ch = diff(FULL, cur);
  assert.equal(ch.filter((c) => /password|_key/.test(c.path)).length, 5);
  assert.ok(!JSON.stringify(ch).includes("SECRET"), JSON.stringify(ch));
});

test("the page's own save that restarted the router is not \"changed elsewhere\"", async () => {
  let rev = "r1";
  on("GET /api/config.json", () => ({ json: stored, headers: { "X-Config-Rev": rev } }));
  await loadConfig();
  await live({ config_rev: rev });
  enter("shaping.up_kbit", "100");
  accept({ reboot: true });
  await save();
  rev = "r2"; up = 0;
  await live({ config_rev: rev }); await settle();
  assert.equal(pmsg(), "");
  assert.deepEqual(changes(), []);
  await live({ config_rev: rev }); await settle();
  assert.equal(pmsg(), "");
  assert.equal(field("shaping.up_kbit").value, "100");
});

test("while a save runs, no field can be edited and no second save starts", async () => {
  enter("shaping.up_kbit", "100");
  let answer: (v: unknown) => void;
  on("POST /api/config", (a) => { stored = JSON.parse(a.body); return new Promise((r) => { answer = r; }); });
  await save();
  const forms = [...document.querySelectorAll("form.cfg")];
  assert.ok(forms.length > 20 && forms.every((f) => f.hasAttribute("inert")));
  assert.equal(byId("save").disabled && byId("rsave").disabled, true);
  await live(); // a status in between changes nothing about it
  assert.equal(byId("save").disabled, true);
  await save();
  assert.equal(count("/api/config"), 1);
  answer!({ json: { ok: true, detail: "saved" } });
  await settle();
  assert.ok(!forms.some((f) => f.hasAttribute("inert")));
  assert.equal(pmsg(), "Saved: in effect now.");
  // A refused one gives the fields back too.
  enter("shaping.up_kbit", "101");
  refuse([], "no");
  await save();
  assert.ok(!forms.some((f) => f.hasAttribute("inert")));
  assert.equal(byId("save").disabled, false);
});

test("an edit made while the page follows a config saved elsewhere stays", async () => {
  let rev = "r1", answer: (v: unknown) => void;
  on("GET /api/config.json", () => ({ json: stored, headers: { "X-Config-Rev": rev } }));
  await loadConfig();
  rev = "r2"; stored.dns.domain = "elsewhere.example";
  on("GET /api/config.json", () => new Promise((r) => { answer = r; }));
  await live({ config_rev: rev });
  enter("shaping.up_kbit", "100");
  answer!({ json: stored, headers: { "X-Config-Rev": rev } });
  await settle();
  assert.deepEqual(paths(), ["shaping.up_kbit"]);
  await live({ config_rev: rev });
  assert.match(pmsg(), /changed elsewhere/);
});

test("WireGuard peers are named, not counted: removing one changes no other", async () => {
  const peer = (name: string, n: number) => ({ name, public_key: `K${n}`, allowed_ips: [`10.99.0.${n}`] });
  const cur = structuredClone(FULL);
  cur.wireguard.peer = [peer("b", 3)];
  const base = structuredClone(FULL);
  base.wireguard.peer = [peer("a", 2), peer("b", 3)];
  const ch = diff(base, cur).map((c) => c.path);
  assert.deepEqual(ch.sort(), ["wireguard.peer.a.allowed_ips", "wireguard.peer.a.public_key"]);
  // Refused: its form opens, the field marked.
  enter("shaping.up_kbit", "100");
  refuse([{ path: "wireguard.peer.phone.public_key", msg: "not a key" }]);
  await save();
  const e = document.querySelector('[data-path="wireguard.peer.phone.public_key"]');
  assert.ok(e, "the peer's form is open");
});
