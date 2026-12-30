// The session (api.ts): the login screen, a session that ends in the middle of a call, and the
// live status: polling, offline, the event stream.
import "./dom.mjs";
import { asked, byId, count, fakeClock, last, login, on, settle } from "./router";
import { beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { api, authAvailable, ensureLogin, locked, poll, setAuthAvailable, setToken, startLive, subscribe, token, unlock, wantLeases } from "../src/api";

const basic = (a: string) => Buffer.from(a.replace("Basic ", ""), "base64").toString("utf8");
let session = "t1";
const guarded = (json: () => unknown) => (a) =>
  a.headers.Authorization === `Bearer ${session}` ? { json: json() } : { status: 401, json: { ok: false, error: "login" } };
beforeEach(() => {
  asked.length = 0;
  on("POST /api/login", (a) => {
    if (basic(a.headers.Authorization) !== "admin:heslo-ž") return { status: 401, json: { ok: false } };
    return { json: { ok: true, token: session } };
  });
  on("GET /api/x", guarded(() => ({ x: 1 })));
  unlock();
  setToken(null);
});

test("without a password there is nothing to log in to", async () => {
  setAuthAvailable(false);
  assert.equal(await ensureLogin(), false);
  assert.equal(locked(), false);
});

test("a call without a session waits for the login and is sent again with it", async () => {
  let got;
  const call = api("GET", "/api/x").then((v) => { got = v; });
  await settle();
  assert.equal(locked(), true);
  assert.equal(authAvailable, true);
  assert.equal(got, undefined, "the call waits");
  await login("wrong");
  assert.equal(byId("loginmsg").textContent, "Wrong password.");
  assert.equal(locked(), true);
  await login("heslo-ž");
  await call;
  assert.equal(locked(), false);
  assert.equal(got.j.x, 1);
  assert.equal(count("/api/x"), 2);
  assert.equal(localStorage.getItem("leatos-token"), "t1");
  // The password goes with the login only.
  assert.ok(!last("/api/x").headers.Authorization.startsWith("Basic"));
  assert.equal(await ensureLogin(), true);
});

test("a session that ended: the page says so, and the change is sent once logged in", async () => {
  setToken("old");
  on("POST /api/x", guarded(() => ({ ok: true })));
  const call = api("POST", "/api/x", { body: "{\"a\":1}", type: "application/json" });
  await settle();
  assert.equal(byId("loginmsg").textContent, "Session ended: log in again.");
  assert.equal(token, null);
  assert.equal(localStorage.getItem("leatos-token"), null);
  await login("heslo-ž");
  assert.equal((await call).j.ok, true);
  assert.equal(last("/api/x").body, "{\"a\":1}");
  assert.equal(last("/api/x").headers["Content-Type"], "application/json");
});

test("two calls when the session ends: both go on after one login", async () => {
  setToken("old");
  const calls = [api("GET", "/api/x"), api("GET", "/api/x")];
  await settle();
  await login("heslo-ž");
  assert.deepEqual((await Promise.all(calls)).map((c) => c.j.x), [1, 1]);
});

// The second 401 finds the token gone already: no reason of its own to give.
test("two calls when the session ends: the reason stays", async () => {
  setToken("old");
  const calls = [api("GET", "/api/x"), api("GET", "/api/x")];
  await settle();
  const why = byId("loginmsg").textContent;
  await login("heslo-ž");
  await Promise.all(calls);
  assert.equal(why, "Session ended: log in again.");
});

test("login refused for other reasons", async () => {
  for (const [answer, text] of [
    [{ status: 429, json: {} }, /Too fast/],
    [{ status: 503, json: { error: "busy" } }, /^busy$/],
    [{ status: 500, text: "<html>" }, /Refused \(500\)/],
  ] as const) {
    on("POST /api/login", () => answer);
    await login("heslo-ž");
    assert.match(byId("loginmsg").textContent, text);
  }
  on("POST /api/login", () => { throw new TypeError("network"); });
  await login("heslo-ž");
  assert.match(byId("loginmsg").textContent, /Request failed/);
  assert.equal(token, null);
});

test("log out: the router forgets the session, also if it does not answer", async () => {
  setToken("t1");
  on("POST /api/logout", (a) => { assert.equal(a.headers.Authorization, "Bearer t1"); throw new TypeError("network"); });
  await byId("loginbtn").onclick();
  assert.equal(count("/api/logout"), 1);
  assert.equal(token, null);
  assert.equal(locked(), true);
  assert.equal(byId("loginmsg").textContent, "Logged out.");
});

test("an answer that is not JSON is an error, not a crash; raw gives the text", async () => {
  setToken("t1");
  on("GET /api/x", () => ({ status: 502, text: "<html>" }));
  assert.deepEqual((await api("GET", "/api/x")).j, { ok: false, error: "HTTP 502" });
  on("GET /api/x", () => ({ text: "a = 1\n" }));
  assert.equal((await api("GET", "/api/x", { raw: true })).j, "a = 1\n");
});

// ---- Live status
const status = (uptime: number, extra = {}) => ({ uptime_s: uptime, dhcp_leases: null, ...extra });
const seen: number[] = [], offline: boolean[] = [];
subscribe("status", (s) => seen.push(s.uptime_s));
subscribe("offline", (v) => offline.push(v));

test("offline after two failed polls in a row, not after one", async () => {
  const clock = fakeClock();
  try {
    setToken("t1"); seen.length = offline.length = 0;
    on("GET /api/status", () => { throw new TypeError("network"); });
    await poll();
    assert.deepEqual(offline, []);
    await clock.tick(700); // retried soon
    assert.equal(count("/api/status"), 2);
    assert.deepEqual(offline, [true]);
    on("GET /api/status", () => ({ json: status(5) }));
    await poll();
    assert.deepEqual([offline, seen], [[true, false], [5]]);
    // Refused by the router: a failure too.
    on("GET /api/status", () => ({ status: 503, json: {} }));
    await poll(); await clock.tick(700);
    assert.deepEqual(offline, [true, false, true]);
  } finally { clock.restore(); }
});

test("polls never overlap: calls during one run a single one after it", async () => {
  setToken("t1"); seen.length = 0;
  let open = 0, most = 0, up = 10;
  on("GET /api/status", async () => {
    most = Math.max(most, ++open);
    await new Promise((r) => setImmediate(r));
    open--;
    return { json: status(++up) };
  });
  await Promise.all([poll(), poll(), poll()]);
  assert.equal(most, 1);
  assert.deepEqual(seen, [11, 12]);
});

test("nothing is polled behind the login screen", async () => {
  const p = api("GET", "/api/x");
  await settle();
  await poll();
  assert.equal(count("/api/status"), 0);
  await login("heslo-ž");
  await p;
});

test("the stream: whole status, patches, lines cut anywhere; polling when it ends", async () => {
  const clock = fakeClock();
  try {
    setToken("t1"); seen.length = 0;
    const got: any[] = [];
    const off = subscribe("status", (s) => got.push(s));
    let ctl: ReadableStreamDefaultController;
    const stream = () => ({ body: new ReadableStream({ start(c) { ctl = c; } }) });
    const send = async (s: string | Uint8Array) => { ctl.enqueue(typeof s === "string" ? new TextEncoder().encode(s) : s); await settle(); };
    on("GET /api/events", stream);
    on("GET /api/status", () => ({ json: status(40) }));
    startLive();
    await settle();
    assert.equal(last("/api/events").path, "/api/events?leases=0");
    assert.equal(last("/api/events").headers.Authorization, "Bearer t1");
    await send(JSON.stringify({ full: status(30, { build: "žluť", wan: { up: true, n: 1 } }) }) + "\n");
    await send("{\"patch\":{\"uptime_s\":31,");
    assert.deepEqual(seen, [30], "half a line waits");
    await send("\"wan\":{\"n\":2}}}\n{\"patch\":{\"uptime_s\":32}}\n");
    assert.deepEqual(seen, [30, 31, 32]);
    assert.deepEqual(got.at(-1).wan, { up: true, n: 2 });
    // A character cut in half.
    const b = new TextEncoder().encode("{\"patch\":{\"build\":\"ž\"}}\n"), cut = b.indexOf(0xc5) + 1;
    await send(b.slice(0, cut)); await send(b.slice(cut));
    assert.equal(got.at(-1).build, "ž");
    assert.equal(count("/api/status"), 0, "no polling while it runs");
    // The Clients page wants the leases: a new stream with them.
    wantLeases(true);
    await settle();
    assert.equal(last("/api/events").path, "/api/events");
    assert.equal(count("/api/status"), 0);
    // A patch with nothing to put it on: a new stream, not a wrong status.
    const n = count("/api/events"), before = seen.length;
    await send("{\"patch\":{\"uptime_s\":33}}\n");
    assert.equal(seen.length, before);
    assert.equal(count("/api/events"), n + 1);
    // The router went away: polled at once and every 2 s; the stream tried again after 2, 4 s.
    on("GET /api/events", () => { throw new TypeError("network"); });
    await send(JSON.stringify({ full: status(34) }) + "\n");
    const tries = count("/api/events");
    ctl.close(); await settle();
    assert.equal(count("/api/status"), 1);
    await clock.tick(2000);
    assert.equal(count("/api/events"), tries + 1);
    await clock.tick(2000);
    assert.equal(count("/api/events"), tries + 1, "waits longer each time");
    await clock.tick(2000);
    assert.equal(count("/api/events"), tries + 2);
    // Back: polling stops.
    on("GET /api/events", stream);
    await clock.tick(8000);
    await send(JSON.stringify({ full: status(50) }) + "\n");
    const polls = count("/api/status");
    await clock.tick(6000);
    assert.equal(count("/api/status"), polls);
    off();
  } finally { clock.restore(); }
});

test("a hidden page asks for nothing; shown again it opens the stream", async () => {
  const clock = fakeClock();
  try {
    const show = async (hidden: boolean) => {
      Object.defineProperty(document, "hidden", { configurable: true, value: hidden });
      document.dispatchEvent(new Event("visibilitychange")); await settle();
    };
    await show(true);
    asked.length = 0;
    await poll();
    await clock.tick(60000);
    assert.equal(asked.length, 0);
    setToken("t1");
    on("GET /api/events", () => ({ body: new ReadableStream({ start() {} }) }));
    await show(false);
    assert.deepEqual(asked.map((a) => a.path), ["/api/events"]);
    await show(true);
  } finally { clock.restore(); }
});

// ---- Found by a review, 2026-12-30
test("a part of the page that fails does not stop the polling", async () => {
  setToken("t1"); seen.length = 0;
  const said: unknown[] = [], was = (globalThis as any).reportError;
  (globalThis as any).reportError = (e: unknown) => { said.push(e); };
  let bad = true;
  const off = subscribe("status", () => { if (bad) throw new Error("card"); });
  const show = async (hidden: boolean) => {
    Object.defineProperty(document, "hidden", { configurable: true, value: hidden });
    document.dispatchEvent(new Event("visibilitychange")); await settle();
  };
  const clock = fakeClock();
  try {
    on("GET /api/events", () => ({ status: 503, json: {} }));
    on("GET /api/status", () => ({ json: status(70) }));
    await show(false);
    await poll().catch(() => {});
    bad = false;
    const n = count("/api/status");
    await poll().catch(() => {});
    assert.equal(count("/api/status"), n + 1, "polls again");
    assert.ok(said.length > 0, "and the error is told");
  } finally { off(); await show(true); clock.restore(); (globalThis as any).reportError = was; }
});

test("a router that goes silent: the stream is given up, then the page says offline", async () => {
  const clock = fakeClock();
  const show = async (hidden: boolean) => {
    Object.defineProperty(document, "hidden", { configurable: true, value: hidden });
    document.dispatchEvent(new Event("visibilitychange")); await settle();
  };
  try {
    setToken("t1"); offline.length = 0;
    let ctl: ReadableStreamDefaultController;
    on("GET /api/events", () => ({ body: new ReadableStream({ start(c) { ctl = c; } }) }));
    on("GET /api/status", () => new Promise(() => {})); // no answer either
    await show(false);
    const line = async (n: number) => { ctl.enqueue(new TextEncoder().encode(JSON.stringify({ full: status(n) }) + "\n")); await settle(); };
    await line(80);
    // A line now and then is enough.
    for (let i = 0; i < 4; i++) { await clock.tick(6000); await line(81 + i); }
    assert.equal(count("/api/events"), 1);
    assert.equal(count("/api/status"), 0);
    offline.length = 0;
    // Now nothing, and the connection stays open.
    on("GET /api/events", () => new Promise(() => {}));
    await clock.tick(30000);
    assert.ok(count("/api/status") >= 1, "polled instead");
    assert.ok(offline.includes(true), "offline said");
  } finally { await show(true); clock.restore(); }
});
