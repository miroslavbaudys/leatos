const $ = (id) => document.getElementById(id);
// The menu sticks below the top bar, whose height depends on fonts and on
// how its status line wraps: --toph follows the bar's real height.
new ResizeObserver(([e]) => document.documentElement.style.setProperty("--toph",
  e.target.getBoundingClientRect().height + "px")).observe(document.querySelector(".top"));
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const n = (x) => Number(x).toLocaleString();
const rows = (pairs) => pairs.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`).join("");
const dur = (s) => { const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return (d ? d + "d " : "") + h + "h " + m + "m " + (s % 60) + "s"; };
const bits = (bps) => bps >= 1e9 ? (bps / 1e9).toFixed(2) + " Gbit/s" : bps >= 1e6 ? (bps / 1e6).toFixed(1) + " Mbit/s" : bps >= 1e3 ? (bps / 1e3).toFixed(0) + " kbit/s" : Math.round(bps) + " bit/s";
const bytes = (b) => b >= 1 << 30 ? (b / (1 << 30)).toFixed(2) + " GiB" : b >= 1 << 20 ? (b / (1 << 20)).toFixed(1) + " MiB" : b >= 1024 ? (b / 1024).toFixed(0) + " KiB" : b + " B";
const store = { get(k) { try { return localStorage.getItem(k); } catch { return null; } },
                set(k, v) { try { v === null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch {} } };

// ================= Pages (hash routing) =================
const PAGES = [...document.querySelectorAll(".page")].map((p) => p.dataset.page);
let page = "";
function route() {
  const h = location.hash.replace(/^#\/?/, "").split(/[/?]/)[0];
  page = PAGES.includes(h) ? h : "";
  for (const p of document.querySelectorAll(".page")) p.hidden = p.dataset.page !== page;
  for (const a of document.querySelectorAll("nav a")) {
    const target = a.getAttribute("href").replace(/^#\/?/, "");
    if (target === page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  const sec = document.querySelector(`.page[data-page="${page}"]`);
  document.title = (page ? sec.dataset.title + " · " : "") + "leatos";
  if (page === "") { cpuCores.forEach((_, c) => drawCpu(c)); drawRate(); drawLine("temp"); drawLine("mem"); }
  if (page === "logs") loadLog();
}
window.addEventListener("hashchange", route);
// Config path → the page that edits it (validation issues link there).
const pageOf = (path) => path === "dns.domain" || path.startsWith(`network.${lanName}.`) ? "lan"
  : ({ wan: "wan", network: "networks", zone: "firewall", firewall: "firewall", mdns: "firewall", dns: "dns", shaping: "shaping", time: "system", mgmt: "system", wireguard: "wireguard" })[path.split(/[.[]/)[0]] ?? "";

// ================= Dialogs =================
function ask(title, text, ok = "OK", danger = false) {
  return new Promise((resolve) => {
    $("asktitle").textContent = title; $("asktext").textContent = text;
    $("askok").textContent = ok; $("askok").className = danger ? "danger" : "";
    const d = $("askdlg");
    const done = (v) => { d.close(); $("askok").onclick = $("askcancel").onclick = null; resolve(v); };
    $("askok").onclick = () => done(true); $("askcancel").onclick = () => done(false);
    d.oncancel = () => done(false);
    d.showModal();
  });
}

// ================= Login screen and session =================
// With a password, everything but the page and /api/info needs a login
// (as in LuCI): the login screen covers the page until there is a
// session. POST /api/login with the password (HTTP Basic, once) returns a
// token; every later request sends "Authorization: Bearer <token>", so
// the password is not kept. The token is kept across tabs and restarts of
// the browser (localStorage); the router forgets it after 12 h unused, at
// a logout, a reboot or a password change, and the page then asks again.
// Without a password the page is read-only and needs no login.
let token = store.get("leatos-token");
let authAvailable = false;
const b64 = (s) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
const authHeaders = () => ({ "X-Leatos-UI": "1", ...(token ? { Authorization: "Bearer " + token } : {}) });
function setToken(t) { token = t; store.set("leatos-token", t); showLogin(); }
function showLogin() {
  $("loginbtn").textContent = authAvailable ? "Log out" : "Read-only";
  $("loginbtn").disabled = !authAvailable;
  $("loginbtn").title = authAvailable ? "" : "Changes are disabled: no password yet (serial CLI: config set mgmt.password = \"…\", or boot with mgmt_pass=)";
}
const locked = () => document.body.classList.contains("locked");
let loginWaiters = [];
// Show the login screen; resolves once logged in. Pending changes stay.
function lock(why = "") {
  for (const d of document.querySelectorAll("dialog[open]")) d.close();
  document.body.classList.add("locked");
  $("gate").hidden = false; $("loginform").hidden = false;
  $("gatemsg").innerHTML = "Log in as <b>admin</b> with the router's password (or the boot argument <code>mgmt_pass=</code>).";
  $("loginmsg").textContent = why; $("loginpass").value = "";
  $("loginpass").focus();
  return new Promise((resolve) => loginWaiters.push(resolve));
}
function unlock() {
  document.body.classList.remove("locked"); $("gate").hidden = true;
  for (const w of loginWaiters.splice(0)) w(true);
}
$("loginform").onsubmit = async (ev) => {
  ev.preventDefault();
  const p = $("loginpass").value;
  $("loginmsg").textContent = "…";
  try {
    const r = await fetch("/api/login", { method: "POST", headers: { "X-Leatos-UI": "1", Authorization: "Basic " + b64("admin:" + p) } });
    const j = await r.json().catch(() => ({}));
    if (r.ok && j.token) { setToken(j.token); unlock(); return; }
    $("loginmsg").textContent = r.status === 401 ? "Wrong password." : r.status === 429 ? "Too fast: wait a second and try again." : (j.error ?? `Refused (${r.status})`);
  } catch (e) { $("loginmsg").textContent = "Request failed: " + e; }
};
$("loginbtn").onclick = async () => {
  try { await fetch("/api/logout", { method: "POST", headers: authHeaders() }); } catch {}
  setToken(null);
  lock("Logged out.");
};
async function ensureLogin() {
  if (!authAvailable) return false;
  return token ? true : lock();
}
// One API call with the session. A 401 (no session, expired, the router
// rebooted, the password changed) shows the login screen; once logged in
// the call is sent again.
// raw: j is the response body as text (downloads) instead of parsed JSON.
async function api(method, path, { body, type, headers = {}, raw = false } = {}) {
  for (;;) {
    const r = await fetch(path, { method, cache: "no-store", body,
      headers: { ...authHeaders(), ...(type ? { "Content-Type": type } : {}), ...headers } });
    const j = raw && r.status !== 401 ? await r.text() : await r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` }));
    if (r.status !== 401) return { r, j };
    authAvailable = true; // a 401 means there is a password
    const had = token !== null;
    setToken(null);
    await lock(had ? "Session ended: log in again." : "");
  }
}

// ================= CPU load per core =================
// cpu.cores[c] = samples [busy, datapath, service] in permille, oldest
// first, one per second. Stacked from the bottom: datapath, services,
// other (the rest of busy: IRQs, timers, the executor).
let cpuCores = [], cpuEv = [], cpuInterval = 1;
const pct = (p) => (p / 10).toFixed(1) + " %";
function cpuChart(c) {
  if (!$("cpu" + c)) {
    const box = document.createElement("div");
    box.innerHTML = `<div class="stat"><div><b>Core ${c}</b></div><div><b id="cpunow${c}">–</b> <span>last second</span></div>` +
      `<div><b id="cpuavg${c}">–</b> <span id="cpuavgl${c}">average</span></div></div>` +
      `<div class="chart"><svg id="cpu${c}" role="img" aria-label="CPU load of core ${c} over the last 5 minutes"></svg><div id="cputip${c}" class="tip" hidden></div></div>`;
    $("cpucharts").append(box);
    $("cpu" + c).addEventListener("pointermove", (ev) => cpuHover(c, ev));
    $("cpu" + c).addEventListener("pointerleave", () => {
      cpuEv[c] = null; $("cputip" + c).hidden = true;
      const h = $("hair" + c); if (h) h.setAttribute("visibility", "hidden");
    });
  }
  return $("cpu" + c);
}
function drawCpu(c) {
  const svg = cpuChart(c), s = cpuCores[c] || [], N = 300;
  const W = Math.max(svg.clientWidth, 200), H = cpuCores.length > 1 ? 110 : 150, L = 40, R = 6, T = 8, B = 20;
  svg.style.height = H + "px";
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const x = (i) => L + (W - L - R) * (N - s.length + i) / (N - 1);
  const y = (v) => T + (H - T - B) * (1 - Math.min(v, 1000) / 1000);
  let g = "";
  for (const v of [0, 500, 1000]) {
    g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${v / 10} %</text>`;
  }
  g += `<text x="${L}" y="${H - 4}">5 min ago</text><text x="${W - R}" y="${H - 4}" text-anchor="end">now</text>`;
  if (s.length >= 2) {
    const pts = (f) => s.map((d, i) => `${x(i).toFixed(1)},${y(f(d)).toFixed(1)}`);
    const dp = pts((d) => d[1]), sv = pts((d) => d[1] + d[2]), tot = pts((d) => Math.max(d[0], d[1] + d[2]));
    const x0 = x(0).toFixed(1), xn = x(s.length - 1).toFixed(1), y0 = y(0);
    const band = (top, bottom) => `M${top.join("L")}L${bottom.slice().reverse().join("L")}Z`;
    g += `<path d="M${x0},${y0}L${dp.join("L")}L${xn},${y0}Z" fill="var(--s1)" fill-opacity=".16"/>`;
    g += `<path d="${band(sv, dp)}" fill="var(--s2)" fill-opacity=".16"/>`;
    g += `<path d="${band(tot, sv)}" fill="var(--s3)" fill-opacity=".16"/>`;
    for (const [p, col] of [[tot, "--s3"], [sv, "--s2"], [dp, "--s1"]]) {
      g += `<polyline points="${p.join(" ")}" fill="none" stroke="var(${col})" stroke-width="2" stroke-linejoin="round"/>`;
    }
  } else {
    g += `<text x="${(L + W) / 2}" y="${H / 2}" text-anchor="middle">collecting…</text>`;
  }
  g += `<line id="hair${c}" class="hair" y1="${T}" y2="${H - B}" visibility="hidden"/>`;
  svg.innerHTML = g;
  svg.cpuMap = { x, L, R, W, N };
  if (cpuEv[c]) cpuHover(c, cpuEv[c]);
}
function tipLines(tip, lines) {
  tip.replaceChildren(...lines.map(([color, text]) => {
    const d = document.createElement("div");
    if (color) { const k = document.createElement("i"); k.style.background = color; d.append(k); }
    d.append(text);
    return d;
  }));
  tip.hidden = false;
}
function placeTip(tip, hx, r, W) {
  const left = hx * r.width / W;
  tip.style.left = (left + 12 + tip.offsetWidth > r.width ? left - 12 - tip.offsetWidth : left + 12) + "px";
}
function cpuHover(c, ev) {
  cpuEv[c] = ev;
  const svg = $("cpu" + c), m = svg.cpuMap, s = cpuCores[c] || [];
  if (!m || !s.length) return;
  const r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) * m.W / r.width;
  const i = Math.max(0, Math.min(s.length - 1, Math.round((px - m.L) / (m.W - m.L - m.R) * (m.N - 1)) - (m.N - s.length)));
  const [busy, dp, sv] = s[i], hx = m.x(i), ago = s.length - 1 - i;
  const h = $("hair" + c);
  h.setAttribute("x1", hx); h.setAttribute("x2", hx); h.setAttribute("visibility", "visible");
  const tip = $("cputip" + c);
  tipLines(tip, [[null, `core ${c}, ` + (ago ? `${ago} s ago` : "last second")], ["var(--s1)", "Datapath: " + pct(dp)],
    ["var(--s2)", "Services: " + pct(sv)], ["var(--s3)", "Other: " + pct(Math.max(busy - dp - sv, 0))], [null, "Total: " + pct(busy)]]);
  placeTip(tip, hx, r, m.W);
}
window.addEventListener("resize", () => { cpuCores.forEach((_, c) => drawCpu(c)); drawRate(); drawLine("temp"); drawLine("mem"); });
// Single-series charts over the last 5 minutes, one sample per cpu.interval_s
// (temperature, memory): lines[id] = {s, lo, hi, axis(v), tip(v), label, color}.
const lines = {}, lineEv = {};
function drawLine(id) {
  const svg = $(id + "chart"), o = lines[id];
  if (!o || page !== "") return;
  const s = o.s, N = 300, { lo, hi } = o;
  const W = Math.max(svg.clientWidth, 200), H = cpuCores.length > 1 ? 110 : 150, L = 56, R = 6, T = 8, B = 20;
  svg.style.height = H + "px";
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const x = (i) => L + (W - L - R) * (N - s.length + i) / (N - 1);
  const y = (v) => T + (H - T - B) * (1 - (v - lo) / (hi - lo));
  let g = "";
  for (const v of [lo, (lo + hi) / 2, hi]) g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${o.axis(v)}</text>`;
  g += `<text x="${L}" y="${H - 4}">5 min ago</text><text x="${W - R}" y="${H - 4}" text-anchor="end">now</text>`;
  if (s.length >= 2) g += `<polyline points="${s.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ")}" fill="none" stroke="var(${o.color})" stroke-width="2" stroke-linejoin="round"/>`;
  else g += `<text x="${(L + W) / 2}" y="${H / 2}" text-anchor="middle">collecting…</text>`;
  g += `<line id="${id}hair" class="hair" y1="${T}" y2="${H - B}" visibility="hidden"/>`;
  svg.innerHTML = g;
  svg.lineMap = { x, L, R, W, N };
  if (lineEv[id]) lineHover(id, lineEv[id]);
}
function lineHover(id, ev) {
  lineEv[id] = ev;
  const svg = $(id + "chart"), m = svg.lineMap, o = lines[id], s = o?.s || [];
  if (!m || !s.length) return;
  const r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) * m.W / r.width;
  const i = Math.max(0, Math.min(s.length - 1, Math.round((px - m.L) / (m.W - m.L - m.R) * (m.N - 1)) - (m.N - s.length)));
  const hx = m.x(i), h = $(id + "hair"), ago = (s.length - 1 - i) * cpuInterval;
  h.setAttribute("x1", hx); h.setAttribute("x2", hx); h.setAttribute("visibility", "visible");
  tipLines($(id + "tip"), [[null, o.label + ", " + (ago ? `${ago} s ago` : "last second")], [`var(${o.color})`, o.tip(s[i])]]);
  placeTip($(id + "tip"), hx, r, m.W);
}
for (const id of ["temp", "mem"]) {
  $(id + "chart").addEventListener("pointermove", (ev) => lineHover(id, ev));
  $(id + "chart").addEventListener("pointerleave", () => { lineEv[id] = null; $(id + "tip").hidden = true; const h = $(id + "hair"); if (h) h.setAttribute("visibility", "hidden"); });
}
const avgLabel = (len) => { const secs = len * cpuInterval; return secs >= 60 ? `average, last ${Math.round(secs / 60)} min` : `average, last ${secs} s`; };
const avg = (s) => s.reduce((a, v) => a + v, 0) / s.length;
// temp = {cpu_mc, htc_mc, history_mc} (milli-°C) or null.
const degC = (mc) => (mc / 1000).toFixed(1) + " °C";
function showTemp(t) {
  $("tempbox").hidden = !t;
  $("cpuhead").textContent = t ? "CPU load per core and temperature" : "CPU load per core";
  if (!t) { delete lines.temp; return; }
  const s = t.history_mc;
  // Whole-5 °C range around the samples (at least 10 °C tall).
  let lo = Math.floor(Math.min(...s, t.cpu_mc) / 5000) * 5000, hi = Math.ceil(Math.max(...s, t.cpu_mc) / 5000) * 5000;
  if (hi - lo < 10000) hi = lo + 10000;
  lines.temp = { s, lo, hi, axis: (v) => (v / 1000).toFixed(0) + " °C", tip: degC, label: "chip", color: "--s4" };
  $("t-temp").textContent = degC(t.cpu_mc);
  $("t-tempavg").textContent = s.length ? degC(avg(s)) : "–";
  $("t-tempavgl").textContent = avgLabel(s.length);
  $("t-temp2").textContent = "one sensor for the whole chip" + (t.htc_mc != null ? ` · throttles at ${degC(t.htc_mc)}` : "");
  drawLine("temp");
}
// disk_health = [{name, desc, store, verdict, findings, temperature_c, ...}]
// (docs/disk-health.md §2.4): the disks that report health.
function showDisk(list) {
  $("diskcard").hidden = !list?.length;
  if (!list?.length) return;
  const dash = (v, f = (x) => x) => v === null || v === undefined ? "–" : f(v);
  $("disks").innerHTML = list.map((d) => {
    const cls = d.verdict === "passed" ? "up" : d.verdict === "warning" ? "warn" : "down";
    const v = d.verdict ? `<span class="${cls}">${esc(d.verdict)}</span>` : "not read";
    const f = (d.findings || []).map(esc).join("<br>");
    return rows([[d.name + (d.store ? " (store)" : ""), esc(d.desc)], ["Verdict", v + (f ? `<br><span class="muted">${f}</span>` : "")],
      ...(d.problem ? [["Problem", `<span class="warn">${esc(d.problem)}</span>`]] : []),
      ...(d.verdict ? [["Temperature", dash(d.temperature_c, (t) => t + " °C") + (d.temperature_warn_c != null ? ` <span class="muted">(limit ${d.temperature_warn_c} °C)</span>` : "")],
        ["Wear", dash(d.percentage_used, (u) => u + " % used" + (d.used_estimated ? " (estimated)" : ""))],
        ...(d.spare_pct != null ? [["Spare", d.spare_pct + " %" + (d.spare_threshold_pct != null ? ` <span class="muted">(threshold ${d.spare_threshold_pct} %)</span>` : "")]] : []),
        ["Errors", `media ${dash(d.media_errors)}, link ${dash(d.link_errors)}`],
        ["Power", `${dash(d.power_on_hours, (h) => n(h) + " h")}, ${dash(d.power_cycles, n)} cycles, ${dash(d.unsafe_shutdowns, n)} unsafe shutdowns`],
        ["Written", dash(d.bytes_written, bytes) + (d.written_per_day != null ? ` · ${bytes(d.written_per_day)} per day` : "")],
        ["Last self-test", d.last_self_test ? esc(d.last_self_test.result) + (d.last_self_test.at_hours != null ? ` at ${n(d.last_self_test.at_hours)} h` : "") : "none"],
        ["Read", `${dur(d.read_s_ago)} ago`]] : [])]);
  }).join("");
  if ($("diskattrs").open) showAttrs();
  selftestMsg(list);
}
// data = {used, disk_mib, partitions, store, ...} (docs/data-partition.md):
// the disk's partitions, the store's areas, the data partition's areas,
// or what Create would make.
const PART_KIND = { "0x0c": "boot (FAT32)", "0xda": "leatos" };
const meter = (used, total) => `<div class="fill"><i class="live" style="width:${Math.min(100, total ? 100 * used / total : 0).toFixed(1)}%"></i></div>`;
const AREA_TEXT = { config: "config", leases: "DHCP leases, RTC mark", images: "stored kernels", blocklst: "blocklist set", log: "log" };
function showData(d) {
  $("datacard").hidden = !d;
  if (!d) return;
  const mib = (m) => bytes(m * 1048576);
  const parts = (d.partitions ?? []).map((p) => {
    const what = d.used && p.n === d.partition ? "data" : p.kind === "0xda" && p.n === Math.min(...d.partitions.filter((q) => q.kind === "0xda").map((q) => q.n)) ? "store" : PART_KIND[p.kind] ?? p.kind;
    return `p${p.n} ${esc(what)} ${mib(p.mib)}`;
  });
  const end = Math.max(0, ...(d.partitions ?? []).map((p) => p.from_mib + p.mib));
  const free = d.disk_mib - end;
  const r = [["Disk", `${mib(d.disk_mib)}: ${parts.join(" · ")}${free > 1 ? ` · ${mib(free)} not partitioned` : ""}` + meter(end, d.disk_mib)]];
  for (const a of d.store ?? []) {
    r.push([`Store: ${AREA_TEXT[a.name] ?? a.name}`, `${bytes(a.used_bytes)} of ${bytes(a.slot_bytes)}` + meter(a.used_bytes, a.slot_bytes)]);
  }
  if (d.used) {
    r.push(["Data partition", `p${d.partition}, ${mib(d.mib)} · header generation ${n(d.generation)}${d.free_mib ? ` · ${mib(d.free_mib)} for later areas` : ""}`]);
    for (const a of d.areas ?? []) {
      const label = `Data: ${AREA_TEXT[a.name] ?? a.name}`;
      if (a.kind === "blob") {
        r.push([label, `${bytes(a.used_bytes)} of ${bytes(a.slot_bytes)} <span class="muted">(two copies: the one before stays until the next save)</span>` + meter(a.used_bytes, a.slot_bytes)]);
      } else {
        r.push([label, `${n(a.in_use)} of ${n(a.blocks)} MiB blocks in use, next entry ${n(a.next_seq)}${a.newest ? `<br><span class="muted">newest: ${esc(a.newest)}</span>` : ""}` + meter(a.in_use, a.blocks)]);
      }
    }
  } else {
    r.push(["Data partition", `none <span class="muted">(${esc(d.note)})</span>`]);
    r.push(["Create", d.create ? `p${d.create.partition}: ${mib(d.create.mib)} from ${mib(d.create.from_mib)}, ${esc(d.create.areas)}` : `not possible: ${esc(d.create_refused ?? "")}`]);
  }
  $("datast").innerHTML = rows(r);
  $("datacreate").hidden = d.used || !d.create;
  $("dataformat").hidden = !(d.used || d.format);
}
// Create / Format: the router's plan first, then the second button writes
// it (within a minute; the router checks the disk is still as planned).
let dataAction = null, dataTimer = 0;
function dataPlanHide() { $("dataplan").hidden = true; dataAction = null; clearTimeout(dataTimer); }
async function dataPlan(action) {
  if (!(await ensureLogin())) return;
  dataPlanHide();
  $("datamsg").textContent = "Asking the router…";
  try {
    const { r, j } = await api("POST", `/api/storage/data/${action}`);
    if (!j.ok) { $("datamsg").textContent = `Refused (${r.status}): ${j.error}`; return; }
    $("datamsg").textContent = "";
    $("dataplantext").textContent = j.detail;
    $("dataconfirm").textContent = action === "create" ? "Create it" : "Format it (erases it)";
    $("dataplan").hidden = false;
    dataAction = action;
    dataTimer = setTimeout(() => { dataPlanHide(); $("datamsg").textContent = "The plan expired: show it again."; }, (j.confirm_within_s - 5) * 1000);
  } catch (e) { $("datamsg").textContent = "Request failed: " + e; }
}
$("datacreate").onclick = () => dataPlan("create");
$("dataformat").onclick = () => dataPlan("format");
$("datacancel").onclick = () => { dataPlanHide(); $("datamsg").textContent = ""; };
$("dataconfirm").onclick = async () => {
  const action = dataAction;
  if (!action) return;
  dataPlanHide();
  $("datamsg").textContent = "Writing…";
  try {
    const { r, j } = await api("POST", `/api/storage/data/${action}/confirm`);
    $("datamsg").textContent = j.ok ? j.detail.split("\n")[0] : `Not written (${r.status}): ${j.error}`;
    refresh();
  } catch (e) { $("datamsg").textContent = "Request failed: " + e; }
};
// A self-test started from this page (time of the request): its message
// says "running" while a reading shows it so, and goes once a reading
// taken after the start shows it ended (the "Last self-test" row has the
// result). A fast test may never be seen running, and its result may look
// like the one before, so the reading's age decides, not a change.
let selftestAt = 0;
function selftestMsg(list) {
  if (!selftestAt) return;
  const d = list.find((x) => x.store) ?? list[0];
  const readAt = Date.now() - (d.read_s_ago ?? Infinity) * 1000;
  if (d.last_self_test?.result === "running") {
    $("diskmsg").textContent = "Self-test running: the result shows here when it ends.";
  } else if (readAt > selftestAt + 1000 || Date.now() - selftestAt > 20 * 60 * 1000) {
    $("diskmsg").textContent = "";
    selftestAt = 0;
  }
}
async function showAttrs() {
  try {
    const { r, j } = await api("GET", "/api/disk");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    $("dattrs").innerHTML = "<tr><th>Disk</th><th class=num>ID</th><th>Attribute</th><th class=num>Value</th><th class=num>Worst</th><th class=num>Threshold</th><th class=num>Raw (low 32 bits)</th></tr>" +
      j.disks.filter((d) => d.ata?.attributes).flatMap((d) => d.ata.attributes.map((a) =>
        `<tr><td>${esc(d.name)}</td><td class=num>${a.id}</td><td>${esc(a.name ?? "vendor-specific")}${a.prefail ? ' <span class="muted">pre-fail</span>' : ""}</td>` +
        `<td class=num>${a.value}</td><td class=num>${a.worst}</td><td class=num>${a.threshold ?? "–"}</td><td class=num>${n(a.raw32)}</td></tr>`)).join("");
  } catch (e) { $("dattrs").innerHTML = `<tr><td>${esc(String(e))}</td></tr>`; }
}
// ================= DNS blocking =================
// st.dns.block: null when off; sources[0] = the config's own names, then
// one per [[dns.blocklist]] (docs/dns-blocklists.md §6).
const ago = (s) => s === null || s === undefined ? "–" : s < 90 ? `${s} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${(s / 3600).toFixed(1)} h` : `${Math.round(s / 86400)} d`;
function blockStatus(b) {
  $("blockst").innerHTML = b ? rows([
    ["Entries", `${n(b.names)} blocked · ${n(b.allow_names)} allowed · ${bytes(b.bytes)}`],
    ["Queries", `${n(b.blocked)} blocked · ${n(b.allowed)} let through by "never block"` + (b.by_network.length ? " · " + b.by_network.map((x) => `${esc(x.name)} ${n(x.blocked)}`).join(", ") : "")],
    ...(b.build ? [["Last build", `${n(b.build.ms)} ms in ${n(b.build.steps)} step(s); longest step ${n(b.longest_step_us)} µs (download ${n(b.longest_fetch_us)}, build ${n(b.longest_build_us)})`]] : []),
    ...(b.stored ? [["Saved set", esc(b.stored)]] : []),
  ]) : rows([["State", "off: no list and no name saved"]]);
  // Each saved list's state in its row (by URL); new rows say "not saved".
  const by = Object.fromEntries((b?.sources ?? []).slice(1).map((l) => [l.name, l]));
  for (const td of document.querySelectorAll("#blocklists [data-bstate]")) {
    const l = by[td.dataset.bstate];
    td.innerHTML = !l ? '<span class="muted">not saved</span>'
      : `${esc(l.state === "stored" ? "saved copy" : l.state.replace("_", " "))}${l.error ? ` <span class="muted">· ${esc(l.error)}</span>` : ""}`
        + `<br><span class="muted">${n(l.blocks)} names${l.allows ? `, ${n(l.allows)} allowed` : ""}${l.ignored ? `, ${n(l.ignored)} line${l.ignored === 1 ? "" : "s"} ignored` : ""}, ${bytes(l.bytes)}`
        + ` · ${l.last_ok_secs_ago === null ? "never loaded" : "loaded " + ago(l.last_ok_secs_ago) + " ago"}${l.next_in_secs === null ? "" : ", next in " + ago(l.next_in_secs)} · ${n(l.hits)} hits</span>`;
  }
  $("blockupdate").disabled = !(b?.sources?.length > 1);
  const nets = [...netNames(), ...(cfgOrig?.wireguard ? ["wireguard"] : [])];
  const sel = $("blocknet");
  if (sel.dataset.nets !== nets.join()) {
    sel.innerHTML = nets.map((x) => `<option>${esc(x)}</option>`).join("");
    sel.dataset.nets = nets.join();
  }
}
// ---- [[dns.blocklist]] rows (by index: dns.blocklist[1].url) and [dns.block].
let blOrig = [];
function renderBlock(c) {
  const blk = c.dns?.block ?? {};
  $("blockdeny").value = (blk.deny ?? []).join("\n");
  $("blockallow").value = (blk.allow ?? []).join("\n");
  $("blockreply").value = blk.reply ?? "null";
  $("blockrefresh").value = blk.refresh_hours ?? "";
  renderBlocklists(c.dns?.blocklist ?? []);
}
function renderBlocklists(list) {
  blOrig = list.map((x) => structuredClone(x));
  const t = $("blocklists");
  t.replaceChildren(el("tr", {}, ["URL", "Networks", "State", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((l, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const to = el("td", {}, [multiSelect({ key: "networks", items: netItems($("wgon").checked), chosen: l.networks ?? [],
      empty: "All networks and peers", all: "All networks and peers" })]);
    tr.append(el("td", {}, [el("input", { value: l.url ?? "", placeholder: "https://big.oisd.nl/", size: 36, spellcheck: false, dataset: { key: "url" } })]),
      to, el("td", { dataset: { bstate: l.url ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); blocklistPaths(); updatePending(); } })]));
    t.append(tr);
  });
  if (!list.length) t.append(el("tr", {}, [el("td", { colSpan: 4, className: "muted", textContent: "No lists." })]));
  blocklistPaths();
  blockStatus(st?.dns?.block);
}
const blRows = () => [...$("blocklists").rows].filter((tr) => tr.dataset.orig !== undefined);
function blocklistPaths() {
  blRows().forEach((tr, i) => {
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `dns.blocklist[${i}].${e.dataset.key}`;
  });
}
function readBlocklists() {
  if (!$("blocklists").rows.length) return cfgOrig?.dns?.blocklist ?? [];
  return blRows().map((tr) => {
    const o = structuredClone(blOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.url = v("url").value.trim();
    const ns = [...v("networks").querySelectorAll("input:checked")].map((b) => b.value);
    if (ns.length) o.networks = ns; else delete o.networks;
    return o;
  });
}
// [dns.block] from the fields, defaults left out (as the router writes it).
function readBlock(c) {
  const lines = (id) => $(id).value.split(/[\s,]+/).filter((x) => x);
  const blk = { ...(c.dns?.block ?? {}) };
  const deny = lines("blockdeny"), allow = lines("blockallow");
  if (deny.length) blk.deny = deny; else delete blk.deny;
  if (allow.length) blk.allow = allow; else delete blk.allow;
  if ($("blockreply").value !== "null") blk.reply = $("blockreply").value; else delete blk.reply;
  const r = $("blockrefresh").value.trim();
  if (r !== "" && Number(r) !== 24) blk.refresh_hours = Number(r); else delete blk.refresh_hours;
  setp(c, "dns.block", Object.keys(blk).length ? blk : undefined);
  const bl = readBlocklists();
  setp(c, "dns.blocklist", bl.length ? bl : undefined);
}
$("addblocklist").onclick = () => {
  const bl = readBlocklists();
  bl.push({ url: "" });
  renderBlocklists(bl);
  blRows().at(-1).querySelector('[data-key="url"]').focus();
  updatePending();
};
$("blockupdate").onclick = async () => {
  if (!(await ensureLogin())) return;
  try {
    const { r, j } = await api("POST", "/api/dns/block/update");
    $("blockmsg").textContent = j.ok ? "Fetching every list: the table shows how it goes." : `Refused (${r.status}): ${j.error}`;
  } catch (e) { $("blockmsg").textContent = "Request failed: " + e; }
};
async function blockTest() {
  const name = $("blockname").value.trim();
  if (!name) return;
  if (!(await ensureLogin())) return;
  try {
    const q = `name=${encodeURIComponent(name)}` + ($("blocknet").value ? `&network=${encodeURIComponent($("blocknet").value)}` : "");
    const { j } = await api("GET", "/api/dns/block/test?" + q);
    $("blockmsg").innerHTML = j.error ? esc(j.error)
      : j.verdict === "blocked" ? `<b>${esc(j.name)}</b>: blocked for ${esc(j.network)} by ${j.source === "dns.block" ? "“Always block”" : esc(j.source)} (entry <code>${esc(j.rule)}</code>${j.subdomains ? " and its subdomains" : ", exact"})`
      : j.verdict === "allowed" ? `<b>${esc(j.name)}</b>: listed, but allowed for ${esc(j.network)} (“Never block” or a list's exception wins)`
      : `<b>${esc(j.name)}</b>: not blocked for ${esc(j.network)}`;
  } catch (e) { $("blockmsg").textContent = "Request failed: " + e; }
}
$("blocktest").onclick = blockTest;
$("blocklists").addEventListener("input", blocklistPaths);
$("blockname").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); blockTest(); } });
$("diskattrs").addEventListener("toggle", () => { if ($("diskattrs").open) showAttrs(); });
$("selftest").onclick = async () => {
  if (!(await ensureLogin())) return;
  try {
    const { r, j } = await api("POST", "/api/disk/selftest/short");
    selftestAt = j.ok ? Date.now() : 0;
    $("diskmsg").textContent = j.ok ? "Self-test started: the result shows here in a few minutes." : `Refused (${r.status}): ${j.error}`;
  } catch (e) { $("diskmsg").textContent = "Request failed: " + e; }
};
// memory = {ram, kernel, staging, heap (bytes), history_used_kib} or null;
// heap.used = now.
// The DNS cache's fill: live entries answer, stale ones only when the
// upstream fails (serve-stale), expired ones wait to be evicted or
// replaced. Live evictions mean the cache is too small.
function dnsCache(d) {
  const c = d.cache, held = c.live + c.stale + c.expired, pct = (v) => (100 * v / c.limit).toFixed(1) + "%";
  const asked = d.cache_hits + d.forwarded;
  return `<div class=fill title="live · stale · expired, of ${n(c.limit)}"><i class=live style="width:${pct(c.live)}"></i><i class=stale style="width:${pct(c.stale)}"></i><i class=dead style="width:${pct(c.expired)}"></i></div>`
    + `${n(held)} of ${n(c.limit)} entries (${Math.round(100 * held / c.limit)} %): <span style="color:var(--s3)">■</span> ${n(c.live)} live · <span style="color:var(--s4)">■</span> ${n(c.stale)} stale · <span class=muted>■</span> ${n(c.expired)} expired`
    + ` · ${bytes(c.bytes)}`
    + (asked ? ` · ${Math.round(100 * d.cache_hits / asked)} % of non-local answers from the cache` : "")
    + ` · ${n(c.evictions)} evicted to make room` + (c.live_evictions ? `, <span class=warn>${n(c.live_evictions)} before their TTL ran out</span> (cache too small?)` : "")
    + `<br><span class=hint>stale = expired, answered only when the upstream fails (serve-stale); expired = past that too, kept until evicted or replaced</span>`;
}

function showMem(m, heap, pool) {
  $("memcard").hidden = !m;
  if (!m) { delete lines.mem; return; }
  const s = m.history_used_kib.map((k) => k * 1024), MiB = 1 << 20;
  const hi = niceMax(Math.max(...s, heap.used) / MiB) * MiB;
  lines.mem = { s, lo: 0, hi, axis: bytes, tip: (v) => bytes(v) + " used", label: "heap", color: "--s1" };
  $("m-used").textContent = bytes(heap.used);
  $("m-usedl").textContent = `of ${bytes(m.heap)} heap (${(heap.used / m.heap * 100).toFixed(1)} %)`;
  $("m-peak").textContent = s.length ? bytes(Math.max(...s)) : "–";
  $("m-peakl").textContent = avgLabel(s.length).replace("average", "peak");
  $("m-info").textContent = `RAM ${bytes(m.ram)}: kernel ${bytes(m.kernel)}` + (m.staging ? `, upgrade staging ${bytes(m.staging)}` : "") +
    `, heap ${bytes(m.heap)} · packet buffers ${n(pool.capacity - pool.free)} of ${n(pool.capacity)} in use (incl. NIC receive rings)`;
  drawLine("mem");
}
function showCpu(cpu) {
  cpuCores = cpu.cores; cpuInterval = cpu.interval_s;
  cpuCores.forEach((s, c) => {
    cpuChart(c);
    const last = s[s.length - 1];
    $("cpunow" + c).textContent = last ? pct(last[0]) : "–";
    $("cpuavg" + c).textContent = s.length ? pct(s.reduce((a, d) => a + d[0], 0) / s.length) : "–";
    const secs = s.length * cpuInterval;
    $("cpuavgl" + c).textContent = secs >= 60 ? `average, last ${Math.round(secs / 60)} min` : `average, last ${secs} s`;
    if (page === "") drawCpu(c);
  });
  const head = cpuCores.map((_, c) => `<th>Core ${c}: total / datapath / services</th>`).join("");
  const rows10 = [];
  for (let i = 0; i < 10; i++) {
    const cells = cpuCores.map((s) => { const d = s[s.length - 1 - i]; return `<td>${d ? `${pct(d[0])} / ${pct(d[1])} / ${pct(d[2])}` : "–"}</td>`; }).join("");
    rows10.push(`<tr><td>${i}</td>${cells}</tr>`);
  }
  $("cputab").innerHTML = `<tr><th>Seconds ago</th>${head}</tr>` + rows10.join("");
}

// ================= Throughput =================
// The chart: the kernel's history of the WAN port (rate_history_kbit, one
// [rx, tx] per ~1 s since boot, last 5 min), so it is full when the page
// opens. The interface table's current rates: byte counters between polls.
const RATE_N = 300, RATE_STEP_S = 1;
let rateHist = [], prevIfs = null, rateEv = null, ifRates = {};
function trackRates(st) {
  const h = st.interfaces[0] && st.interfaces[0].rate_history_kbit;
  rateHist = h ? h.slice(-RATE_N).map(([rx, tx]) => [rx * 1000, tx * 1000]) : [];
  const now = performance.now(), cur = {};
  for (const i of st.interfaces) cur[i.name] = { rx: i.rx_bytes, tx: i.tx_bytes };
  if (prevIfs && now > prevIfs.t) {
    const dt = (now - prevIfs.t) / 1000;
    for (const [name, c] of Object.entries(cur)) {
      const p = prevIfs.v[name];
      if (p && c.rx >= p.rx && c.tx >= p.tx) ifRates[name] = { rx: (c.rx - p.rx) * 8 / dt, tx: (c.tx - p.tx) * 8 / dt };
    }
  }
  prevIfs = { t: now, v: cur };
}
function niceMax(v) { if (v <= 0) return 1e6; const e = 10 ** Math.floor(Math.log10(v)), m = v / e; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * e; }
function drawRate() {
  const svg = $("ratechart"), s = rateHist;
  const W = Math.max(svg.clientWidth, 200), H = 150, L = 80, R = 6, T = 8, B = 20;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const max = niceMax(Math.max(0, ...s.flat()));
  const x = (i) => L + (W - L - R) * (RATE_N - s.length + i) / (RATE_N - 1);
  const y = (v) => T + (H - T - B) * (1 - v / max);
  let g = "";
  for (const v of [0, max / 2, max]) g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${bits(v)}</text>`;
  g += `<text x="${L}" y="${H - 4}">5 min ago</text><text x="${W - R}" y="${H - 4}" text-anchor="end">now</text>`;
  if (s.length >= 2) {
    for (const [k, col] of [[1, "--s2"], [0, "--s1"]]) {
      g += `<polyline points="${s.map((d, i) => `${x(i).toFixed(1)},${y(d[k]).toFixed(1)}`).join(" ")}" fill="none" stroke="var(${col})" stroke-width="2" stroke-linejoin="round"/>`;
    }
  } else g += `<text x="${(L + W) / 2}" y="${H / 2}" text-anchor="middle">collecting…</text>`;
  g += `<line id="ratehair" class="hair" y1="${T}" y2="${H - B}" visibility="hidden"/>`;
  svg.innerHTML = g;
  svg.rateMap = { x, L, R, W };
  if (rateEv) rateHover(rateEv);
}
function rateHover(ev) {
  rateEv = ev;
  const svg = $("ratechart"), m = svg.rateMap, s = rateHist;
  if (!m || !s.length) return;
  const r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) * m.W / r.width;
  const i = Math.max(0, Math.min(s.length - 1, Math.round((px - m.L) / (m.W - m.L - m.R) * (RATE_N - 1)) - (RATE_N - s.length)));
  const hx = m.x(i), h = $("ratehair"), ago = (s.length - 1 - i) * RATE_STEP_S;
  h.setAttribute("x1", hx); h.setAttribute("x2", hx); h.setAttribute("visibility", "visible");
  tipLines($("ratetip"), [[null, ago ? `${ago} s ago` : "now"], ["var(--s1)", "Download: " + bits(s[i][0])], ["var(--s2)", "Upload: " + bits(s[i][1])]]);
  placeTip($("ratetip"), hx, r, m.W);
}
$("ratechart").addEventListener("pointermove", rateHover);
$("ratechart").addEventListener("pointerleave", () => { rateEv = null; $("ratetip").hidden = true; const h = $("ratehair"); if (h) h.setAttribute("visibility", "hidden"); });

// ================= Status (polled every 2 s) =================
const DROP_TEXT = {
  "firewall": "new connection not allowed by the policy (e.g. unsolicited from the WAN)",
  "invalid": "new TCP connection without SYN, or an ICMP error for no connection",
  "not-for-us": "addressed to another MAC address",
  "malformed": "broken Ethernet or IPv4 header",
  "fragment": "IP fragment whose first fragment was not seen in time, was refused, or too short (or overlapping TCP flags)",
  "no-route": "no route to the destination",
  "table-full": "connection table full",
  "hairpin": "would leave through the port it came in on (no hairpin NAT yet)",
  "icmp-ratelimit": "ICMP error not sent: rate limit (50/s)",
  "unsupported": "new flow with a protocol other than TCP, UDP or ICMP",
  "too-big": "larger than the outgoing MTU and not split (IP options, or splitting off with fw_split=0)",
  "input": "to the router, refused by the zone's input policy",
  "spoofed": "forged source: from the WAN one of our networks' or loopback, from a network one outside it",
  "martian": "an address that must not be forwarded: IPv4 0/8, 127/8, 169.254/16, 240/4 or a multicast source, unicast sent as a link-layer broadcast; IPv6 a unique local address at the WAN, :: or IPv4-mapped",
  "host-limit": "new connection from a host already holding its limit of answered connections (conn_per_host)",
  "neighbor": "waiting for the next hop's address (ARP / neighbor discovery): more than 3 queued, or never answered",
  "clash": "new connection whose addresses and ports a tracked one already uses (or a fragmented datagram whose IP ID another one already uses through NAT)",
};
let savedReboot = false;
let st = null, lastUptime = null, failures = 0;
// The page this tab runs (`/api/status` `page`, a hash the kernel computes):
// a different one after an upgrade means this tab's code is stale.
let pageId = null;
async function refresh() {
  if (locked()) return;
  try {
    const { r, j } = await api("GET", "/api/status");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    st = j;
  } catch (e) {
    // The router serves few connections at once: one failed poll (e.g.
    // while the page loads) is retried soon; offline after two in a row.
    if (++failures >= 2) { $("offline").hidden = false; $("up").textContent = "offline"; }
    else setTimeout(refresh, 700);
    return;
  }
  failures = 0;
  $("offline").hidden = true;
  if (st.page) {
    pageId ??= st.page;
    if (st.page !== pageId) {
      // Stale code against a new API: reload, unless that would lose edits.
      if (!changes().length) { location.reload(); return; }
      $("newbuild").textContent = st.build ?? "?";
      $("newpage").hidden = false;
    }
  }
  trackRates(st);
  if (st.cpu) showCpu(st.cpu);
  showTemp(st.temp);
  showDisk(st.disk_health);
  showData(st.data);
  showMem(st.memory, st.heap, st.pool);
  if (page === "") drawRate();
  authAvailable = !!st.mgmt.auth; showLogin();
  $("ver").textContent = `v${st.version} · ${st.build ?? "?"} · ${st.arch}`;
  $("up").textContent = "up " + dur(st.uptime_s);
  $("wanwarn").textContent = st.mgmt.on_wan ? "management open on the WAN" : "";
  const l = st.wan_lease, p = st.pppoe, wan = st.interfaces[0];
  const wanUp = !!l && (!wan?.link || wan.link.up);
  $("wanstate").innerHTML = `<i class="dot ${wanUp ? "up" : "down"}"></i>WAN ${wanUp ? esc(l.addr) : "down"}`;

  // Overview tiles
  $("t-wan").innerHTML = wanUp ? '<span class="up">online</span>' : '<span class="down">offline</span>';
  $("t-wan2").textContent = l ? `${l.addr}${l.gateway ? " via " + l.gateway : ""}${p ? " · PPPoE" : ""}` : (p ? "PPPoE: " + p.state : "no lease");
  const wr = wan && ifRates[wan.name];
  $("t-down").textContent = wr ? bits(wr.rx) : "–";
  $("t-upl").textContent = wr ? bits(wr.tx) : "–";
  const sh = st.interfaces.map((i) => i.qdisc.shaped_kbit);
  const down = st.ingress ? st.ingress.shaped_kbit : st.interfaces[1]?.qdisc.shaped_kbit;
  $("t-down2").textContent = "WAN receive" + (down ? ` · shaped ${bits(down * 1000)}` : "");
  $("t-upl2").textContent = "WAN send" + (sh[0] ? ` · shaped ${bits(sh[0] * 1000)}` : "");
  $("t-clients").textContent = n(st.dhcp_leases.filter((d) => d.bound).length);
  $("t-conns").textContent = n(st.conntrack);
  $("t-fwd").textContent = `${n(st.forwarded)} forwarded, ${n(st.dropped)} dropped` + (st.early_drops ? `, ${n(st.early_drops)} early-dropped` : "");
  $("t-time").textContent = st.time?.utc ? st.time.utc.slice(11, 19) : "not synced";
  $("t-time2").textContent = st.time?.utc ? st.time.utc.slice(0, 10) + ` · NTP stratum ${st.time.stratum}` : (st.time?.servers?.length ? "NTP: " + st.time.servers.join(", ") : "no NTP servers");

  // Interfaces
  $("ifs").innerHTML = "<tr><th>Port</th><th>NIC</th><th>MAC</th><th>Link</th><th>Addresses</th><th class=num>RX</th><th class=num>TX</th><th class=num>Now in / out</th></tr>" +
    st.interfaces.map((i) => { const r = ifRates[i.name]; return `<tr><td><b>${esc(i.name)}</b>${i.vlan ? `<br><span class="muted">VLAN ${i.vlan.id}, PCP ${i.vlan.pcp}</span>` : ""}</td><td>${esc(i.model)}</td><td>${esc(i.mac)}</td>` +
      `<td>${i.link === null ? "–" : i.link.up ? `<span class="up">up ${i.link.mbps} Mbit/s${i.link.full_duplex ? "" : " half"}</span>` : '<span class="down">down</span>'}</td>` +
      `<td>${i.addrs.map(esc).join("<br>") || "–"}</td><td class=num>${n(i.rx_packets)} pkts<br><span class="muted">${bytes(i.rx_bytes)}</span>${i.rx_no_buf ? `<br><span class="warn">${n(i.rx_no_buf)} no buffer</span>` : ""}${i.rx_missed ? `<br><span class="warn">${n(i.rx_missed)} missed (NIC)</span>` : ""}</td>` +
      `<td class=num>${n(i.tx_packets)} pkts<br><span class="muted">${bytes(i.tx_bytes)}</span></td><td class=num>${r ? bits(r.rx) + "<br>" + bits(r.tx) : "–"}</td></tr>`; }).join("");
  // The download is shaped where it arrives (WAN ingress stage); lan0's
  // egress is then unshaped, so traffic between networks is not capped.
  const qrow = (name, what, q) => `<tr><td>${esc(name)} <span class="muted">(${what})</span></td><td>${q.shaped_kbit === null ? "unshaped" : n(q.shaped_kbit) + " kbit/s"}${q.limit_bytes === undefined ? "" : `<br><span class="muted">limit ${bytes(q.limit_bytes)}${q.shaped_kbit ? `, ${Math.round(q.limit_bytes * 8 / q.shaped_kbit)} ms` : ""}</span>`}</td>` +
    `<td class=num>${n(q.sent)}</td><td class=num>${n(q.dropped)}${q.ack_drops ? `<br><span class="muted">${n(q.ack_drops)} redundant ACKs</span>` : ""}${q.overflow_drops ? `<br><span class="muted" title="dropped because the queue was full (the rest: the AQM)">${n(q.overflow_drops)} queue full</span>` : ""}</td><td class=num>${n(q.ecn_marked)}</td><td class=num>${n(q.backlog_packets)} pkts</td></tr>`;
  const qrows = "<tr><th>Queue</th><th>Shaper</th><th class=num>Sent</th><th class=num>Dropped</th><th class=num>ECN marked</th><th class=num>Queued now</th></tr>" +
    st.interfaces.map((i) => qrow(i.name + " egress", i === st.interfaces[0] ? "upload" : st.ingress ? "to the LAN, unshaped" : "download", i.qdisc)).join("") +
    (st.ingress ? qrow("wan0 ingress", "download", st.ingress) : "");
  $("qdiscs").innerHTML = qrows; $("qdiscs2").innerHTML = qrows;

  // WAN + DNS status
  const ppp = p ? [["PPPoE", esc(p.state) + (p.sessions ? ` · ${n(p.sessions)} session(s)` : "") + (p.last_error ? ` · last: ${esc(p.last_error)}` : "")]] : [];
  const vl = wan?.vlan ? [["VLAN", `${wan.vlan.id} (PCP ${wan.vlan.pcp})` + (st.vlan_drops ? ` · ${n(st.vlan_drops)} frames with the wrong tag` : "")]] : [];
  $("wan").innerHTML = rows([["Port", wan ? esc(wan.name) + (wan.link ? (wan.link.up ? ` · up ${wan.link.mbps} Mbit/s` : " · link down") : "") : "–"], ...vl,
    ...(l ? [["Address", esc(l.addr)], ["Gateway", esc(l.gateway ?? "–")], ["DNS servers", l.dns.map(esc).join(", ") || "–"],
      ...(l.via ? [["Link", `${esc(l.via)}, MTU ${l.mtu}`]] : [])] : [["Lease", "none"]]), ...ppp,
    ...(st.pppoe_drops ? [["PPPoE drops", n(st.pppoe_drops)]] : []),
    ...(st.wan_ipv6 ? [["IPv6", st.wan_ipv6.source === "dhcpv6-pd"
      ? `prefix ${esc(st.wan_ipv6.prefix ?? "none")} (DHCPv6-PD ${esc(st.wan_ipv6.state)}${st.wan_ipv6.prefix ? `, valid ${st.wan_ipv6.valid} s` : ""})${st.wan_ipv6.addr ? ` · address ${esc(st.wan_ipv6.addr)}` : ""} · router ${esc(st.wan_ipv6.gateway ?? "none")}${st.wan_ipv6.router_from ? ` (${st.wan_ipv6.router_from === "ra" ? "from its RA" : "the PPPoE peer: no RA"})` : ""}${(st.wan_ipv6.dns || []).length ? ` · DNS ${st.wan_ipv6.dns.map(esc).join(", ")}` : ""}`
      : `${esc(st.wan_ipv6.addr ?? "")} · router ${esc(st.wan_ipv6.gateway)} (static)`]] : []),
    ...(p?.ipv6cp_offered ? [["IPv6", `offered by the access concentrator (${n(p.ipv6cp_offered)} IPv6CP request(s)), not used: IPv6 is off`]] : [])]);
  const d = st.dns;
  const ups = d ? (d.upstreams.length ? d.upstreams.map(esc).join(", ") + ` <span class=hint>(${esc(d.source)})</span>` : "none" + (d.source === "WAN lease" ? " (no WAN lease)" : ""))
    : (l?.dns?.length ? l.dns.map(esc).join(", ") : "none (no WAN lease)");
  const tls = (d?.tls ?? []).map((t) => [`TLS ${esc(t.server)}`, esc(t.state) + (t.tls ? ` · ${esc(t.tls)}` : "")
    + ` · ${n(t.queries)} queries, ${n(t.answers)} answers, ${n(t.connects)} connects` + (t.failures ? `, ${n(t.failures)} failures` : "")
    + (t.dropped ? `, ${n(t.dropped)} dropped while failing` : "") + (t.error ? ` · last error: ${esc(t.error)}` : "")]);
  const views = cfgOrig?.dns?.views === "firewall" ? "by the firewall" : "all networks see all";
  $("dnsst").innerHTML = rows([["Upstream", ups], ...tls,
    ["Local names", `DHCP host names, reservations and ${n((cfgOrig?.dns?.host ?? []).length)} record(s), as <i>name</i>.${esc(cfgOrig?.dns?.domain ?? "home.arpa")}; ${views}`],
    ...(d ? [["Answers", `${n(d.local)} local · ${n(d.hidden ?? 0)} hidden from the asking network · ${n(d.special ?? 0)} special-use names · ${n(d.cached_failures ?? 0)} recent failures answered from the cache · ${n(d.cache_hits)} from the cache · ${n(d.forwarded)} forwarded`],
      ...(d.cache ? [["Cache", dnsCache(d)]] : []),
      ["Over TCP", d.tcp ? `${n(d.tcp.queries)} queries · ${n(d.tcp.accepted)} connections (${n(d.tcp.open)} open${d.tcp.evicted ? `, ${n(d.tcp.evicted)} cut to free a slot` : ""})` : "off"],
      ...(d.upstream_tcp ? [["Truncated upstream answers", `${n(d.upstream_tcp.retries)} asked again over TCP · ${n(d.upstream_tcp.answers)} whole`
        + (d.upstream_tcp.fallbacks ? ` · ${n(d.upstream_tcp.fallbacks)} given truncated (TCP failed)` : "")]] : [])] : [])]);

  blockStatus(d?.block);

  // Firewall
  const dr = st.drop_reasons ?? {};
  // Outside the forwarder: a full queue (per queue), no buffer while
  // splitting, a NIC refusing a packet; "other" is whatever is left of
  // the total (a full queue can drop more than one packet per arrival).
  const queues = [...st.interfaces.map((i) => [i.name + " egress", i.qdisc]), ...(st.ingress ? [["wan0 ingress", st.ingress]] : [])];
  const extra = [
    ...queues.filter(([, q]) => q.overflow_drops).map(([name, q]) => [`queue full · ${name}`, q.overflow_drops, "the queue was at its packet or byte limit: dropped from the biggest flow"]),
    ...(st.fragments?.split_drops ? [["no buffer", st.fragments.split_drops, "packet pool empty while splitting a packet for a smaller MTU"]] : []),
    ...(st.tx_failed ? [["send failed", st.tx_failed, "the NIC refused a packet"]] : []),
  ];
  const all = [...Object.entries(dr).map(([k, v]) => [k, v, DROP_TEXT[k] ?? ""]), ...extra].sort((a, b) => b[1] - a[1]);
  const rest = st.dropped - all.reduce((a, [, v]) => a + v, 0);
  if (rest > 0) all.push(["other", rest, "not counted by a reason above"]);
  // Dropped by design inside the queues, on the way out: not in the total.
  const aqm = queues.flatMap(([name, q]) => [
    ...(q.aqm_drops ? [[`AQM · ${name}`, q.aqm_drops, "CAKE dropped it to keep the queue's delay low, so the sender slows down: normal under load" + (q.blue_drops ? ` (${n(q.blue_drops)} by BLUE, for flows that ignore it)` : "")]] : []),
    ...(q.ack_drops ? [[`ACK filter · ${name}`, q.ack_drops, "a TCP ACK made redundant by a newer one in the queue"]] : []),
  ]).sort((a, b) => b[1] - a[1]);
  const drow = ([k, v, t]) => `<tr><td>${esc(k)}</td><td class=num>${n(v)}</td><td class="muted">${esc(t)}</td></tr>`;
  $("drops").innerHTML = "<tr><th>Reason</th><th class=num>Packets</th><th>Meaning</th></tr>" + all.map(drow).join("") +
    (aqm.length ? `<tr><th colspan=3>Shaping: dropped in the queues on purpose (not in the total above)</th></tr>` + aqm.map(drow).join("") : "");
  const fr = st.fragments;
  $("fragst").textContent = fr ? `IP fragments: ${n(fr.forwarded)} forwarded after their first one · ${n(fr.parked)} arrived before it (held) · ${n(fr.park_drops)} held and dropped · ${n(fr.split ?? 0)} packets split for a smaller MTU` + (fr.split_drops ? ` (${n(fr.split_drops)} lost: no buffer)` : "") : "";

  // System
  $("sys").innerHTML = rows([
    ["Version", esc(`${st.version} (${st.build ?? "?"}, ${st.arch})`)], ["Uptime", dur(st.uptime_s)],
    ["Kernel", esc(st.image?.source ?? "–")],
    ["Config", esc(st.config) + (st.store ? "" : ' · <span class="warn">no store: changes cannot be saved</span>')],
    ["Command line", esc(st.cmdline || "–")],
    ["Time (UTC)", st.time?.utc ? `${esc(st.time.utc.replace("T", " ").replace("Z", ""))}<br><span class="muted">NTP ${esc(st.time.server ?? "?")}, stratum ${st.time.stratum}, delay ${st.time.delay_ms} ms, every ${dur(st.time.poll_s)}${st.time.rate_ppm != null ? `, counter ${st.time.rate_ppm > 0 ? "+" : ""}${st.time.rate_ppm} ppm` : ""}${st.time.serve ? `<br>serving the networks: ${st.time.served} answered` : ""}</span>`
      : `not synced${st.time?.servers?.length ? " (NTP: " + st.time.servers.map(esc).join(", ") + ")" : " (no NTP servers)"}`],
    ["Watchdog", !st.watchdog ? "–" : !st.watchdog.enabled ? "off (watchdog=0)"
      : (st.watchdog.hardware ? `${esc(st.watchdog.hardware)} ${st.watchdog.hw_secs} s` : "software only") + " + cross-core check" +
        (st.watchdog.last_reset_by_watchdog ? ' · <span class="warn">last reset by the watchdog</span>' : "")],
    ["Packet pool", `${n(st.pool.free)} free of ${n(st.pool.capacity)}` + (st.pool.alloc_failures ? `, ${n(st.pool.alloc_failures)} failures` : "")],
    ["Heap", `${n(Math.round(st.heap.used / 1024))} KiB used, ${n(Math.round(st.heap.free / 1048576))} MiB free`],
    ["Password", { "boot argument": "from the boot argument mgmt_pass= (wins over the configured one)", config: "configured (stored as a hash)", none: "none: changes are disabled (serial CLI: config set mgmt.password = \"…\")" }[st.mgmt.password] ?? "–"],
    ["Randomness", esc(st.entropy ?? "–")],
    ["Upgrade", !st.mgmt.auth ? "disabled (no password)" : st.mgmt.upgrade ? (st.mgmt.persist ? "in RAM or stored" : "in RAM only (no store)") : "unavailable"]]);
  $("persist").disabled = !st.mgmt.persist;
  if (!st.mgmt.persist) $("persist").checked = false;

  renderNicPorts(st);
  refreshPortMenus();
  showOverrides(st.overrides ?? {});
  $("trialbar").hidden = !st.trial;
  if (st.trial) $("trialleft").textContent = st.trial.remaining_s;
  const kt = st.image?.trial;
  $("ktrialbar").hidden = !kt;
  if (kt) { $("ktrialleft").textContent = kt.remaining_s; $("ksrc").textContent = st.image.source; }
  updatePending();
  // A reboot (uptime went back): reload the forms, unless edits are pending.
  // After a save that rebooted, the saved config is what the router runs.
  if (lastUptime !== null && st.uptime_s < lastUptime) {
    if (savedReboot || !changes().length) { savedReboot = false; loadConfig(); if (!$("pmsg").className.includes("err")) pSay(""); }
    prevIfs = null;
  }
  lastUptime = st.uptime_s;
  showLeases();
  const nets = st.networks ?? [];
  $("ifnets").innerHTML = nets.length ? "<tr><th>Network</th><th>Port</th><th>VLAN</th><th>Address</th><th>Zone</th><th class=num>Clients</th></tr>" +
    nets.map((n) => `<tr><td>${esc(n.name)}</td><td>${esc(n.port ?? "lan0")}</td><td>${n.vlan || "untagged"}</td><td>${esc(n.ipv4)}${n.ipv6 ? `<br><span class="muted">${esc(n.ipv6)}${n.ra ? ` · ${n.ra.sent} RAs` : ""}</span>` : ""}</td><td>${esc(n.zone)}</td><td class=num>${n.dhcp ? n.leases : "no DHCP"}</td></tr>`).join("")
    : rows([["Networks", "none"]]);
  renderNetStatus();
  renderRuleHits();
  renderRouteTable();
  renderWgStatus();
  renderHostHits();
  renderMdnsStats();
  renderMdnsProxyStats();
}

// ================= Clients =================
// MACs compared without separators or case (aa:bb:… and AA-BB-… alike).
const macKey = (m) => (m ?? "").toLowerCase().replace(/[^0-9a-f]/g, "");
// Sortable columns: a key per column; devices without a name sort last
// either way, ties by IPv4 address so rows stay put between polls.
const ip4 = (a) => (a ?? "").split(".").reduce((n, o) => n * 256 + (+o || 0), 0);
const LEASE_COLS = [
  { k: "name", label: "Name", key: (d) => d.hostname?.toLowerCase() ?? null },
  { k: "ip", label: "IP address", key: (d) => ip4(d.ip) },
  { k: "net", label: "Network", key: (d) => d.network ?? "" },
  { k: "mac", label: "MAC", key: (d) => macKey(d.mac) },
  { k: "state", label: "State", key: (d) => d.bound ? 0 : 1 },
  { k: "exp", label: "Expires in", key: (d) => d.expires_in_s, desc: true },
];
let leaseSort = (() => {
  const [k, dir] = (store.get("clients.sort") ?? "").split(":");
  return LEASE_COLS.some((c) => c.k === k) ? { k, dir: +dir === -1 ? -1 : 1 } : { k: "ip", dir: 1 };
})();
// The page is plain http://, where navigator.clipboard is missing (secure
// contexts only): fall back to a selected textarea and execCommand.
let leaseCopied = { text: null, until: 0 };
async function copyText(text) {
  try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; } } catch {}
  const ta = Object.assign(document.createElement("textarea"), { value: text, readOnly: true });
  ta.style.cssText = "position:fixed; top:0; left:0; opacity:0";
  document.body.append(ta); ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch {}
  ta.remove();
  return ok;
}
// The reservation rows (LAN page and every network's DHCP panel) for a MAC.
const reservationRows = (mac) => [...document.querySelectorAll('#statics input[data-key="mac"], .netstatics input[data-skey="mac"]')]
  .filter((i) => macKey(i.value) === macKey(mac)).map((i) => i.closest("tr"));
function showLeases() {
  if (!st) return;
  const q = $("clientq").value.trim().toLowerCase();
  const reserved = new Set([...readStatics(), ...(readNets() ?? []).flatMap((x) => x.dhcp?.static ?? [])].map((s) => macKey(s.mac)));
  const c = LEASE_COLS.find((x) => x.k === leaseSort.k);
  const ls = st.dhcp_leases.filter((d) => !q || [d.hostname, d.ip, d.mac, ...(d.ipv6 ?? [])].some((v) => (v ?? "").toLowerCase().includes(q)))
    .map((d) => [c.key(d), ip4(d.ip), d])
    .sort(([a, ta], [b, tb]) => a === b ? ta - tb : a === null ? 1 : b === null ? -1 : (a < b ? -1 : 1) * leaseSort.dir)
    .map((x) => x[2]);
  const copy = (a) => {
    const done = leaseCopied.text === a && Date.now() < leaseCopied.until;
    return `<button class="copy${done ? " done" : ""}" data-copy="${esc(a)}" title="Copy ${esc(a)}" aria-label="Copy ${esc(a)}">${done ? "Copied" : "⧉"}</button>`;
  };
  // IPv6: the addresses the device's MAC was seen at in neighbor
  // discovery (global first, then unique local "ULA"; the last 30 min).
  const v6 = (d) => (d.ipv6 ?? []).map((a) => `<br><span class="addr"><small class="v6">${esc(a)}${/^f[cd]/i.test(a) ? " (ULA)" : ""}</small>${copy(a)}</span>`).join("");
  const head = LEASE_COLS.map((x) => `<th${x.desc ? ' class="num"' : ""}${x.k === leaseSort.k ? ` aria-sort="${leaseSort.dir > 0 ? "ascending" : "descending"}"` : ""}><button class="sort" data-sort="${x.k}">${x.label}</button></th>`).join("");
  const focus = document.activeElement?.closest?.("#leases") && document.activeElement.dataset.sort;
  $("clientcount").textContent = !st.dhcp_leases.length ? "" : q ? `${ls.length} of ${st.dhcp_leases.length}` : `${ls.length} clients`;
  $("leases").innerHTML = st.dhcp_leases.length
    ? `<tr>${head}<th></th></tr>` + ls.map((d) =>
        `<tr><td>${d.hostname ? esc(d.hostname) : '<span class="muted">–</span>'}</td><td><span class="addr">${esc(d.ip)}${copy(d.ip)}</span>${v6(d)}</td><td>${esc(d.network ?? "")}</td><td>${esc(d.mac)}</td><td>${d.bound ? "bound" : "offered"}</td>` +
        // Restored after a restart, not renewed since: the router's expiry
        // is an upper bound (a full lease time from the restart).
        (d.restored ? `<td class="num" title="Restored after the router restarted; not renewed since. The device's own lease ends earlier and it renews at half its lease time.">≤ ${dur(d.expires_in_s)} <span class="muted">(restored)</span></td>` : `<td class="num">${dur(d.expires_in_s)}</td>`) +
        `<td>${reserved.has(macKey(d.mac))
          ? `<span class="resv"><span>Reserved</span><button class="plain" data-unreserve="${esc(d.mac)}" title="Remove the reservation" aria-label="Remove the reservation for ${esc(d.mac)}">×</button></span>`
          : `<button class="plain" data-reserve="${esc(d.mac)}">Reserve</button>`}</td></tr>`).join("")
    : rows([["Leases", "none"]]);
  // Keep keyboard focus on a column heading across the 2 s redraw.
  if (focus) $("leases").querySelector(`[data-sort="${focus}"]`)?.focus();
}
$("clientq").oninput = showLeases;
$("leases").onclick = async (ev) => {
  const s = ev.target.closest("[data-sort]");
  if (s) {
    const k = s.dataset.sort;
    leaseSort = k === leaseSort.k ? { k, dir: -leaseSort.dir } : { k, dir: LEASE_COLS.find((x) => x.k === k).desc ? -1 : 1 };
    store.set("clients.sort", `${leaseSort.k}:${leaseSort.dir}`);
    showLeases();
    $("leases").querySelector(`[data-sort="${k}"]`)?.focus();
    return;
  }
  const cp = ev.target.closest("[data-copy]");
  if (cp) {
    if (await copyText(cp.dataset.copy)) {
      leaseCopied = { text: cp.dataset.copy, until: Date.now() + 1500 };
      showLeases();
      setTimeout(showLeases, 1600);
    }
    return;
  }
  // Removing goes through the reservation row's own Remove button, so it
  // is a pending change like any other (renumbered, shown in the bar).
  const un = ev.target.closest("[data-unreserve]");
  if (un) {
    reservationRows(un.dataset.unreserve).forEach((tr) => tr.querySelector("button")?.click());
    return;
  }
  const mac = ev.target.dataset?.reserve;
  const d = mac && st.dhcp_leases.find((x) => x.mac === mac);
  if (!d) return;
  const lease = { mac: d.mac, ip: d.ip, hostname: d.hostname ?? "" };
  // The first network's reservations are on the LAN page; the others' in
  // their DHCP panel on the Networks page.
  const row = (d.network ?? lanName) === lanName ? null
    : netMainRows().find((tr) => tr.querySelector('[data-key="name"]').value.trim() === d.network);
  if (row) {
    const det = row.nextElementSibling;
    netStaticRow(det.querySelector(".netstatics"), lease);
    det.hidden = false;
    netPaths(); updatePending(); showLeases();
    location.hash = "#/networks";
    det.scrollIntoView({ block: "center" });
  } else {
    staticRow(lease);
    updatePending(); showLeases();
    location.hash = "#/lan";
    $("reservations").scrollIntoView({ block: "start" });
  }
};

// ================= Configuration: forms ↔ /api/config.json =================
// data-path = the field's path in the schema, which is also how validation
// issues name it. All pages' forms are one working copy; the bar at the
// bottom shows how it differs from the saved config (cfgBase).
let cfgOrig = null, cfgBase = null;
// Paths as the router names them: list entries by name
// (`network.lan.ipv4`) or index (`dhcp.static[2].ip`).
const segs = (path) => path.replace(/\[(\d+)\]/g, ".$1").split(".");
const isIdx = (k) => /^\d+$/.test(k);
const step = (x, k) => Array.isArray(x) && !isIdx(k) ? x.find((e) => e?.name === k) : x?.[k];
const getp = (o, path) => segs(path).reduce((x, k) => x == null ? x : step(x, k), o);
const setp = (o, path, v) => {
  const ks = segs(path), last = ks.pop();
  let t = o;
  for (const k of ks) {
    let next = step(t, k);
    if (next == null) {
      next = {};
      if (Array.isArray(t) && !isIdx(k)) { next.name = k; t.push(next); } else t[k] = next;
    }
    t = next;
  }
  if (v === undefined) delete t[last]; else t[last] = v;
};
// The LAN page edits the first network.
let lanName = "lan";
const lanPath = (rest) => `network.${lanName}.${rest}`;
const cfgFields = () => [...document.querySelectorAll("form.cfg [data-path]")];
// Inputs read generically by their data-path; list editors (statics,
// network rows and DHCP panels, zones, rules, forwards) read their own.
const fields = () => cfgFields().filter((e) => !e.hasAttribute("data-x") && !e.dataset.key && !e.dataset.dkey && !e.dataset.skey);

function staticRow(s = {}) {
  if (!$("statics").rows.length) staticHead();
  const tr = document.createElement("tr");
  for (const [k, ph] of [["mac", "52:54:00:12:34:56"], ["ip", "192.168.1.10"], ["hostname", "name (optional)"]]) {
    const td = document.createElement("td"), inp = document.createElement("input");
    inp.dataset.key = k; inp.placeholder = ph; inp.value = s[k] ?? "";
    td.append(inp); tr.append(td);
  }
  const td = document.createElement("td"), b = document.createElement("button");
  b.type = "button"; b.className = "plain"; b.textContent = "Remove"; b.onclick = () => { tr.remove(); renumber(); updatePending(); showLeases(); };
  td.append(b); tr.append(td);
  $("statics").append(tr);
  renumber();
}
function staticHead() { $("statics").innerHTML = "<tr><th>MAC</th><th>IP address</th><th>Name</th><th></th></tr>"; }
function renumber() {
  [...$("statics").rows].slice(1).forEach((tr, i) => tr.querySelectorAll("input").forEach((inp) => {
    inp.dataset.path = lanPath(`dhcp.static[${i}].${inp.dataset.key}`);
  }));
}
function readStatics() {
  return [...$("statics").rows].slice(1).map((tr) => {
    const o = {};
    tr.querySelectorAll("input").forEach((i) => { if (i.value.trim()) o[i.dataset.key] = i.value.trim(); });
    return o;
  }).filter((o) => Object.keys(o).length);
}
// ---- Network cards: a row per port name the router knows (/api/status
// port_names), present or not, so a stored value can always be changed;
// each says what the port's NIC does with it and what is in effect.
let nicKey = "";
function renderNicPorts(st) {
  const ifs = st.interfaces ?? [];
  const names = [...new Set([...(st.port_names ?? []), ...ifs.map((i) => i.name)])];
  const byName = Object.fromEntries(ifs.map((i) => [i.name, i]));
  const key = names.map((n) => { const i = byName[n]; return i ? `${n}/${i.model}/${i.mac}/${i.rx_moderation_us == null}/${i.tx_moderation_us == null}` : n; }).join(",");
  if (key !== nicKey) {
    nicKey = key;
    const field = (name, dir) => {
      const path = `port.${name}.${dir}_moderation_us`;
      const inp = el("input", { type: "number", min: "0", max: "8191", placeholder: "0", style: "width:7em" });
      inp.dataset.path = path;
      inp.setAttribute("data-opt", "");
      const v = cfgOrig ? getp(cfgOrig, path) : undefined;
      inp.value = v ?? "";
      inp.setAttribute("aria-label", `${name} ${dir.toUpperCase()} interrupt moderation, µs`);
      return el("td", {}, [inp, el("div", { className: "muted", dataset: { nicEffect: `${name}/${dir}` } })]);
    };
    // Ports by MAC: pin the port's name to a NIC (empty = PCI order).
    const pin = (name) => {
      const path = `port.${name}.mac`;
      const inp = el("input", { type: "text", placeholder: byName[name]?.mac ?? "aa:bb:cc:dd:ee:ff", style: "width:11em", spellcheck: false });
      inp.dataset.path = path;
      inp.setAttribute("data-opt", "");
      inp.value = (cfgOrig ? getp(cfgOrig, path) : undefined) ?? "";
      inp.setAttribute("aria-label", `${name}: pin to the NIC with this MAC`);
      const btn = el("button", { type: "button", textContent: "Pin", title: "Pin this port to the NIC it is on now", disabled: !byName[name] });
      btn.addEventListener("click", () => { inp.value = byName[name]?.mac ?? ""; inp.dispatchEvent(new Event("change", { bubbles: true })); });
      return el("td", { style: "white-space:nowrap" }, [inp, " ", btn, el("div", { className: "muted", style: "white-space:normal;max-width:17em", dataset: { nicPin: name } })]);
    };
    $("nicports").replaceChildren(
      el("tr", {}, ["Port", "NIC", "Pinned to MAC", "RX interrupt moderation, µs", "TX-completion interrupt moderation, µs"].map((h) => el("th", { textContent: h }))),
      ...names.map((n) => el("tr", {}, [
        el("td", { style: "white-space:nowrap" }, [el("b", { textContent: n })]),
        el("td", { className: byName[n] ? "" : "muted" }, byName[n] ? [byName[n].model, el("div", { className: "muted", style: "white-space:nowrap", textContent: byName[n].mac })] : ["none on this port now"]),
        pin(n),
        field(n, "rx"),
        field(n, "tx"),
      ])));
  }
  for (const n of names) {
    const i = byName[n];
    const pinned = cfgOrig ? getp(cfgOrig, `port.${n}.mac`) : undefined;
    const ps = document.querySelector(`[data-nic-pin="${n}"]`);
    if (ps) ps.textContent = !pinned ? "PCI order"
      : i?.mac === pinned ? "on its NIC"
      : `no NIC has this MAC: ${n} took the next NIC in PCI order (pins apply at boot)`;
    for (const dir of ["rx", "tx"]) {
      const s = document.querySelector(`[data-nic-effect="${n}/${dir}"]`);
      if (!s) continue;
      const us = i?.[`${dir}_moderation_us`];
      s.textContent = !i ? "applies when a NIC appears"
        : us == null ? (dir === "rx" ? "not on this NIC: ignored" : "no own TX interrupt here: ignored")
        : `in effect: ${us ? us + " µs" : "off"}`;
    }
  }
}
function fillForm(c) {
  lanName = c.network?.[0]?.name ?? "lan";
  for (const e of document.querySelectorAll("form.cfg [data-net]")) e.dataset.path = lanPath(e.dataset.net);
  for (const e of fields()) {
    // Left out of the config = the default: the first option, or
    // data-default (fields the config omits while they hold their default).
    const v = getp(c, e.dataset.path) ?? (e.type === "checkbox" && e.dataset.default ? e.dataset.default === "true" : e.dataset.default);
    if (e.type === "checkbox") e.checked = !!v;
    else if (e.tagName === "SELECT") e.value = v ?? e.options[0].value;
    else e.value = v ?? "";
  }
  const r = getp(c, lanPath("dhcp.range"));
  $("rlo").value = r ? r[0] : ""; $("rhi").value = r ? r[1] : "";
  const ls = getp(c, lanPath("dhcp.lease_secs"));
  $("lease").value = ls === undefined ? "" : +(ls / 3600).toFixed(4);
  $("ntp").value = (c.time?.ntp_servers ?? []).join(", ");
  $("dnsups").value = (c.dns?.upstreams ?? []).join(", ");
  $("dnsca").value = c.dns?.tls_ca ?? "";
  $("wsip").value = c.wan?.static?.ipv4 ?? "";
  $("wsgw").value = c.wan?.static?.gateway ?? "";
  $("wsdns").value = (c.wan?.static?.dns ?? []).join(", ");
  staticHead();
  (getp(c, lanPath("dhcp.static")) ?? []).forEach((s) => staticRow(s));
  pppoeVisibility();
  renderZones(c.zone ?? []);
  renderNets(c.network ?? []);
  refreshPortMenus();
  renderRules(c.firewall?.rule ?? []);
  renderFwds(c.firewall?.forward ?? []);
  renderRedirs(c.firewall?.redirect ?? []);
  renderRoutes(c.route ?? []);
  renderMdns(c.mdns?.reflect ?? []);
  renderHosts(c.dns?.host ?? []);
  renderWg(c.wireguard);
  renderBlock(c); // after renderWg: offers "wireguard" when it is on
  renderMdnsProxy(c.mdns?.proxy ?? []); // after renderWg: offers "wireguard" when it is on
  $("dnsdom").textContent = c.dns?.domain ?? "home.arpa";
}
function readForm() {
  const c = structuredClone(cfgOrig);
  // Lists edited on the Networks and Firewall pages first; the LAN page's
  // fields then apply to the first network.
  const nets = readNets();
  if (nets) c.network = [c.network[0], ...nets];
  const zones = readZones();
  if (zones.length) c.zone = zones; else delete c.zone;
  const rules = readRules();
  c.firewall = { ...(c.firewall ?? {}) };
  if (rules.length) c.firewall.rule = rules; else delete c.firewall.rule;
  const fwds = readFwds();
  if (fwds.length) c.firewall.forward = fwds; else delete c.firewall.forward;
  const redirs = readRedirs();
  if (redirs.length) c.firewall.redirect = redirs; else delete c.firewall.redirect;
  if (!Object.keys(c.firewall).length) delete c.firewall;
  const routes = readRoutes();
  if (routes.length) c.route = routes; else delete c.route;
  const md = readMdns(), mp = readMdnsProxy();
  c.mdns = { ...(c.mdns ?? {}) };
  if (md.length) c.mdns.reflect = md; else delete c.mdns.reflect;
  if (mp.length) c.mdns.proxy = mp; else delete c.mdns.proxy;
  if (!Object.keys(c.mdns).length) delete c.mdns;
  const wg = readWg();
  if (wg) c.wireguard = wg; else delete c.wireguard;
  const hs = readHosts();
  c.dns = { ...(c.dns ?? {}) };
  if (hs.length) c.dns.host = hs; else delete c.dns.host;
  readBlock(c);
  for (const e of fields()) {
    let v;
    if (e.type === "checkbox") v = e.checked;
    else if (e.type === "number") v = e.value.trim() === "" ? (e.hasAttribute("data-opt") ? undefined : NaN) : Number(e.value);
    else if (e.hasAttribute("data-secret")) v = e.value === "" ? undefined : e.value; // left out: the router keeps it
    else {
      v = e.value.trim();
      if (v === "" && e.hasAttribute("data-opt")) v = undefined; // optional: left out
    }
    setp(c, e.dataset.path, v);
  }
  const lo = $("rlo").value.trim(), hi = $("rhi").value.trim();
  setp(c, lanPath("dhcp.range"), lo || hi ? [lo, hi] : undefined);
  setp(c, lanPath("dhcp.lease_secs"), Math.round(Number($("lease").value) * 3600));
  setp(c, "time.ntp_servers", $("ntp").value.split(",").map((x) => x.trim()).filter((x) => x));
  const ups = $("dnsups").value.split(",").map((x) => x.trim()).filter((x) => x);
  setp(c, "dns.upstreams", ups.length ? ups : undefined);
  // [wan.static]: kept while another mode is chosen, left out when empty.
  const sip = $("wsip").value.trim(), sgw = $("wsgw").value.trim();
  const sdns = $("wsdns").value.split(",").map((x) => x.trim()).filter((x) => x);
  setp(c, "wan.static", sip || sgw || sdns.length ? { ipv4: sip, gateway: sgw, ...(sdns.length ? { dns: sdns } : {}) } : undefined);
  setp(c, "dns.tls_ca", $("dnsca").value.trim() ? $("dnsca").value.trim() + "\n" : undefined);
  if (!c.dns?.tls) setp(c, "dns.tls", undefined);
  if (c.dns?.views === "all") setp(c, "dns.views", undefined); // the default: left out
  const sts = readStatics();
  setp(c, lanPath("dhcp.static"), sts.length ? sts : undefined);
  // A new password only when both fields agree.
  const np = $("newpass").value, np2 = $("newpass2").value;
  if (np && np === np2) setp(c, "mgmt.password", np); else setp(c, "mgmt.password", undefined);
  $("passhint").textContent = np && np !== np2 ? "The two passwords differ."
    : "Stored as a salted PBKDF2 hash, never shown. Saving it ends every login session, this one too.";
  $("passhint").className = "hint" + (np && np !== np2 ? " warn" : "");
  return c;
}
// ---- Networks (docs/config-v2.md): the extra networks, one row each. The
// first network is the LAN page's. Row inputs carry data-key (not read
// generically) and a data-path for validation highlights.
const SERVICES = ["dhcp", "dns", "ntp", "ping", "mgmt", "mdns"];
const el = (tag, { dataset, style, ...props } = {}, kids = []) => {
  const e = Object.assign(document.createElement(tag), props);
  if (dataset) Object.assign(e.dataset, dataset);
  if (style) e.style.cssText = style;
  e.append(...kids);
  return e;
};
let netOrig = [];   // per row: the network as loaded (fields the page does not edit)
function zoneNames(zones = readZones()) {
  const v = ["lan", ...zones.map((z) => z.name).filter((n) => n && n !== "lan")];
  return v;
}
// The LAN ports a network may use: those this router has (status), plus
// any a network names (the same config boots on machines with fewer).
function lanPorts(extra) {
  const v = (st?.interfaces ?? []).map((i) => i.name).filter((n) => n.startsWith("lan"));
  if (!v.length) v.push("lan0");
  if (extra && !v.includes(extra)) v.push(extra);
  return v;
}
// The networks' port menus are built with the config, which may arrive
// before the first /api/status: then they hold only lan0 and their own
// port. Refill them in place when the LAN ports change, keeping each
// choice (also an unsaved one).
let portMenuKey = "";
function refreshPortMenus() {
  const key = lanPorts().join(",");
  if (key !== portMenuKey) {
    portMenuKey = key;
    for (const sel of document.querySelectorAll('#nets select[data-key="ports"]')) {
      const cur = sel.value;
      sel.replaceChildren(...lanPorts(cur).map((p) => el("option", { value: p, textContent: p })));
      sel.value = cur;
    }
  }
  // A network on a port this router lacks (the same config on another
  // machine, a NIC gone): kept, but not in use; the boot log says so too.
  const present = new Set((st?.interfaces ?? []).map((i) => i.name));
  for (const sel of document.querySelectorAll('#nets select[data-key="ports"]')) {
    const note = sel.parentElement?.querySelector("[data-port-note]");
    if (note) note.textContent = st && !present.has(sel.value) ? `no ${sel.value} on this router: not in use` : "";
  }
}
function renderNets(list) {
  const t = $("nets");
  t.replaceChildren(el("tr", {}, ["Name", "Port", "VLAN", "Router address / prefix", "Zone", "DHCP", "IPv6", "Clients", ""].map((h) => el("th", { textContent: h }))));
  const first = list[0];
  if (first) {
    t.append(el("tr", {}, [el("td", { textContent: first.name }), el("td", { textContent: (first.ports ?? ["lan0"]).join(", ") }), el("td", { textContent: first.vlan ? first.vlan : "untagged" }),
      el("td", { textContent: first.ipv4 }), el("td", { textContent: first.zone ?? "lan" }), el("td", { textContent: first.dhcp?.enabled === false ? "off" : "on" }),
      el("td", { textContent: first.ipv6 === false ? "off" : "on" }), el("td", { className: "num", dataset: { leases: first.name } }), el("td", {}, [el("a", { href: "#/lan", textContent: "Edit" })])]));
  }
  netOrig = list.slice(1).map((n) => structuredClone(n));
  list.slice(1).forEach((n, i) => netRow(n, i));
  renderNetStatus();
  renderRuleHits();
}
function netRow(n = {}, i = netOrig.length) {
  const tr = el("tr", { dataset: { orig: String(i) } });
  const inp = (key, props) => el("td", {}, [el("input", { value: n[key] ?? "", ...props, dataset: { key } })]);
  const zone = el("select", { dataset: { key: "zone" } });
  for (const z of zoneNames()) zone.append(el("option", { value: z, textContent: z }));
  if (n.zone && !zoneNames().includes(n.zone)) zone.append(el("option", { value: n.zone, textContent: n.zone }));
  zone.value = n.zone ?? "lan";
  // Routed ports: a network is on one LAN port (untagged or tagged there).
  const cur = (n.ports ?? ["lan0"])[0];
  const port = el("select", { dataset: { key: "ports" }, title: "The LAN port this network is on (tagged with its VLAN, or untagged)" });
  for (const p of lanPorts(cur)) port.append(el("option", { value: p, textContent: p }));
  port.value = cur;
  portMenuKey = "";
  const dhcp = el("input", { type: "checkbox", checked: n.dhcp?.enabled !== false, dataset: { key: "dhcp" } });
  const ipv6 = el("input", { type: "checkbox", checked: n.ipv6 !== false, dataset: { key: "ipv6" },
    title: "IPv6 on this network (its unique local and global /64s, router advertisements) while IPv6 is on under System; off = IPv4 only" });
  const detail = netDetail(n);
  const more = el("button", { type: "button", className: "plain", textContent: "DHCP…", title: "Pool, lease time, reservations, DNS domain",
    onclick: () => { detail.hidden = !detail.hidden; } });
  const rm = el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); detail.remove(); netPaths(); updatePending(); showLeases(); } });
  tr.append(inp("name", { placeholder: "guest", size: 10 }), el("td", {}, [port, el("div", { className: "warn", dataset: { portNote: "" } })]), inp("vlan", { type: "number", min: 1, max: 4094, placeholder: "20", size: 5 }),
    inp("ipv4", { placeholder: "10.20.0.1/24", size: 15 }), el("td", {}, [zone]), el("td", {}, [dhcp]), el("td", {}, [ipv6]),
    el("td", { className: "num", dataset: { leases: n.name ?? "" } }), el("td", {}, [more, rm]));
  $("nets").append(tr, detail);
  netPaths();
}
// A network's DHCP settings: pool, lease time, reservations (a row under
// the network's row, hidden until "DHCP…").
function netDetail(n) {
  const d = n.dhcp ?? {};
  const field = (dkey, label, v, props = {}) => el("label", {}, [label, el("input", { value: v ?? "", ...props, dataset: { dkey } })]);
  const statics = el("table", { className: "netstatics" });
  const head = el("tr", {}, ["MAC", "IP address", "Name", ""].map((h) => el("th", { textContent: h })));
  statics.append(head);
  const box = el("td", { colSpan: 9 }, [
    el("div", { className: "form" }, [
      field("lo", "Pool, first address (empty = automatic)", d.range?.[0], { placeholder: "automatic" }),
      field("hi", "Pool, last address", d.range?.[1], { placeholder: "automatic" }),
      field("lease", "Lease time, hours", d.lease_secs === undefined ? "" : +(d.lease_secs / 3600).toFixed(4), { type: "number", min: 0.02, step: "any", placeholder: "12" }),
      field("domain", "DNS domain (empty = the LAN page's)", n.domain, { placeholder: cfgOrig?.dns?.domain ?? "home.arpa" })]),
    el("div", { className: "hint", textContent: "Reservations: always the same address for a device." }), statics,
    el("div", { className: "row" }, [el("button", { type: "button", className: "plain", textContent: "Add reservation",
      onclick: () => { netStaticRow(statics, {}); netPaths(); updatePending(); } })])]);
  const tr = el("tr", { className: "netdetail", hidden: true }, [box]);
  (d.static ?? []).forEach((x) => netStaticRow(statics, x));
  return tr;
}
function netStaticRow(table, s) {
  const tr = el("tr");
  for (const [k, ph] of [["mac", "52:54:00:12:34:56"], ["ip", "10.20.0.10"], ["hostname", "name (optional)"]]) {
    tr.append(el("td", {}, [el("input", { value: s[k] ?? "", placeholder: ph, dataset: { skey: k } })]));
  }
  tr.append(el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); netPaths(); updatePending(); showLeases(); } })]));
  table.append(tr);
}
const netMainRows = () => [...$("nets").rows].slice(2).filter((tr) => tr.dataset.orig !== undefined);
function netPaths() {
  for (const tr of netMainRows()) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `network.${name}.${e.dataset.key === "dhcp" ? "dhcp.enabled" : e.dataset.key}`;
    const det = tr.nextElementSibling;
    if (!det?.classList.contains("netdetail")) continue;
    const dp = { lo: "dhcp.range[0]", hi: "dhcp.range[1]", lease: "dhcp.lease_secs", domain: "domain" };
    for (const e of det.querySelectorAll("[data-dkey]")) e.dataset.path = `network.${name}.${dp[e.dataset.dkey]}`;
    [...det.querySelectorAll(".netstatics tr")].slice(1).forEach((r, i) =>
      r.querySelectorAll("[data-skey]").forEach((e) => { e.dataset.path = `network.${name}.dhcp.static[${i}].${e.dataset.skey}`; }));
  }
}
function readNets() {
  if (!$("nets").rows.length) return null;
  return netMainRows().map((tr) => {
    const o = structuredClone(netOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    const vlan = v("vlan").value.trim();
    if (vlan === "" || Number(vlan) === 0) delete o.vlan; else o.vlan = Number(vlan);
    o.ipv4 = v("ipv4").value.trim();
    o.zone = v("zone").value;
    // lan0 is the default: left out unless the network named it.
    const port = v("ports").value;
    if (port === "lan0" && !(o.ports ?? []).length) delete o.ports; else o.ports = [port];
    o.dhcp = { ...(o.dhcp ?? {}) };
    if (v("dhcp").checked) delete o.dhcp.enabled; else o.dhcp.enabled = false;
    if (v("ipv6").checked) delete o.ipv6; else o.ipv6 = false;
    const det = tr.nextElementSibling;
    if (det?.classList.contains("netdetail")) {
      const dv = (k) => det.querySelector(`[data-dkey="${k}"]`).value.trim();
      if (dv("lo") || dv("hi")) o.dhcp.range = [dv("lo"), dv("hi")]; else delete o.dhcp.range;
      if (dv("lease")) o.dhcp.lease_secs = Math.round(Number(dv("lease")) * 3600);
      if (dv("domain")) o.domain = dv("domain"); else delete o.domain;
      const sts = [...det.querySelectorAll(".netstatics tr")].slice(1).map((r) => {
        const x = {};
        r.querySelectorAll("[data-skey]").forEach((e) => { if (e.value.trim()) x[e.dataset.skey] = e.value.trim(); });
        return x;
      }).filter((x) => Object.keys(x).length);
      if (sts.length) o.dhcp.static = sts; else delete o.dhcp.static;
    }
    if (!Object.keys(o.dhcp).length) delete o.dhcp;
    return o;
  });
}
function renderNetStatus() {
  const by = Object.fromEntries((st?.networks ?? []).map((n) => [n.name, n]));
  for (const td of document.querySelectorAll("#nets [data-leases]")) {
    const n = by[td.dataset.leases];
    td.textContent = !n ? "–" : n.dhcp ? String(n.leases) : "no DHCP";
  }
}
$("addnet").onclick = () => {
  const used = new Set([...(cfgOrig?.network ?? []).map((n) => n.vlan), ...(readNets() ?? []).map((n) => n.vlan)]);
  let vid = 20; while (used.has(vid)) vid += 10;
  netRow({ name: "", vlan: vid, ipv4: `10.${vid}.0.1/24`, zone: zoneNames().includes("guest") ? "guest" : "lan" });
  $("nets").rows[$("nets").rows.length - 1].querySelector('[data-key="name"]').focus();
  updatePending();
};
$("nets").addEventListener("input", netPaths);
$("nets").addEventListener("change", (ev) => {
  if (ev.target.dataset.key === "name") { renderMdns(readMdns()); renderMdnsProxy(readMdnsProxy()); renderBlocklists(readBlocklists()); }
  if (ev.target.dataset.key === "ports") refreshPortMenus();
});

// ---- Zones: the defined ones, editable; lan and wan are built in.
let zoneOrig = [];
function renderZones(list) {
  zoneOrig = list.map((z) => structuredClone(z));
  const t = $("zones");
  t.replaceChildren(el("tr", {}, ["Name", "To the router", "Still allowed", "May open connections to", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((z, i) => zoneRow(z, i, list));
}
function zoneRow(z, i, list) {
  const all = ["wan", ...zoneNames(list)];
  const tr = el("tr", { dataset: { orig: String(i) } });
  const name = el("input", { value: z.name ?? "", size: 10, placeholder: "guest", dataset: { key: "name" } });
  const input = el("select", { dataset: { key: "input" } }, ["accept", "drop", "reject"].map((p) => el("option", { value: p, textContent: p })));
  input.value = z.input ?? "accept";
  const boxes = (key, opts, on) => el("td", {}, [multiSelect({ key, items: opts.map((o) => [o, o]), chosen: on })]);
  const rm = el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); rezone(); } });
  tr.append(el("td", {}, [name]), el("td", {}, [input]), boxes("allow", SERVICES, z.allow ?? []),
    boxes("forward_to", all.filter((n) => n !== z.name), z.forward_to ?? ["wan"]), el("td", {}, [rm]));
  $("zones").append(tr);
  for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `zone.${z.name}.${e.dataset.key}`;
}
function readZones() {
  if (!$("zones").rows.length) return cfgOrig?.zone ?? [];
  return [...$("zones").rows].slice(1).map((tr) => {
    const o = structuredClone(zoneOrig[Number(tr.dataset.orig)] ?? {});
    const q = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = q("name").value.trim();
    o.input = q("input").value;
    const ticked = (k) => [...q(k).querySelectorAll("input:checked")].map((b) => b.value);
    o.allow = ticked("allow");
    if (!o.allow.length) delete o.allow;
    o.forward_to = ticked("forward_to");
    return o;
  });
}
// Zone names changed: rebuild the zone rows and the networks' zone menus.
function rezone() {
  const zs = readZones(), ns = readNets();
  renderZones(zs);
  if (ns) { renderNets([cfgOrig.network[0], ...ns]); refreshPortMenus(); }
  renderRules(readRules());
  renderRedirs(readRedirs());
  renderMdns(readMdns());
  renderMdnsProxy(readMdnsProxy());
  renderBlocklists(readBlocklists());
  updatePending();
}
$("addzone").onclick = () => {
  const zs = readZones();
  zs.push({ name: zs.some((z) => z.name === "guest") ? "" : "guest", input: "drop", allow: ["dhcp", "dns"], forward_to: ["wan"] });
  renderZones(zs);
  updatePending();
};
$("zones").addEventListener("change", (ev) => { if (ev.target.dataset.key === "name") rezone(); });

// ---- Rules: ordered; first match decides.
const PROTOS = ["any", "tcp", "udp", "tcp+udp", "icmp"];
let ruleOrig = [];
function renderRules(list) {
  ruleOrig = list.map((r) => structuredClone(r));
  const zs = ["wan", ...zoneNames()];
  const t = $("rules");
  t.replaceChildren(el("tr", {}, ["On", "Name", "From", "To", "Protocol", "Source", "Destination", "IPv6 host ID", "Port", "Action", "Hits", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const sel = (key, opts, v) => { const x = el("select", { dataset: { key } }, opts.map((o) => el("option", { value: o, textContent: o }))); x.value = v; return el("td", {}, [x]); };
    const inp = (key, v, ph, size) => el("td", {}, [el("input", { value: v ?? "", placeholder: ph, size, dataset: { key } })]);
    const move = (d) => () => { const rs = readRules(); const j = i + d; if (j < 0 || j >= rs.length) return; [rs[i], rs[j]] = [rs[j], rs[i]]; renderRules(rs); updatePending(); };
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      inp("name", r.name, "allow-printer", 10), sel("from", ["any", ...zs], r.from ?? "any"), sel("to", ["any", "router", ...zs], r.to ?? "any"),
      sel("proto", PROTOS, r.proto ?? "any"), inp("src", r.src, "any", 11), inp("dst", r.dst, "any", 11),
      el("td", {}, [el("input", { value: r.dst_iid ?? "", placeholder: "any", size: 10, title: "IPv6 only: the destination's interface identifier (low 64 bits, e.g. ::5054:ff:fe00:10), under any prefix: a pinhole that survives renumbering", dataset: { key: "dst_iid" } })]),
      inp("dst_port", r.dst_port, "any", 6),
      sel("action", ["accept", "drop", "reject"], r.action ?? "accept"), el("td", { className: "num", dataset: { hits: r.name ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "↑", title: "Move up", onclick: move(-1) }),
        el("button", { type: "button", className: "plain", textContent: "↓", title: "Move down", onclick: move(1) }),
        el("button", { type: "button", className: "plain", textContent: "✕", title: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  rulePaths();
  renderRuleHits();
}
function rulePaths() {
  for (const tr of [...$("rules").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `firewall.rule.${name}.${e.dataset.key}`;
  }
}
function readRules() {
  if (!$("rules").rows.length) return cfgOrig?.firewall?.rule ?? [];
  return [...$("rules").rows].slice(1).map((tr) => {
    const o = structuredClone(ruleOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    for (const k of ["from", "to", "action"]) o[k] = v(k).value;
    if (v("proto").value === "any") delete o.proto; else o.proto = v("proto").value;
    for (const k of ["src", "dst", "dst_iid", "dst_port"]) { const x = v(k).value.trim(); if (x) o[k] = x; else delete o[k]; }
    return o;
  });
}
function renderRuleHits() {
  const by = Object.fromEntries((st?.rules ?? []).map((r) => [r.name, r.hits]));
  for (const td of document.querySelectorAll("#rules [data-hits]")) td.textContent = td.dataset.hits in by ? n(by[td.dataset.hits]) : "–";
  const fb = Object.fromEntries((st?.forwards ?? []).map((r) => [r.name, r.hits]));
  for (const td of document.querySelectorAll("#fwds [data-fhits]")) td.textContent = td.dataset.fhits in fb ? n(fb[td.dataset.fhits]) : "–";
  const rb = Object.fromEntries((st?.redirects ?? []).map((r) => [r.name, r.hits]));
  for (const td of document.querySelectorAll("#redirs [data-rhits]")) td.textContent = td.dataset.rhits in rb ? n(rb[td.dataset.rhits]) : "–";
}
$("addrule").onclick = () => {
  const rs = readRules();
  rs.push({ name: "", from: zoneNames().includes("guest") ? "guest" : "lan", to: "router", proto: "tcp", dst_port: "80", action: "accept" });
  renderRules(rs);
  [...$("rules").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("rules").addEventListener("input", rulePaths);

// ---- Port forwards.
let fwdOrig = [];
function renderFwds(list) {
  fwdOrig = list.map((f) => structuredClone(f));
  const t = $("fwds");
  t.replaceChildren(el("tr", {}, ["On", "Name", "Protocol", "WAN port", "To", "Only from", "Hairpin", "Connections", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((f, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const inp = (key, v, ph, size) => el("td", {}, [el("input", { value: v ?? "", placeholder: ph, size, dataset: { key } })]);
    const proto = el("select", { dataset: { key: "proto" } }, ["tcp", "udp", "tcp+udp"].map((o) => el("option", { value: o, textContent: o })));
    proto.value = f.proto ?? "tcp";
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: f.enabled !== false, dataset: { key: "enabled" } })]),
      inp("name", f.name, "nas-https", 12), el("td", {}, [proto]), inp("wan_port", f.wan_port, "8443 or 8000-8010", 12),
      inp("to", f.to, "192.168.1.10:443", 18), inp("src", f.src, "anyone", 14),
      el("td", {}, [el("input", { type: "checkbox", checked: f.hairpin !== false, dataset: { key: "hairpin" } })]),
      el("td", { className: "num", dataset: { fhits: f.name ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  fwdPaths();
  renderRuleHits();
}
function fwdPaths() {
  for (const tr of [...$("fwds").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `firewall.forward.${name}.${e.dataset.key}`;
  }
}
function readFwds() {
  if (!$("fwds").rows.length) return cfgOrig?.firewall?.forward ?? [];
  return [...$("fwds").rows].slice(1).map((tr) => {
    const o = structuredClone(fwdOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    for (const k of ["enabled", "hairpin"]) { if (v(k).checked) delete o[k]; else o[k] = false; }
    if (v("proto").value === "tcp") delete o.proto; else o.proto = v("proto").value;
    o.wan_port = v("wan_port").value.trim();
    o.to = v("to").value.trim();
    const src = v("src").value.trim(); if (src) o.src = src; else delete o.src;
    return o;
  });
}
$("addfwd").onclick = () => {
  const fs = readFwds();
  fs.push({ name: "", wan_port: "", to: "" });
  renderFwds(fs);
  [...$("fwds").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("fwds").addEventListener("input", fwdPaths);

// ---- Static routes, and the routing table in use.
let routeOrig = [];
function renderRoutes(list) {
  routeOrig = list.map((r) => structuredClone(r));
  const t = $("routes");
  t.replaceChildren(el("tr", {}, ["On", "Name", "Destination", "Via router", "State", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const inp = (key, v, ph, size) => el("td", {}, [el("input", { value: v ?? "", placeholder: ph, size, dataset: { key } })]);
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      inp("name", r.name, "lab", 12), inp("dst", r.dst, "10.20.0.0/24", 18), inp("via", r.via, "192.168.1.2", 15),
      el("td", { dataset: { rstate: r.name ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  routePaths();
  renderRouteTable();
}
function routePaths() {
  for (const tr of [...$("routes").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `route.${name}.${e.dataset.key}`;
  }
}
function readRoutes() {
  if (!$("routes").rows.length) return cfgOrig?.route ?? [];
  return [...$("routes").rows].slice(1).map((tr) => {
    const o = structuredClone(routeOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    o.dst = v("dst").value.trim();
    o.via = v("via").value.trim();
    return o;
  });
}
function renderRouteTable() {
  const rs = st?.routes ?? [];
  $("rtab").innerHTML = rs.length
    ? "<tr><th>Destination</th><th>Via</th><th>Interface</th><th>Type</th><th>Route</th></tr>" +
      rs.map((r) => `<tr${r.active ? "" : " class=muted"}><td>${esc(r.dst === "0.0.0.0/0" || r.dst === "::/0" ? `default (${r.dst})` : r.dst)}</td><td>${esc(r.via ?? "direct")}</td><td>${esc(r.dev)}</td>` +
        `<td>${esc(r.kind)}${r.active ? "" : " (not in use)"}</td><td>${esc(r.name ?? "")}</td></tr>`).join("")
    : rows([["Routes", st ? "none (no address yet)" : "–"]]);
  const by = Object.fromEntries(rs.filter((r) => r.name).map((r) => [r.name, r]));
  for (const td of document.querySelectorAll("#routes [data-rstate]")) {
    const r = by[td.dataset.rstate];
    td.textContent = !r ? "–" : r.active ? `in use, via ${r.dev}`
      : r.dst.includes(":") ? "not in use: the router is in no network's unique local /64 (or IPv6 is off)"
      : "not in use: no network or WAN subnet holds the router";
  }
}
$("addroute").onclick = () => {
  const rs = readRoutes();
  rs.push({ name: "", dst: "", via: "" });
  renderRoutes(rs);
  [...$("routes").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("routes").addEventListener("input", routePaths);

// ---- Redirects: connections to outside servers, to a device inside.
let redirOrig = [];
function renderRedirs(list) {
  redirOrig = list.map((r) => structuredClone(r));
  const t = $("redirs");
  t.replaceChildren(el("tr", {}, ["On", "Name", "From zone", "Protocol", "Port", "To", "Connections", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const inp = (key, v, ph, size) => el("td", {}, [el("input", { value: v ?? "", placeholder: ph, size, dataset: { key } })]);
    const sel = (key, opts, v) => { const x = el("select", { dataset: { key } }, opts.map((o) => el("option", { value: o, textContent: o }))); x.value = v; return el("td", {}, [x]); };
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      inp("name", r.name, "ntp", 12), sel("from", ["any", ...zoneNames()], r.from ?? "any"),
      sel("proto", ["udp", "tcp", "tcp+udp"], r.proto ?? "udp"), inp("dst_port", r.dst_port, "123", 9),
      redirTo(inp("to", r.to, "router or 192.168.1.200", 18)), el("td", { className: "num", dataset: { rhits: r.name ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  redirPaths();
  renderRuleHits();
}
// "To": suggests router (the router's NTP server), else an address.
function redirTo(td) {
  td.firstChild.setAttribute("list", "redirto");
  return td;
}
function redirPaths() {
  for (const tr of [...$("redirs").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `firewall.redirect.${name}.${e.dataset.key}`;
  }
}
function readRedirs() {
  if (!$("redirs").rows.length) return cfgOrig?.firewall?.redirect ?? [];
  return [...$("redirs").rows].slice(1).map((tr) => {
    const o = structuredClone(redirOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    o.from = v("from").value;
    if (v("proto").value === "udp") delete o.proto; else o.proto = v("proto").value;
    o.dst_port = v("dst_port").value.trim();
    o.to = v("to").value.trim();
    return o;
  });
}
$("addredir").onclick = () => {
  const rs = readRedirs();
  rs.push({ name: rs.length ? "" : "ntp", from: "any", dst_port: "123", to: rs.length ? "" : "router" });
  renderRedirs(rs);
  [...$("redirs").rows].at(-1).querySelector('[data-key="to"]').focus();
  updatePending();
};
$("redirs").addEventListener("input", redirPaths);

// ---- mDNS across networks (docs/mdns.md): reflect rules, by network.
const MDNS_PRESETS = [
  ["AirPlay", ["_airplay._tcp", "_raop._tcp"]],
  ["Chromecast", ["_googlecast._tcp"]],
  ["Printers", ["_ipp._tcp", "_ipps._tcp", "_pdl-datastream._tcp", "_printer._tcp"]],
  ["Scanners", ["_uscan._tcp", "_uscans._tcp"]],
  ["HomeKit", ["_hap._tcp"]],
  // _http._tcp: devices without the native API announce only their web server.
  ["ESPHome", ["_esphomelib._tcp", "_http._tcp"]],
  ["Spotify Connect", ["_spotify-connect._tcp"]],
  ["File shares", ["_smb._tcp", "_afpovertcp._tcp"]],
];
let mdnsOrig = [];
// A rule's service types: the text field and a menu of common devices.
function serviceInput(services) {
  const svc = el("input", { value: (services ?? []).join(", "), placeholder: "_ipp._tcp, _airplay._tcp", size: 30, dataset: { key: "services" } });
  const preset = el("select", { title: "Add the service types of a common device" },
    [el("option", { value: "", textContent: "Add…" }), ...MDNS_PRESETS.map(([n]) => el("option", { value: n, textContent: n }))]);
  preset.onchange = () => {
    const p = MDNS_PRESETS.find(([n]) => n === preset.value);
    preset.value = "";
    if (!p) return;
    const have = svc.value.split(",").map((x) => x.trim()).filter((x) => x);
    svc.value = [...have, ...p[1].filter((x) => !have.includes(x))].join(", ");
    updatePending();
  };
  return [svc, preset];
}
// The networks of the working copy (the LAN page's first, then the others).
// ---- A drop-down of check boxes (UniFi-style) for every pick of several
// networks, zones or services, so they all look and work the same. items:
// [[value, label in the list, label on the button]]; a chosen value not
// among them stays, marked. empty: the button's text with nothing ticked;
// all: a footer link that clears the ticks (where none ticked means all),
// else "Select all" and "Clear". Reading: its data-key element's
// input[type=checkbox]:checked values. A tick, or a footer link, fires
// "change" on the form like any input.
function multiSelect({ key, items, chosen = [], empty = "None", all = "" }) {
  const have = new Set(items.map(([v]) => v));
  const gone = (v) => v === "wireguard" ? ["wireguard", "WireGuard peers (WireGuard off)", "WireGuard peers"] : [v, `${v} (gone)`, v];
  const list = [...items, ...chosen.filter((v) => !have.has(v)).map(gone)];
  const boxes = list.map(([v, text, short]) => el("label", { className: "check", dataset: { text: String(text).toLowerCase(), short: short ?? v } },
    [el("input", { type: "checkbox", value: v, checked: chosen.includes(v) }), text]));
  const nomatch = el("p", { textContent: "No match.", hidden: true });
  const search = el("input", { type: "search", placeholder: "Search", ariaLabel: "Search" });
  const pick = el("div", { className: "msel", dataset: { key } });
  const fire = () => { sync(); pick.dispatchEvent(new Event("change", { bubbles: true })); };
  const tick = (on) => { for (const b of boxes) b.firstChild.checked = on; fire(); };
  const link = (text, fn, title) => el("button", { type: "button", className: "msel-link", textContent: text, title: title ?? "", onclick: fn });
  const foot = el("div", { className: "msel-foot" }, all ? [link(all, () => { tick(false); open(false); btn.focus(); }, `Nothing ticked: ${all.toLowerCase()}`)]
    : [link("Select all", () => tick(true)), link("Clear", () => tick(false))]);
  const panel = el("div", { className: "msel-panel", hidden: true }, [search, el("div", { className: "msel-list" }, [...boxes, nomatch]), foot]);
  const shown = el("span");
  const btn = el("button", { type: "button", className: "msel-btn", ariaHasPopup: "true", ariaExpanded: "false" }, [shown]);
  pick.append(btn, panel);
  // Below the button, or above it when the window has no room below.
  const place = () => {
    const r = btn.getBoundingClientRect();
    panel.style.minWidth = `${Math.max(r.width, 200)}px`;
    const h = panel.offsetHeight, w = panel.offsetWidth;
    panel.style.left = `${Math.max(8, Math.min(r.left, innerWidth - w - 8))}px`;
    panel.style.top = `${innerHeight - r.bottom < h + 8 && r.top > h + 8 ? r.top - h - 4 : r.bottom + 4}px`;
  };
  const open = (yes) => {
    panel.hidden = !yes; btn.ariaExpanded = String(yes);
    if (yes) { search.value = ""; filter(); place(); search.focus({ preventScroll: true }); }
  };
  const filter = () => {
    const q = search.value.trim().toLowerCase();
    for (const b of boxes) b.hidden = !!q && !b.dataset.text.includes(q);
    nomatch.hidden = boxes.some((b) => !b.hidden);
  };
  const sync = () => {
    const on = boxes.filter((b) => b.firstChild.checked).map((b) => b.dataset.short);
    shown.textContent = on.length ? on.join(", ") : empty;
    shown.className = on.length ? "" : "none";
    btn.title = shown.textContent;
  };
  btn.onclick = () => open(panel.hidden);
  search.oninput = filter;
  panel.addEventListener("change", sync);
  pick.addEventListener("keydown", (e) => { if (e.key === "Escape" && !panel.hidden) { e.stopPropagation(); open(false); btn.focus(); } });
  pick.addEventListener("focusout", (e) => { if (e.relatedTarget && !pick.contains(e.relatedTarget)) open(false); });
  pick.msel = { open, place, disable: (d) => { btn.disabled = d; if (d) open(false); } };
  sync();
  return pick;
}
// A click outside an open picker closes it; a scroll or resize moves it
// along with its button.
document.addEventListener("click", (e) => {
  for (const m of document.querySelectorAll(".msel")) if (!m.contains(e.target) && !m.querySelector(".msel-panel").hidden) m.msel.open(false);
});
for (const ev of ["scroll", "resize"]) {
  addEventListener(ev, () => { for (const m of document.querySelectorAll(".msel")) if (!m.querySelector(".msel-panel").hidden) m.msel.place(); }, true);
}
// The networks as multiSelect items: "iot (VLAN 2)", and with peers the
// WireGuard peers.
function netItems(peers = false) {
  const rest = readNets() ?? (cfgOrig?.network ?? []).slice(1);
  const first = cfgOrig?.network?.[0];
  return [...[{ name: first?.name ?? "lan", vlan: first?.vlan }, ...rest].filter((n) => n.name)
    .map((n) => [n.name, `${n.name} (${n.vlan ? `VLAN ${n.vlan}` : "untagged"})`, n.name]),
    ...(peers ? [["wireguard", "WireGuard peers", "WireGuard peers"]] : [])];
}
function netNames() {
  const rest = readNets() ?? (cfgOrig?.network ?? []).slice(1);
  return [cfgOrig?.network?.[0]?.name ?? "lan", ...rest.map((n) => n.name)].filter((n) => n);
}
function renderMdns(list) {
  mdnsOrig = list.map((r) => structuredClone(r));
  const nets = netNames();
  const t = $("mdns");
  t.replaceChildren(el("tr", {}, ["On", "Name", "Services on", "Discoverable on", "Service types", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const from = el("select", { dataset: { key: "from" } }, nets.map((n) => el("option", { value: n, textContent: n })));
    if (r.from && !nets.includes(r.from)) from.append(el("option", { value: r.from, textContent: r.from + " (gone)" }));
    from.value = r.from ?? nets[0];
    const to = el("td", {}, [multiSelect({ key: "to", items: netItems(), chosen: r.to ?? [] })]);
    const [svc, preset] = serviceInput(r.services);
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      el("td", {}, [el("input", { value: r.name ?? "", placeholder: "iot-to-lan", size: 12, dataset: { key: "name" } })]),
      el("td", {}, [from]), to, el("td", {}, [svc, " ", preset]),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  mdnsPaths();
  renderMdnsStats();
}
function mdnsPaths() {
  for (const tr of [...$("mdns").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `mdns.reflect.${name}.${e.dataset.key}`;
  }
}
function readMdns() {
  if (!$("mdns").rows.length) return cfgOrig?.mdns?.reflect ?? [];
  return [...$("mdns").rows].slice(1).map((tr) => {
    const o = structuredClone(mdnsOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    o.from = v("from").value;
    o.to = [...v("to").querySelectorAll("input:checked")].map((b) => b.value);
    o.services = v("services").value.split(",").map((x) => x.trim()).filter((x) => x);
    return o;
  });
}
// Before saving: what the router would refuse (a zone without mdns) and
// what would not work (clients that cannot open connections to the
// devices found).
function renderMdnsWarn(c) {
  const defs = c.zone ?? [];
  const zone = (n) => defs.find((z) => z.name === n) ?? (n === "lan" ? { name: "lan", input: "accept", forward_to: ["wan"] } : null);
  const zoneOf = (net) => (c.network ?? []).find((x) => x.name === net)?.zone ?? "lan";
  const takesMdns = (zn) => { const z = zone(zn); return !z || (z.input ?? "accept") === "accept" || (z.allow ?? []).includes("mdns"); };
  const opens = (a, b) => a === b || (zone(a)?.forward_to ?? ["wan"]).includes(b)
    || (c.firewall?.rule ?? []).some((r) => r.enabled !== false && r.action === "accept" && (r.from === a || r.from === "any") && (r.to === b || r.to === "any"));
  const out = [];
  for (const r of c.mdns?.reflect ?? []) {
    if (r.enabled === false || !r.name) continue;
    for (const net of [r.from, ...(r.to ?? [])]) {
      if (net && !takesMdns(zoneOf(net))) out.push(`${r.name}: network ${net} is in zone ${zoneOf(net)}, which must allow mdns (the router refuses the save).`);
    }
    for (const t of r.to ?? []) {
      const a = zoneOf(t), b = zoneOf(r.from);
      if (!opens(a, b)) out.push(`${r.name}: devices on ${r.from} become visible on ${t}, but zone ${a} may not open connections to zone ${b}: add it to "May open connections to" or add an accept rule.`);
    }
  }
  $("mdnswarn").replaceChildren(...out.map((m) => el("p", { className: "hint warn", textContent: m })));
}
function renderMdnsStats() {
  const ms = st?.mdns ?? [];
  $("mdnsstats").replaceChildren(...(!ms.length ? [] : [
    el("tr", {}, ["Network", "Received", "Sent", "Filtered", "Duplicate", "Rate-limited", "Malformed", "Foreign", "Foreign address"].map((h, i) => el("th", { textContent: h, className: i ? "num" : "" }))),
    ...ms.map((m) => el("tr", {}, [el("td", { textContent: m.network }),
      ...["received", "sent", "filtered", "duplicate", "rate_limited", "malformed", "foreign", "foreign_addresses"].map((k) => el("td", { className: "num", textContent: n(m[k] ?? 0) }))])),
  ]));
}
$("addmdns").onclick = () => {
  const ms = readMdns(), nets = netNames();
  const from = nets.find((x) => x !== nets[0]) ?? nets[0];
  ms.push({ name: ms.some((m) => m.name === "printers") ? "" : "printers", from, to: [nets[0]].filter((x) => x !== from), services: ["_ipp._tcp", "_ipps._tcp"] });
  renderMdns(ms);
  [...$("mdns").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("mdns").addEventListener("input", mdnsPaths);

// ---- Browse over DNS (docs/mdns.md §9): [[mdns.proxy]], by name. "to"
// lists networks and, with WireGuard on, "wireguard" (its peers).
let mdnsProxyOrig = [];
// The domain a rule's services are browsed in, if its domain is empty.
function netDomain(c, net) {
  return ((c.network ?? []).find((x) => x.name === net)?.domain || c.dns?.domain || "home.arpa").toLowerCase();
}
function renderMdnsProxy(list) {
  mdnsProxyOrig = list.map((r) => structuredClone(r));
  const nets = netNames();
  const c = cfgOrig ? { ...cfgOrig, network: [cfgOrig.network[0], ...(readNets() ?? cfgOrig.network.slice(1))] } : {};
  const t = $("mdnsproxy");
  t.replaceChildren(el("tr", {}, ["On", "Name", "Services on", "Browsable from", "Service types", "Domain", ""].map((h) => el("th", { textContent: h, style: "white-space:nowrap" }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const from = el("select", { dataset: { key: "from" } }, nets.map((x) => el("option", { value: x, textContent: x })));
    if (r.from && !nets.includes(r.from)) from.append(el("option", { value: r.from, textContent: r.from + " (gone)" }));
    from.value = r.from ?? nets[0];
    const to = el("td", {}, [multiSelect({ key: "to", items: netItems($("wgon").checked), chosen: r.to ?? [] })]);
    const [svc, preset] = serviceInput(r.services);
    const dom = el("input", { value: r.domain ?? "", size: 16, dataset: { key: "domain" } });
    const ph = () => { dom.placeholder = netDomain(c, from.value); };
    from.addEventListener("change", ph);
    ph();
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      el("td", {}, [el("input", { value: r.name ?? "", placeholder: "iot-dns", size: 12, dataset: { key: "name" } })]),
      el("td", {}, [from]), to, el("td", {}, [svc, " ", preset]), el("td", {}, [dom]),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  mdnsProxyPaths();
  renderMdnsProxyStats();
}
function mdnsProxyPaths() {
  for (const tr of [...$("mdnsproxy").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `mdns.proxy.${name}.${e.dataset.key}`;
  }
}
function readMdnsProxy() {
  if (!$("mdnsproxy").rows.length) return cfgOrig?.mdns?.proxy ?? [];
  return [...$("mdnsproxy").rows].slice(1).map((tr) => {
    const o = structuredClone(mdnsProxyOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    o.from = v("from").value;
    o.to = [...v("to").querySelectorAll("input:checked")].map((b) => b.value);
    o.services = v("services").value.split(",").map((x) => x.trim()).filter((x) => x);
    const d = v("domain").value.trim();
    if (d) o.domain = d; else delete o.domain;
    return o;
  });
}
// Before saving: what the router refuses (the "from" zone without mdns,
// one domain for two networks) and what would not work (clients that
// cannot open connections to the devices found).
function renderMdnsProxyWarn(c) {
  const defs = c.zone ?? [];
  const zone = (zn) => defs.find((z) => z.name === zn) ?? (zn === "lan" ? { name: "lan", input: "accept", forward_to: ["wan"] } : null);
  const zoneOf = (net) => net === "wireguard" ? (c.wireguard?.zone ?? "lan") : (c.network ?? []).find((x) => x.name === net)?.zone ?? "lan";
  const takesMdns = (zn) => { const z = zone(zn); return !z || (z.input ?? "accept") === "accept" || (z.allow ?? []).includes("mdns"); };
  const opens = (a, b) => a === b || (zone(a)?.forward_to ?? ["wan"]).includes(b)
    || (c.firewall?.rule ?? []).some((r) => r.enabled !== false && r.action === "accept" && (r.from === a || r.from === "any") && (r.to === b || r.to === "any"));
  const out = [], owners = {}, blocked = new Map(); // "who\0from" -> [rule names, zone a, zone b]
  for (const r of c.mdns?.proxy ?? []) {
    if (r.enabled === false || !r.name) continue;
    if (r.from && !takesMdns(zoneOf(r.from))) out.push(`${r.name}: network ${r.from} is in zone ${zoneOf(r.from)}, which must allow mdns (the router refuses the save).`);
    const d = (r.domain || netDomain(c, r.from)).toLowerCase().replace(/\.$/, "");
    if (owners[d] && owners[d] !== r.from) out.push(`${r.name}: domain ${d} already holds the services of ${owners[d]}: give this rule a domain of its own (the router refuses the save).`);
    owners[d] ??= r.from;
    if ((r.to ?? []).includes("wireguard") && !c.wireguard) out.push(`${r.name}: WireGuard is off, so its peers cannot browse (the router refuses the save).`);
    for (const t of r.to ?? []) {
      const a = zoneOf(t), b = zoneOf(r.from);
      if (opens(a, b)) continue;
      const k = `${t}\0${r.from}`;
      if (!blocked.has(k)) blocked.set(k, [[], a, b]);
      blocked.get(k)[0].push(r.name);
    }
  }
  // One line per client network and source, naming every rule involved.
  for (const [k, [names, a, b]] of blocked) {
    const [t, from] = k.split("\0");
    const who = t === "wireguard" ? "WireGuard peers" : t;
    out.push(`${names.join(", ")}: ${who} can browse ${from}, but zone ${a} may not open connections to zone ${b}: add it to "May open connections to" or add an accept rule.`);
  }
  $("mdnsproxywarn").replaceChildren(...out.map((m) => el("p", { className: "hint warn", textContent: m })));
}
function renderMdnsProxyStats() {
  const p = st?.mdns_proxy;
  $("mdnsproxystats").replaceChildren(...(!p ? [] : [
    el("tr", {}, ["Questions", "Answered", "No data", "Waited", "Asked on the network", "Records", "Dropped (gone)", "Dropped (foreign address)"].map((h) => el("th", { textContent: h, className: "num" }))),
    el("tr", {}, ["queries", "answered", "no_data", "held", "mdns_queries", "records", "purged", "foreign_addresses"].map((k) => el("td", { className: "num", textContent: n(p[k] ?? 0) }))),
  ]));
}
$("addmdnsproxy").onclick = () => {
  const ms = readMdnsProxy(), nets = netNames();
  const from = nets.find((x) => x !== nets[0]) ?? nets[0];
  const to = [nets[0], ...($("wgon").checked ? ["wireguard"] : [])].filter((x) => x !== from);
  ms.push({ name: ms.some((m) => m.name === "printers-dns") ? "" : "printers-dns", from, to, services: ["_ipp._tcp", "_ipps._tcp"] });
  renderMdnsProxy(ms);
  [...$("mdnsproxy").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("mdnsproxy").addEventListener("input", mdnsProxyPaths);

// ---- Local DNS names (docs/dns-views.md): [[dns.host]], by index (as the
// router's validation names them: dns.host[2].name).
let hostsOrig = [];
function renderHosts(list) {
  hostsOrig = list.map((h) => structuredClone(h));
  const t = $("dnshosts");
  t.replaceChildren(el("tr", {}, ["Name", "Address", "Answered to", "Hits", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((h, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const to = el("td", {}, [multiSelect({ key: "networks", items: netItems(), chosen: h.networks ?? [], empty: "By DNS views", all: "By DNS views" })]);
    tr.append(el("td", {}, [el("input", { value: h.name ?? "", placeholder: "nas", size: 22, dataset: { key: "name" } })]),
      el("td", {}, [el("input", { value: h.ip ?? "", placeholder: "192.168.1.10", size: 14, dataset: { key: "ip" } })]),
      to,
      el("td", { className: "num", dataset: { hhits: `${(h.name ?? "").toLowerCase()}|${h.ip ?? ""}` } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); hostPaths(); updatePending(); } })]));
    t.append(tr);
  });
  hostPaths();
  renderHostHits();
}
// Queries each saved name answered (/api/status dns.hosts), by name and
// address as saved; "–" for names not saved yet.
function renderHostHits() {
  const by = Object.fromEntries((st?.dns?.hosts ?? []).map((h) => [`${h.name.toLowerCase()}|${h.ip}`, h.hits]));
  for (const td of document.querySelectorAll("#dnshosts [data-hhits]")) td.textContent = td.dataset.hhits in by ? n(by[td.dataset.hhits]) : "–";
}
function hostPaths() {
  [...$("dnshosts").rows].slice(1).forEach((tr, i) => {
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `dns.host[${i}].${e.dataset.key}`;
  });
}
function readHosts() {
  if (!$("dnshosts").rows.length) return cfgOrig?.dns?.host ?? [];
  return [...$("dnshosts").rows].slice(1).map((tr) => {
    const o = structuredClone(hostsOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    o.ip = v("ip").value.trim();
    const ns = [...v("networks").querySelectorAll("input:checked")].map((b) => b.value);
    if (ns.length) o.networks = ns; else delete o.networks;
    return o;
  });
}
// Before saving: names outside the local domains override public names.
function renderHostWarn(c) {
  const doms = [c.dns?.domain ?? "home.arpa", ...(c.network ?? []).map((x) => x.domain).filter((d) => d)].map((d) => d.toLowerCase());
  const out = [];
  for (const h of c.dns?.host ?? []) {
    const name = (h.name ?? "").toLowerCase();
    if (!name.includes(".") || doms.some((d) => name === d || name.endsWith("." + d))) continue;
    out.push(h.networks?.length
      ? `${h.name}: not in a local domain, so it overrides the public name on ${h.networks.join(", ")}. Devices that check DNSSEC for it refuse the local answer.`
      : `${h.name}: not in a local domain, so it overrides a public name: check the networks that get it (the router refuses it for everyone).`);
  }
  $("dnshostwarn").replaceChildren(...out.map((m) => el("p", { className: "hint warn", textContent: m })));
}
$("adddnshost").onclick = () => {
  const hs = readHosts();
  hs.push({ name: "", ip: "" });
  renderHosts(hs);
  [...$("dnshosts").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};

// Zone matrix of the working copy: who may open connections to whom.
function renderMatrix(c) {
  const defs = c.zone ?? [];
  const zone = (n) => n === "wan" ? { name: "wan", input: "drop", forward_to: [] }
    : defs.find((z) => z.name === n) ?? (n === "lan" ? { name: "lan", input: "accept", forward_to: ["wan"] } : null);
  const names = ["wan", ...zoneNames(defs)];
  const used = (n) => n === "wan" || (c.network ?? []).some((x) => (x.zone ?? "lan") === n);
  const head = el("tr", {}, [el("th", { textContent: "From \\ to" }), ...names.map((n) => el("th", { textContent: n })), el("th", { textContent: "Router itself" })]);
  const body = names.map((from) => {
    const z = zone(from) ?? { forward_to: [] };
    const cells = names.map((to) => {
      if (from === to) return el("td", { className: "muted", textContent: from === "wan" ? "–" : "same zone" });
      const ok = (z.forward_to ?? ["wan"]).includes(to);
      return el("td", {}, [el("span", { className: "pill " + (ok ? "ok" : "bad"), textContent: ok ? "allow" : "drop" }), to === "wan" && ok ? " NAT" : ""]);
    });
    const inp = from === "wan" ? "replies to the router's own clients"
      : (z.input ?? "accept") === "accept" ? "everything" : (z.allow?.length ? "only " + z.allow.join(", ") : "nothing");
    const nets = (c.network ?? []).filter((x) => (x.zone ?? "lan") === from).map((x) => x.name);
    return el("tr", { className: used(from) ? "" : "muted" }, [el("th", { textContent: from + (nets.length ? ` (${nets.join(", ")})` : from === "wan" ? "" : " (no network)") }), ...cells, el("td", { textContent: inp })]);
  });
  $("zmatrix").replaceChildren(head, ...body);
}

// path → shown value; arrays of plain values stay one entry, entries with
// a name are named by it (as in the router's validation messages).
const KEYED = ["network", "zone", "route", "firewall.rule", "firewall.forward", "firewall.redirect", "mdns.reflect", "mdns.proxy"];
// Keyed lists whose order matters (first match wins): the order is one more entry.
const ORDERED = ["firewall.rule"];
function flatten(o, pre = "", out = {}, named = false) {
  if (Array.isArray(o) && o.some((x) => x && typeof x === "object")) {
    const byName = KEYED.includes(pre);
    if (byName && ORDERED.includes(pre)) out[`${pre}[order]`] = o.map((x) => x?.name).join(", ");
    o.forEach((x, i) => flatten(x, byName ? `${pre}.${x?.name}` : `${pre}[${i}]`, out, byName));
  } else if (o && typeof o === "object" && !Array.isArray(o)) {
    for (const [k, v] of Object.entries(o)) if (!(named && k === "name")) flatten(v, pre ? `${pre}.${k}` : k, out);
  }
  else if (o !== undefined) out[pre] = Array.isArray(o) ? o.join(", ") : String(o);
  return out;
}
function changes() {
  if (!cfgBase) return [];
  const a = flatten(cfgBase), b = flatten(readForm()), out = [];
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
    if (k === "version" || a[k] === b[k]) continue;
    out.push({ path: k, old: a[k], new: k === "wan.pppoe.password" || k === "mgmt.password" ? "(new password)" : b[k] });
  }
  return out;
}
function updatePending() {
  const ch = changes();
  if (cfgOrig) { const c = readForm(); renderMatrix(c); renderMdnsWarn(c); renderMdnsProxyWarn(c); renderHostWarn(c); }
  $("pending").hidden = !ch.length && !$("pmsg").textContent;
  $("pcount").textContent = ch.length ? `${ch.length} unsaved change${ch.length > 1 ? "s" : ""}` : "";
  const blocked = !st?.store ? "no store: changes cannot be saved" : st?.trial ? "confirm or revert the trial first"
    : st?.image?.trial ? "confirm or revert the trial kernel first" : !authAvailable ? "read-only: boot with mgmt_pass=" : "";
  $("save").disabled = $("rsave").disabled = !ch.length || !!blocked;
  $("save").title = blocked;
  // Mark changed fields and the pages that hold them.
  const paths = new Set(ch.map((c) => c.path));
  for (const e of cfgFields()) {
    const p = e.dataset.path;
    e.classList.toggle("changed", [...paths].some((x) => x === p || x.startsWith(p + ".") || x.startsWith(p + "[")));
  }
  const pages = new Set(ch.map((c) => pageOf(c.path)));
  for (const a of document.querySelectorAll("nav a")) {
    const pg = a.getAttribute("href").replace(/^#\/?/, "");
    let m = a.querySelector(".mark");
    if (pages.has(pg) && pg) { if (!m) { m = document.createElement("span"); m.className = "mark"; m.textContent = "●"; m.title = "unsaved changes"; a.append(m); } }
    else if (m) m.remove();
  }
}
const pSay = (t, err) => { $("pmsg").textContent = t; $("pmsg").className = "msg" + (err ? " err" : ""); updatePending(); };
document.addEventListener("input", (ev) => { if (ev.target.closest("form.cfg")) { if ($("pmsg").className.includes("err")) pSay(""); updatePending(); } });
document.addEventListener("change", (ev) => { if (ev.target.closest("form.cfg")) updatePending(); });
for (const f of document.querySelectorAll("form.cfg")) f.onsubmit = (ev) => ev.preventDefault();
function pppoeVisibility() { $("pppoefields").hidden = $("wanmode").value !== "pppoe"; $("staticfields").hidden = $("wanmode").value !== "static"; }
$("wanmode").addEventListener("change", pppoeVisibility);

function markIssues(issues) {
  document.querySelectorAll("form.cfg .bad").forEach((e) => e.classList.remove("bad"));
  for (const x of issues) {
    for (const e of cfgFields()) {
      const p = e.dataset.path;
      if (x.path === p || x.path.startsWith(p + ".") || x.path.startsWith(p + "[") || p.startsWith(x.path + ".")) e.classList.add("bad");
    }
  }
  // A problem in a network's DHCP panel: show the panel.
  for (const tr of document.querySelectorAll("tr.netdetail")) if (tr.querySelector(".bad")) tr.hidden = false;
}
async function loadConfig() {
  try {
    const { r, j } = await api("GET", "/api/config.json");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    cfgOrig = j;
    fillForm(cfgOrig); markIssues([]);
    cfgBase = readForm(); // what the forms make of the saved config
    updatePending();
  } catch (e) { pSay("Could not load the configuration: " + e, true); }
}
function showReview(issues = []) {
  const ch = changes();
  $("issues").innerHTML = issues.length ? "Not saved:<br>" + issues.map((x) =>
    `<a href="#/${pageOf(x.path)}" data-close>${esc(x.path)}</a>: ${esc(x.msg)}`).join("<br>") : "";
  $("difftab").innerHTML = ch.length ? "<tr><th>Setting</th><th>Saved</th><th>New</th></tr>" + ch.map((c) =>
    `<tr><td><a href="#/${pageOf(c.path)}" data-close>${esc(c.path)}</a></td><td class="old">${esc(c.old ?? "(default)")}</td><td class="new">${esc(c.new ?? "(default)")}</td></tr>`).join("")
    : "<tr><td>No changes.</td></tr>";
  if (!$("reviewdlg").open) $("reviewdlg").showModal();
}
$("reviewdlg").onclick = (ev) => { if (ev.target.hasAttribute?.("data-close")) $("reviewdlg").close(); };
$("review").onclick = () => showReview();
$("newreload").onclick = () => location.reload();
$("rclose").onclick = () => $("reviewdlg").close();
$("discard").onclick = async () => {
  if (changes().length && !(await ask("Discard changes?", "All unsaved changes on every page are lost.", "Discard", true))) return;
  pSay(""); loadConfig();
};
async function postConfig(body, type) {
  if (!(await ensureLogin())) return false;
  markIssues([]);
  pSay("Saving…");
  let r, j;
  try { ({ r, j } = await api("POST", "/api/config", { body, type })); }
  catch (e) { pSay("Request failed: " + e, true); return false; }
  if (!j.ok) {
    markIssues(j.issues ?? []);
    if (j.issues?.length) { pSay(`Not saved (${r.status}): ${j.issues.length} problem(s), see Review.`, true); showReview(j.issues); }
    else pSay(`Not saved (${r.status}): ${j.error}`, true);
    return false;
  }
  if (j.reboot) savedReboot = true;
  if (j.reboot && !j.trial) {
    pSay(`${j.detail}. The networks change: the router is back in a few seconds.`);
  } else if (j.trial) {
    pSay(`${j.detail}. This change boots as a trial. The router's LAN address is now ${j.lan}: ` +
      `open http://${j.lan}/ (renew your DHCP lease if needed) and press Confirm within ${j.confirm_within_s} s, ` +
      "or the router goes back to the previous configuration.");
  } else {
    const pwChanged = changes().some((c) => c.path === "mgmt.password");
    pSay(`${j.detail[0].toUpperCase() + j.detail.slice(1)}: in effect now.` + (pwChanged ? " The password changed: log in again with the new one." : ""));
    if (pwChanged) { $("newpass").value = ""; $("newpass2").value = ""; setToken(null); lock("The password changed: log in with the new one."); }
    setTimeout(() => { if (!changes().length) pSay(""); }, 6000);
    await loadConfig(); refresh();
  }
  return true;
}
const saveNow = () => { if ($("reviewdlg").open) $("reviewdlg").close(); if (cfgOrig && changes().length) postConfig(JSON.stringify(readForm()), "application/json"); };
$("save").onclick = saveNow;
$("rsave").onclick = saveNow;

// Boot arguments win over the stored config: say so at each field they
// set (the form shows the stored value).
function showOverrides(ov) {
  $("effective").hidden = !Object.keys(ov).length;
  document.querySelectorAll("form.cfg .ovr").forEach((e) => e.remove());
  for (const [path, kv] of Object.entries(ov)) {
    const el = document.querySelector(`form.cfg [data-path="${path}"]`);
    const label = el && el.closest("label");
    if (!label) continue;
    const note = document.createElement("span");
    note.className = "ovr";
    note.textContent = `In effect: boot argument ${kv} (overrides the saved value)`;
    label.append(note);
  }
}
$("effective").onclick = async () => {
  try {
    const { r, j: eff } = await api("GET", "/api/config/effective.json");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    fillForm(eff); markIssues([]); updatePending();
    $("bkmsg").textContent = "The forms now hold the values in effect. Save them, then remove the boot arguments marked in red.";
  } catch (e) { $("bkmsg").textContent = "Could not load the values in effect: " + e; }
};
$("addstatic").onclick = () => { staticRow(); updatePending(); };
// Not a plain link: a navigation carries no session token (it lives in
// localStorage), so the router would answer 401 and the browser would show
// its own Basic login.
$("export").onclick = async (ev) => {
  ev.preventDefault();
  $("bkmsg").textContent = "";
  try {
    const { r, j } = await api("GET", "/api/config", { raw: true });
    if (!r.ok) { $("bkmsg").textContent = `Export failed (HTTP ${r.status})`; return; }
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([j], { type: "application/toml" }));
    a.download = "config.toml";
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  } catch (e) { $("bkmsg").textContent = "Export failed: " + e.message; }
};
$("import").onchange = async () => {
  const f = $("import").files[0];
  $("import").value = "";
  if (!f || !(await ask("Import configuration?", `Replace the whole configuration with ${f.name}? Changes to the LAN address or management boot as a trial.`, "Import"))) return;
  $("bkmsg").textContent = "";
  if (await postConfig(await f.text(), "application/toml")) $("bkmsg").textContent = `${f.name} imported.`;
};

// ================= Trials, firmware, reboot =================
async function trialOp(what, base, msg) {
  if (!(await ensureLogin())) return;
  $(msg).textContent = "…";
  try {
    const { r, j } = await api("POST", base + what);
    $(msg).textContent = j.ok ? j.detail : `Refused (${r.status}): ${j.error}`;
    refresh();
  } catch (e) { $(msg).textContent = "Request failed: " + e; }
}
$("confirm").onclick = () => trialOp("confirm", "/api/config/", "trialmsg");
$("revert").onclick = async () => { if (await ask("Revert?", "Go back to the previous configuration and reboot?", "Revert and reboot", true)) trialOp("revert", "/api/config/", "trialmsg"); };
$("kconfirm").onclick = () => trialOp("confirm", "/api/upgrade/", "ktrialmsg");
$("krevert").onclick = async () => { if (await ask("Roll back?", "Go back to the previous kernel and reboot?", "Roll back and reboot", true)) trialOp("revert", "/api/upgrade/", "ktrialmsg"); };
const say = (t) => { $("msg").textContent = t; };
$("persist").onchange = () => { $("cmd").disabled = $("persist").checked; };
$("go").onclick = async () => {
  const f = $("file").files[0];
  if (!f) return say("Choose a kernel ELF first.");
  const persist = $("persist").checked;
  if (!(await ask("Upgrade?", persist ? `Store ${f.name} as a trial kernel and reboot into it? Confirm it afterwards, or the router rolls back.`
    : `Start ${f.name} in RAM now? A power cycle boots the stored kernel again.`, "Upload and start"))) return;
  if (!(await ensureLogin())) return;
  const headers = {};
  if (!persist && $("cmd").value.trim()) headers["X-Cmdline"] = $("cmd").value.trim();
  say(`Uploading ${n(f.size)} bytes…`);
  try {
    const { r, j } = await api("POST", persist ? "/api/upgrade/persist" : "/api/upgrade", { body: f, headers });
    if (!j.ok) return say(`Refused (${r.status}): ${j.error}`);
    say(`Accepted: ${j.detail}\nStarting the new kernel; this page reconnects by itself.`);
  } catch (e) { say("Upload failed: " + e); }
};
$("reboot").onclick = async () => {
  if (!(await ask("Reboot?", "Reboot the router now? The network is down for a few seconds.", "Reboot", true))) return;
  if (!(await ensureLogin())) return;
  try {
    const { r, j } = await api("POST", "/api/reboot");
    say(j.ok ? "Rebooting…" : `Refused (${r.status}): ${j.error}`);
  } catch (e) { say("Request failed: " + e); }
};

// ================= Logs =================
let logText = "", logTimer = null;
function showLog(keepTop) {
  const q = $("logq").value.trim().toLowerCase();
  const lines = logText.split("\n");
  const shown = q ? lines.filter((x) => x.toLowerCase().includes(q)) : lines;
  const pre = $("logtext"), atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
  const fromEnd = pre.scrollHeight - pre.scrollTop;
  pre.textContent = shown.join("\n");
  if (keepTop) pre.scrollTop = pre.scrollHeight - fromEnd; // older lines came in above
  else if (atEnd || !q) pre.scrollTop = pre.scrollHeight;
}
// The log saved on the data partition (docs/data-partition.md §7): pages of
// about 128 KiB, newest first; "Older" adds the one before, above. Read
// from disk on request only (no following).
let diskOlder = null, diskBytes = 0;
async function loadDiskLog(older) {
  const { r, j } = await api("GET", "/api/log/disk" + (older ? `?before=${diskOlder}` : ""));
  if (!r.ok) { $("loginfo").textContent = `Not available (${r.status}): ${j.error}`; logText = ""; showLog(); $("logolder").hidden = true; return; }
  logText = older ? j.text + logText : j.text;
  diskBytes = older ? diskBytes + j.text.length : j.text.length;
  diskOlder = j.older;
  $("logolder").hidden = diskOlder == null;
  $("loginfo").textContent = `Saved on the data partition: ${n(diskBytes)} bytes shown` + (diskOlder == null ? ", all there is" : "; Older loads more")
    + ". Times are UTC where the router knew the time when it saved them, else uptime. Saved every 5 minutes (sooner when busy) and before a reboot or an upgrade.";
  showLog(older);
}
$("logolder").onclick = async () => { try { await loadDiskLog(true); } catch (e) { $("loginfo").textContent = "Request failed: " + e; } };
async function loadLog() {
  clearTimeout(logTimer);
  if (page !== "logs") return;
  if (!authAvailable) { $("loginfo").textContent = "The log needs a login, and logins are disabled (boot with mgmt_pass=…)."; return; }
  try {
    const which = $("logwhich").value, boot = which === "boot", prev = which === "prev";
    $("logolder").hidden = true;
    if (which === "disk") { await loadDiskLog(false); return; }
    const { r, j } = await api("GET", boot ? "/api/log/boot" : prev ? "/api/log/prev" : "/api/log");
    if (r.ok) {
      logText = j.off || (prev && j.state !== "ok") ? "" : j.text;
      $("loginfo").textContent = prev
        ? "Previous boot: " + j.summary + (j.fatal ? `. Fatal report: ${j.fatal}` : "")
        : boot
        ? (j.off ? "No boot log (boot argument bootlog=0)."
          : (j.took_ms == null ? "Boot log, still booting" : `Boot log: ${(j.took_ms / 1000).toFixed(3)} s to the CLI`)
            + `, ${n(j.text.length)} bytes` + (j.dropped ? `; ${n(j.dropped)} later lines not kept (32 KiB kept)` : ""))
        : `RAM log, ${n(j.text.length)} bytes` + (j.dropped ? `; ${n(j.dropped)} older lines dropped (64 KiB kept)` : "")
          + (j.ram ? "" : "; also on the serial console (boot argument log=console)");
      showLog();
    } else $("loginfo").textContent = `Refused (${r.status}): ${j.error}`;
  } catch (e) { $("loginfo").textContent = "Request failed: " + e; }
  if ($("logfollow").checked) logTimer = setTimeout(loadLog, 3000);
}
$("logq").oninput = showLog;
$("logload").onclick = loadLog;
$("logfollow").onchange = loadLog;
$("logwhich").onchange = () => { $("logtext").scrollTop = 0; loadLog(); };

// Start: ask whether there is a password (retrying while the router does
// not answer), then the login screen or the page.
(async () => {
  for (;;) {
    try {
      const r = await fetch("/api/info", { cache: "no-store" });
      authAvailable = !!(await r.json()).auth;
      break;
    } catch { $("gatemsg").textContent = "The router does not answer. This page keeps trying."; }
    await new Promise((res) => setTimeout(res, 2000));
  }
  showLogin();
  if (authAvailable && !token) await lock();
  else unlock();
  route();
  loadConfig();
  refresh();
  setInterval(refresh, 2000);
})();

// ---- WireGuard keys in the browser (docs/wireguard.md §7): X25519 (RFC
// 7748) over BigInt, since WebCrypto's X25519 needs a secure context and
// this page is plain HTTP on the LAN. Not constant time: it runs once per
// new peer, in the admin's own browser.
const X_P = 2n ** 255n - 19n;
const xmod = (a) => { const r = a % X_P; return r >= 0n ? r : r + X_P; };
function xpow(b, e) { let r = 1n; b = xmod(b); while (e > 0n) { if (e & 1n) r = r * b % X_P; b = b * b % X_P; e >>= 1n; } return r; }
function x25519(k, u) {
  const kc = Uint8Array.from(k); kc[0] &= 248; kc[31] &= 127; kc[31] |= 64;
  let s = 0n; for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(kc[i]);
  let x1 = 0n; for (let i = 31; i >= 0; i--) x1 = (x1 << 8n) | BigInt(i === 31 ? u[i] & 127 : u[i]);
  let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
  for (let t = 254; t >= 0; t--) {
    const kt = (s >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    swap = kt;
    const A = xmod(x2 + z2), AA = A * A % X_P, B = xmod(x2 - z2), BB = B * B % X_P, E = xmod(AA - BB);
    const C = xmod(x3 + z3), D = xmod(x3 - z3), DA = D * A % X_P, CB = C * B % X_P;
    x3 = xmod((DA + CB) ** 2n); z3 = xmod(x1 * xmod((DA - CB) ** 2n)); x2 = AA * BB % X_P; z2 = xmod(E * xmod(AA + 121665n * E));
  }
  if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  let r = x2 * xpow(z2, X_P - 2n) % X_P;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) { out[i] = Number(r & 255n); r >>= 8n; }
  return out;
}
const b64bytes = (bytes) => btoa(String.fromCharCode(...bytes));
// A key pair as `wg genkey | wg pubkey` would make it (clamped private key).
function wgKeyPair() {
  const k = crypto.getRandomValues(new Uint8Array(32));
  k[0] &= 248; k[31] = (k[31] & 127) | 64;
  const nine = new Uint8Array(32); nine[0] = 9;
  return { priv: b64bytes(k), pub: b64bytes(x25519(k, nine)) };
}

// ---- QR code (ISO/IEC 18004; after Nayuki's reference design): byte
// mode, error correction M, the smallest version that fits, the mask with
// the lowest penalty. For the peer's config, so a phone's WireGuard app can
// scan it.
const QR_ECC_M = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28];
const QR_BLOCKS_M = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49];
function qrRawModules(v) {
  let r = (16 * v + 128) * v + 64;
  if (v >= 2) { const n = Math.floor(v / 7) + 2; r -= (25 * n - 10) * n - 55; if (v >= 7) r -= 36; }
  return r;
}
const qrDataCodewords = (v) => Math.floor(qrRawModules(v) / 8) - QR_ECC_M[v] * QR_BLOCKS_M[v];
function qrMul(x, y) { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11d); z ^= ((y >>> i) & 1) * x; } return z & 255; }
function qrRsDivisor(n) {
  const r = new Array(n).fill(0); r[n - 1] = 1; let root = 1;
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < n; j++) { r[j] = qrMul(r[j], root); if (j + 1 < n) r[j] ^= r[j + 1]; }
    root = qrMul(root, 2);
  }
  return r;
}
function qrRsRemainder(data, div) {
  const r = div.map(() => 0);
  for (const b of data) {
    const f = b ^ r.shift(); r.push(0);
    div.forEach((c, i) => { r[i] ^= qrMul(c, f); });
  }
  return r;
}
function qrAlignment(v) {
  if (v === 1) return [];
  const n = Math.floor(v / 7) + 2, step = v === 32 ? 26 : Math.ceil((v * 4 + 4) / (n * 2 - 2)) * 2;
  const r = [6];
  for (let pos = v * 4 + 10; r.length < n; pos -= step) r.splice(1, 0, pos);
  return r;
}
function qrEncode(text) {
  const bytes = [...new TextEncoder().encode(text)];
  let v = 1;
  for (; v <= 40; v++) if (4 + (v < 10 ? 8 : 16) + bytes.length * 8 <= qrDataCodewords(v) * 8) break;
  if (v > 40) throw new Error("too long for a QR code");
  const bits = [];
  const put = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  put(4, 4); put(bytes.length, v < 10 ? 8 : 16); bytes.forEach((b) => put(b, 8));
  const cap = qrDataCodewords(v) * 8;
  put(0, Math.min(4, cap - bits.length));
  put(0, (8 - bits.length % 8) % 8);
  for (let pad = 0xec; bits.length < cap; pad ^= 0xec ^ 0x11) put(pad, 8);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  // Blocks, their error correction, interleaved.
  const nb = QR_BLOCKS_M[v], ecl = QR_ECC_M[v], raw = Math.floor(qrRawModules(v) / 8);
  const nShort = nb - raw % nb, shortLen = Math.floor(raw / nb), div = qrRsDivisor(ecl);
  const blocks = [];
  for (let i = 0, k = 0; i < nb; i++) {
    const d = data.slice(k, k + shortLen - ecl + (i < nShort ? 0 : 1)); k += d.length;
    const e = qrRsRemainder(d, div);
    if (i < nShort) d.push(0);
    blocks.push(d.concat(e));
  }
  const cw = [];
  for (let i = 0; i < blocks[0].length; i++) blocks.forEach((b, j) => { if (i !== shortLen - ecl || j >= nShort) cw.push(b[i]); });
  // The matrix: function patterns, then the codewords, then the mask.
  const size = v * 4 + 17;
  const m = Array.from({ length: size }, () => new Array(size).fill(false));
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x, y, dark) => { m[y][x] = dark; fn[y][x] = true; };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  const finder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy)), x = cx + dx, y = cy + dy;
      if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, d !== 2 && d !== 4);
    }
  };
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  const al = qrAlignment(v);
  al.forEach((a, i) => al.forEach((b, j) => {
    if ((i === 0 && j === 0) || (i === 0 && j === al.length - 1) || (i === al.length - 1 && j === 0)) return;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(a + dx, b + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }));
  const format = (mask) => {
    const d = mask; // M = 0b00
    let r = d; for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
    const b = ((d << 10) | r) ^ 0x5412;
    const bit = (i) => ((b >>> i) & 1) !== 0;
    for (let i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  };
  format(0);
  if (v >= 7) {
    let r = v; for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25);
    const b = (v << 12) | r;
    for (let i = 0; i < 18; i++) {
      const dark = ((b >>> i) & 1) !== 0, a = size - 11 + (i % 3), c = Math.floor(i / 3);
      set(a, c, dark); set(c, a, dark);
    }
  }
  let i = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) for (let j = 0; j < 2; j++) {
      const x = right - j, up = ((right + 1) & 2) === 0, y = up ? size - 1 - vert : vert;
      if (!fn[y][x] && i < cw.length * 8) { m[y][x] = ((cw[i >>> 3] >>> (7 - (i & 7))) & 1) !== 0; i++; }
    }
  }
  const masks = [(x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, (x) => x % 3 === 0, (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, (x, y) => x * y % 2 + x * y % 3 === 0,
    (x, y) => (x * y % 2 + x * y % 3) % 2 === 0, (x, y) => ((x + y) % 2 + x * y % 3) % 2 === 0];
  const apply = (k) => { for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (!fn[y][x] && masks[k](x, y)) m[y][x] = !m[y][x]; };
  const penalty = () => {
    let p = 0, dark = 0;
    const runs = (get) => {
      for (let a = 0; a < size; a++) {
        let run = 0, prev = null;
        const line = [];
        for (let b = 0; b < size; b++) {
          const c = get(a, b); line.push(c);
          if (c === prev) { run++; if (run === 5) p += 3; else if (run > 5) p++; } else { prev = c; run = 1; }
        }
        // 1:1:3:1:1 finder-like patterns with 4 light modules on a side.
        const s = line.map((c) => (c ? "1" : "0")).join("");
        for (const pat of ["10111010000", "00001011101"]) for (let k = s.indexOf(pat); k >= 0; k = s.indexOf(pat, k + 1)) p += 40;
      }
    };
    runs((a, b) => m[a][b]); runs((a, b) => m[b][a]);
    for (let y = 0; y < size - 1; y++) for (let x = 0; x < size - 1; x++) {
      const c = m[y][x]; if (c === m[y][x + 1] && c === m[y + 1][x] && c === m[y + 1][x + 1]) p += 3;
    }
    for (const row of m) for (const c of row) if (c) dark++;
    const total = size * size;
    p += (Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1) * 10;
    return p;
  };
  let best = 0, bestP = Infinity;
  for (let k = 0; k < 8; k++) {
    apply(k); format(k);
    const p = penalty();
    if (p < bestP) { bestP = p; best = k; }
    apply(k);
  }
  apply(best); format(best);
  return m;
}
// As SVG, `px` per module and a 4-module quiet zone.
function qrSvg(text, px = 4) {
  const m = qrEncode(text), n = m.length + 8;
  let d = "";
  m.forEach((row, y) => row.forEach((c, x) => { if (c) d += `M${x + 4},${y + 4}h1v1h-1z`; }));
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n} ${n}" width="${n * px}" height="${n * px}" shape-rendering="crispEdges"><rect width="${n}" height="${n}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}

// ================= WireGuard (docs/wireguard.md §7) =================
let wgOrig = null;   // [wireguard] as loaded (secrets left out by the router)
let wgPeerOrig = []; // per row: the peer as loaded
function wgZoneMenu(cur) {
  const zs = zoneNames();
  if (cur && !zs.includes(cur)) zs.push(cur);
  $("wgzone").replaceChildren(...zs.map((z) => el("option", { value: z, textContent: z })));
  $("wgzone").value = cur ?? "lan";
}
$("wgzone").addEventListener("focus", () => wgZoneMenu($("wgzone").value));
function wgVisibility() { $("wgfields").hidden = $("wgpeerform").hidden = !$("wgon").checked; }
function renderWg(w) {
  wgOrig = w ? structuredClone(w) : null;
  $("wgon").checked = !!w;
  $("wgport").value = w?.listen_port ?? "";
  $("wgaddr").value = w?.address ?? "";
  $("wgaddr6").value = w?.address6 ?? "";
  $("wgmtu").value = w?.mtu ?? "";
  $("wgnewkey").checked = false;
  wgZoneMenu(w?.zone ?? "lan");
  wgVisibility();
  renderWgPeers(w?.peer ?? []);
}
$("wgon").addEventListener("change", () => {
  if ($("wgon").checked && !$("wgaddr").value) { $("wgport").value = 51820; $("wgaddr").value = "10.99.0.1/24"; }
  wgVisibility(); renderMdnsProxy(readMdnsProxy()); renderBlocklists(readBlocklists()); updatePending();
});
// A peer: a card of its fields, each with its label, and its state with
// Remove on the last line.
function wgPeerRow(p, i) {
  const card = el("div", { className: "peer", dataset: { orig: String(i) } });
  const input = (key, v, ph, extra = {}) => el("input", { value: v ?? "", placeholder: ph, dataset: { key }, ...extra });
  const field = (cls, label, ctl) => el("label", { className: cls }, [label, ctl]);
  card.append(
    el("div", { className: "fields" }, [
      field("f-name", "Name", input("name", p.name, "phone")),
      field("f-key", "Public key", input("public_key", p.public_key, "base64, 44 characters", { spellcheck: false })),
      field("f-ips", "Allowed IPs", input("allowed_ips", (p.allowed_ips ?? []).join(", "), "10.99.0.2")),
      field("f-ep", "Endpoint (optional)", input("endpoint", p.endpoint ?? "", "host:port")),
      field("f-ka", "Keepalive (s)", input("keepalive", p.keepalive || "", "0", { type: "number", min: 0, max: 65535 })),
      field("f-zone", "Firewall zone", wgPeerZoneMenu(p.zone ?? "")),
      ...wgUplink(p),
      field("f-psk", "Pre-shared key", input("preshared_key", "", wgPeerOrig[i] ? "empty = keep" : "optional", { type: "password", autocomplete: "new-password" }))]),
    el("div", { className: "pstate" }, [el("span", { dataset: { wgstate: p.name ?? "" } }),
      el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { card.remove(); wgEmpty(); updatePending(); } })]));
  return card;
}
const wgCards = () => [...$("wgpeers").querySelectorAll(":scope > .peer")];
function wgEmpty() {
  const none = !wgCards().length, note = $("wgpeers").querySelector(".nopeers");
  if (none && !note) $("wgpeers").append(el("p", { className: "nopeers", textContent: "No peers yet. Add peer… makes one." }));
  if (!none) note?.remove();
}
// The uplink (docs/wireguard-uplink.md): the networks' internet through
// this peer; its networks, none ticked = all (also ones added later). Two
// fields: the switch, and the networks (greyed out while the switch is off).
function wgUplink(p) {
  const on = el("input", { type: "checkbox", checked: !!p.uplink, dataset: { key: "uplink" } });
  const pick = multiSelect({ key: "uplink_networks", items: netItems(), chosen: p.uplink_networks ?? [], empty: "All networks", all: "All networks" });
  const sync = () => pick.msel.disable(!on.checked);
  on.addEventListener("change", sync);
  sync();
  return [el("div", { className: "f-up" }, ["Uplink", el("label", { className: "check upl" }, [on, "internet through this peer"])]),
    el("div", { className: "f-upn" }, ["Uplink networks", pick])];
}
// A peer's zone: empty = the server's ("Zone of the peers").
function wgPeerZoneMenu(cur) {
  const s = el("select", { dataset: { key: "zone" } });
  const fill = () => {
    const v = s.value || cur, zs = zoneNames();
    if (v && !zs.includes(v)) zs.push(v);
    s.replaceChildren(el("option", { value: "", textContent: `as the server (${$("wgzone").value || "lan"})` }),
      ...zs.map((z) => el("option", { value: z, textContent: z })));
    s.value = v;
  };
  fill();
  s.addEventListener("focus", fill);
  return s;
}
function renderWgPeers(list) {
  wgPeerOrig = list.map((p) => structuredClone(p));
  $("wgpeers").replaceChildren(...list.map((p, i) => wgPeerRow(p, i)));
  wgEmpty();
  wgPeerPaths();
  renderWgStatus();
}
function wgPeerPaths() {
  for (const tb of wgCards()) {
    const name = tb.querySelector('[data-key="name"]').value.trim();
    for (const e of tb.querySelectorAll("[data-key]")) e.dataset.path = `wireguard.peer.${name}.${e.dataset.key}`;
  }
}
$("wgpeers").addEventListener("input", wgPeerPaths);
function readWgPeers() {
  return wgCards().map((tr) => {
    const o = structuredClone(wgPeerOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`).value.trim();
    o.name = v("name");
    o.public_key = v("public_key");
    o.allowed_ips = v("allowed_ips").split(",").map((x) => x.trim()).filter((x) => x);
    if (Number(v("keepalive"))) o.keepalive = Number(v("keepalive")); else delete o.keepalive;
    if (v("endpoint")) o.endpoint = v("endpoint"); else delete o.endpoint;
    if (v("zone")) o.zone = v("zone"); else delete o.zone;
    if (tr.querySelector('[data-key="uplink"]').checked) {
      o.uplink = true;
      const ns = [...tr.querySelectorAll('[data-key="uplink_networks"] input[type=checkbox]:checked')].map((e) => e.value);
      if (ns.length) o.uplink_networks = ns; else delete o.uplink_networks;
    } else {
      delete o.uplink;
      delete o.uplink_networks;
    }
    const psk = tr.querySelector('[data-key="preshared_key"]').value;
    if (psk) o.preshared_key = psk; else delete o.preshared_key; // left out: the router keeps it
    return o;
  });
}
function readWg() {
  if (!$("wgon").checked) return undefined;
  const w = structuredClone(wgOrig ?? {});
  const port = $("wgport").value.trim();
  w.listen_port = port === "" ? 51820 : Number(port);
  w.address = $("wgaddr").value.trim();
  if ($("wgaddr6").value.trim()) w.address6 = $("wgaddr6").value.trim(); else delete w.address6;
  w.zone = $("wgzone").value || "lan";
  if ($("wgmtu").value.trim()) w.mtu = Number($("wgmtu").value); else delete w.mtu;
  // Left out, the router keeps its key; empty, it makes a new one.
  if ($("wgnewkey").checked) w.private_key = ""; else delete w.private_key;
  const ps = readWgPeers();
  if (ps.length) w.peer = ps; else delete w.peer;
  return w;
}
const wgWan = () => (st?.wan_lease?.addr ?? "").split("/")[0];
function renderWgStatus() {
  const w = st?.wg;
  const ago = (s) => s == null ? "never" : `${dur(s)} ago`;
  $("wgst").innerHTML = !w ? rows([["WireGuard", st ? "off" : "–"]]) : rows([
    ["Listening", `UDP ${w.port} on the WAN${wgWan() ? ` (${esc(wgWan())}:${w.port})` : ""}`],
    ["Router public key", w.public_key ? `<code>${esc(w.public_key)}</code>` : "–"],
    ["Tunnel", `${esc(w.address ?? "–")}, MTU ${w.mtu}`],
    ["Peers", `${w.peers.length}, ${w.peers.filter((p) => p.session).length} with a session`],
    ...w.peers.filter((p) => p.uplink).map((p) => ["Uplink", `${esc(p.name)}: ${p.session ? "up, the networks' internet goes through it" : "<b>down</b>: its networks have no internet until it is back"}`]),
    ["Handshake messages", `${n(w.handshakes)}, ${n(w.cookies)} cookie replies (under load)`],
    ["Dropped", `${n(w.bad)} malformed, ${n(w.decrypt)} undecryptable, ${n(w.replay)} replayed, ${n(w.src)} from outside allowed IPs, ${n(w.unknown)} unknown session; to peers: ${n(w.no_peer + w.no_key + w.no_endpoint)}`],
  ]);
  const by = Object.fromEntries((w?.peers ?? []).map((p) => [p.name, p]));
  for (const td of document.querySelectorAll("#wgpeers [data-wgstate]")) {
    const p = by[td.dataset.wgstate];
    // An endpoint by name: the address it resolved to (or "resolving").
    const via = p?.endpoint_name ? ` (${p.endpoint_name}${p.endpoint ? "" : ", resolving"})` : "";
    const since = (x) => x == null ? "never" : x < 60 ? `${x} s ago` : x < 3600 ? `${Math.floor(x / 60)} min ago`
      : x < 86400 ? `${Math.floor(x / 3600)} h ${Math.floor(x % 3600 / 60)} min ago` : `${Math.floor(x / 86400)} days ago`;
    const dot = el("i", { className: "dot" + (p?.session ? " up" : p?.uplink ? " down" : "") });
    const parts = !p ? ["not in effect yet (shown once saved)"]
      : p.session ? [`last handshake ${since(p.handshake_s)}`, `from ${p.endpoint ?? "?"}${via}`, `received ${bytes(p.rx_bytes)}`, `sent ${bytes(p.tx_bytes)}`]
      : [`last handshake ${since(p.handshake_s)}`, ...(via ? [`endpoint${via}`] : [])];
    td.replaceChildren(dot, el("b", { textContent: !p ? "New" : p.uplink ? (p.session ? "Uplink connected" : "Uplink down") : p.session ? "Connected" : "Not connected" }),
      " · " + parts.join(" · "));
  }
}
// ---- A new peer: keys made here, the config shown once.
const ip4n = (s) => s.split(".").reduce((a, b) => a * 256 + Number(b), 0);
const n4ip = (x) => [24, 16, 8, 0].map((s) => Math.floor(x / 2 ** s) % 256).join(".");
function wgFreeAddr() {
  const [a, l] = ($("wgaddr").value.trim() || "10.99.0.1/24").split("/");
  const size = 2 ** (32 - Number(l)), net = ip4n(a) - ip4n(a) % size;
  const used = new Set([ip4n(a), ...readWgPeers().flatMap((p) => p.allowed_ips).map((x) => x.split("/")[0]).filter((x) => !x.includes(":")).map(ip4n)]);
  for (let h = net + 1; h < net + size - 1; h++) if (!used.has(h)) return n4ip(h);
  return "";
}
// IPv6 addresses as BigInts (the tunnel's address6, the peers' /128s).
function ip6n(s) {
  s = String(s).trim().toLowerCase();
  if (!/^[0-9a-f:]+$/.test(s) || s.split("::").length > 2) return null;
  const part = (x) => x ? x.split(":") : [];
  const [h, t] = s.split("::");
  const a = part(h), b = s.includes("::") ? part(t) : [];
  const fill = 8 - a.length - b.length;
  if (s.includes("::") ? fill < 1 : fill !== 0) return null;
  const g = [...a, ...Array(fill).fill("0"), ...b];
  if (g.some((x) => x === "" || x.length > 4)) return null;
  return g.reduce((x, y) => (x << 16n) | BigInt(parseInt(y, 16)), 0n);
}
function n6ip(x) {
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(((x >> BigInt(16 * i)) & 0xffffn).toString(16));
  let best = [-1, 1]; // the longest run of zero groups, two or more
  for (let i = 0; i < 8;) {
    if (g[i] !== "0") { i++; continue; }
    let j = i; while (j < 8 && g[j] === "0") j++;
    if (j - i > best[1]) best = [i, j - i];
    i = j;
  }
  return best[0] < 0 ? g.join(":") : `${g.slice(0, best[0]).join(":")}::${g.slice(best[0] + best[1]).join(":")}`;
}
const mask6 = (l) => ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - l)) - 1n);
// "addr/len" → its prefix "net/len" (null if not IPv6).
function net6(cidr) {
  const [a, l] = String(cidr).split("/"), x = ip6n(a), n = Number(l);
  return x === null || !(n >= 0 && n <= 128) ? null : `${n6ip(x & mask6(n))}/${n}`;
}
// The peer's IPv6 address beside `v4`: the same host number in address6's
// prefix (10.99.0.5 → fd00:99::5) if free, else the first free one.
function wgFreeAddr6(v4) {
  const c = $("wgaddr6").value.trim();
  if (!c) return "";
  const [a, l] = c.split("/"), r = ip6n(a), n = Number(l);
  if (r === null || !(n >= 48 && n <= 126)) return "";
  const net = r & mask6(n), size = 1n << BigInt(128 - n);
  const used = new Set([r, ...readWgPeers().flatMap((p) => p.allowed_ips).map((x) => ip6n(x.split("/")[0])).filter((x) => x !== null)]);
  const [a4, l4] = ($("wgaddr").value.trim() || "10.99.0.1/24").split("/");
  const host = BigInt(ip4n(v4 || "0.0.0.0") - (ip4n(a4) - ip4n(a4) % 2 ** (32 - Number(l4))));
  if (host > 0n && host < size - 1n && !used.has(net + host)) return n6ip(net + host);
  for (let h = 1n; h < size - 1n && h < 65536n; h++) if (!used.has(net + h)) return n6ip(net + h);
  return "";
}
$("addwgpeer").onclick = async () => {
  if (!st?.wg?.public_key || !wgOrig) {
    await ask("Save WireGuard first", "The router makes its key when WireGuard is first saved; a peer's config needs it. Turn WireGuard on, save, then add peers.");
    return;
  }
  const names = new Set(readWgPeers().map((p) => p.name));
  let k = 1; while (names.has(k === 1 ? "phone" : `phone${k}`)) k++;
  $("wgnname").value = k === 1 ? "phone" : `phone${k}`;
  $("wgnaddr").value = wgFreeAddr();
  $("wgnaddr6l").hidden = !$("wgaddr6").value.trim();
  $("wgnaddr6").value = wgFreeAddr6($("wgnaddr").value);
  $("wgnhost").value = $("wgnhost").value || wgWan();
  $("wgnmsg").textContent = "";
  $("wgnew").hidden = false; $("wgout").hidden = true;
  $("wgdlg").showModal();
};
$("wgncancel").onclick = () => $("wgdlg").close();
$("wgdone").onclick = () => $("wgdlg").close();
$("wgnew").onsubmit = (ev) => {
  ev.preventDefault();
  const name = $("wgnname").value.trim(), addr = $("wgnaddr").value.trim(), host = $("wgnhost").value.trim();
  const say = (t) => { $("wgnmsg").textContent = t; };
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(name)) return say("Name: 1–32 of a-z, 0-9, '-', starting with a letter.");
  if (readWgPeers().some((p) => p.name === name)) return say(`"${name}" is already a peer.`);
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(addr)) return say("Address: an IPv4 address in the tunnel subnet.");
  const tun6 = $("wgaddr6").value.trim(), addr6 = tun6 ? $("wgnaddr6").value.trim() : "";
  if (addr6 && (ip6n(addr6) === null || net6(`${addr6}/${tun6.split("/")[1]}`) !== net6(tun6) || ip6n(addr6) === ip6n(tun6.split("/")[0])))
    return say(`IPv6 address: one in the tunnel's ${net6(tun6) ?? tun6} other than the router's, or empty.`);
  if (!host) return say("The router's address or name as the device will reach it.");
  const kp = wgKeyPair();
  const w = st.wg;
  // Home networks only: the tunnel subnet and every network's subnet.
  const sub = (cidr) => { const [a, l] = cidr.split("/"); const size = 2 ** (32 - Number(l)); return `${n4ip(ip4n(a) - ip4n(a) % size)}/${l}`; };
  const home = [sub($("wgaddr").value.trim()), ...(cfgOrig?.network ?? []).map((x) => sub(x.ipv4))];
  // With an IPv6 address: the tunnel's IPv6 prefix and the networks' ULA /64s.
  if (addr6) home.push(net6(tun6), ...(st?.networks ?? []).map((x) => x.ipv6 && net6(x.ipv6)).filter((x) => x));
  const allowed = $("wgnroute").value === "all" ? "0.0.0.0/0, ::/0" : home.join(", ");
  const dns = [$("wgaddr").value.trim().split("/")[0], ...(addr6 ? [tun6.split("/")[0]] : [])].join(", ");
  const conf = `[Interface]\nPrivateKey = ${kp.priv}\nAddress = ${addr}/32${addr6 ? `, ${addr6}/128` : ""}\nDNS = ${dns}\n${w.mtu ? `MTU = ${w.mtu}\n` : ""}` +
    `\n[Peer]\nPublicKey = ${w.public_key}\nEndpoint = ${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${w.port}\nAllowedIPs = ${allowed}\n` +
    ($("wgnka").checked ? "PersistentKeepalive = 25\n" : "");
  // The peer's row: its public key and address (the router needs no more).
  const rs = readWgPeers();
  rs.push({ name, public_key: kp.pub, allowed_ips: addr6 ? [addr, `${addr6}/128`] : [addr] });
  const keep = wgPeerOrig;
  renderWgPeers(rs);
  wgPeerOrig = keep;
  // Not stored yet: nothing to keep.
  wgCards().at(-1).querySelector('[data-key="preshared_key"]').placeholder = "optional";
  $("wgconf").textContent = conf;
  try { $("wgqr").innerHTML = qrSvg(conf, 3); } catch (e) { $("wgqr").textContent = e.message; }
  $("wgdl").onclick = () => {
    const a = el("a", { href: URL.createObjectURL(new Blob([conf], { type: "text/plain" })), download: `${name}.conf` });
    a.click(); URL.revokeObjectURL(a.href);
  };
  $("wgnew").hidden = true; $("wgout").hidden = false;
  updatePending();
};
