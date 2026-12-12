// System page, disks: health (SMART / NVMe), the data partition, self-tests.
import { api, ensureLogin } from "../api";
import { $, bytes, dur, esc, n, rows } from "../lib/util";
import { refresh } from "../status";
import type { Status } from "../types/status";

// disk_health = [{name, desc, store, verdict, findings, temperature_c, ...}]
// (docs/disk-health.md §2.4): the disks that report health.
export function showDisk(list: Status["disk_health"]) {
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
export function showData(d: Status["data"]) {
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
function selftestMsg(list: Status["disk_health"]) {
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
$("diskattrs").addEventListener("toggle", () => { if ($("diskattrs").open) showAttrs(); });
$("selftest").onclick = async () => {
  if (!(await ensureLogin())) return;
  try {
    const { r, j } = await api("POST", "/api/disk/selftest/short");
    selftestAt = j.ok ? Date.now() : 0;
    $("diskmsg").textContent = j.ok ? "Self-test started: the result shows here in a few minutes." : `Refused (${r.status}): ${j.error}`;
  } catch (e) { $("diskmsg").textContent = "Request failed: " + e; }
};
