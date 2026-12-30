// Logs page: the RAM, boot, previous-boot and disk logs.
import { api, authAvailable } from "../api";
import { $, n } from "../lib/util";
import { page } from "../nav";

// ================= Logs =================
let logText = "", logTimer = null;
// The log shown: run (after boot), boot, prev (previous boot) or disk.
let which = "run";
// The newest request: the answer to an older one (another log chosen meanwhile) is not shown.
let reqNo = 0;
// toEnd: to the newest line, also from further up (a log just opened, not one followed).
function showLog(keepTop?, toEnd = false) {
  const q = $("logq").value.trim().toLowerCase();
  const lines = logText.split("\n");
  const shown = q ? lines.filter((x) => x.toLowerCase().includes(q)) : lines;
  const pre = $("logtext"), atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
  const fromEnd = pre.scrollHeight - pre.scrollTop;
  pre.textContent = shown.join("\n");
  $("logcount").textContent = q ? `${n(shown.length)} of ${n(lines.length)} lines` : "";
  if (keepTop) pre.scrollTop = pre.scrollHeight - fromEnd; // older lines came in above
  else if (atEnd || toEnd) pre.scrollTop = pre.scrollHeight;
}
// The log saved on the data partition (docs/data-partition.md §7): pages of
// about 128 KiB, newest first; "Older" adds the one before, above. Read
// from disk on request only (no following).
let diskOlder = null, diskBytes = 0;
async function loadDiskLog(older, mine: number) {
  const { r, j } = await api("GET", "/api/log/disk" + (older ? `?before=${diskOlder}` : ""));
  if (mine !== reqNo) return;
  if (!r.ok) { $("loginfo").textContent = `Not available (${r.status}): ${j.error}`; logText = ""; showLog(); $("logolder").hidden = true; return; }
  logText = older ? j.text + logText : j.text;
  diskBytes = older ? diskBytes + j.text.length : j.text.length;
  diskOlder = j.older;
  $("logolder").hidden = diskOlder == null;
  $("loginfo").textContent = `Saved on the data partition: ${n(diskBytes)} bytes shown` + (diskOlder == null ? ", all there is" : "; Older loads more")
    + ". Times are UTC where the router knew the time when it saved them, else uptime. Saved every 5 minutes (sooner when busy) and before a reboot or an upgrade.";
  showLog(older, !older);
}
$("logolder").onclick = async () => {
  const mine = ++reqNo;
  try { await loadDiskLog(true, mine); } catch (e) { if (mine === reqNo) $("loginfo").textContent = "Request failed: " + e; }
};
/** `follow`: the next look at the log being followed; what is read further up stays in view. */
export async function loadLog(follow = false) {
  clearTimeout(logTimer);
  const mine = ++reqNo;
  if (page !== "logs") return;
  if (!authAvailable) { $("loginfo").textContent = "The log needs a login, and logins are disabled (boot with mgmt_pass=…)."; return; }
  try {
    const boot = which === "boot", prev = which === "prev";
    $("logolder").hidden = true;
    if (which === "disk") { await loadDiskLog(false, mine); return; }
    const { r, j } = await api("GET", boot ? "/api/log/boot" : prev ? "/api/log/prev" : "/api/log");
    if (mine !== reqNo) return;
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
      showLog(false, !follow);
    } else $("loginfo").textContent = `Refused (${r.status}): ${j.error}`;
  } catch (e) {
    if (mine !== reqNo) return;
    $("loginfo").textContent = "Request failed: " + e;
  }
  if ($("logfollow").checked) logTimer = setTimeout(() => loadLog(true), 3000);
}
$("logq").oninput = showLog;
$("logload").onclick = () => loadLog();
$("logfollow").onchange = () => loadLog();
// Which log: buttons as on Clients (the pressed one is shown).
$("logwhich").onclick = (ev) => {
  const b = (ev.target as HTMLElement).closest<HTMLElement>("[data-log]");
  if (!b || b.dataset.log === which) return;
  which = b.dataset.log;
  for (const x of $("logwhich").children) x.setAttribute("aria-pressed", String(x === b));
  $("logtext").scrollTop = 0;
  loadLog();
};
