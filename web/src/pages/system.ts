// System page: config and kernel trials, firmware upgrade, reboot.
import { api, ensureLogin, poll } from "../api";
import { ask } from "../components/dialogs";
import { $, n } from "../lib/util";

// ================= Trials, firmware, reboot =================
async function trialOp(what, base, msg) {
  if (!(await ensureLogin())) return;
  $(msg).textContent = "…";
  try {
    const { r, j } = await api("POST", base + what);
    $(msg).textContent = j.ok ? j.detail : `Refused (${r.status}): ${j.error}`;
    poll();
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
    $("sysmsg").textContent = j.ok ? "Rebooting… this page reconnects by itself." : `Refused (${r.status}): ${j.error}`;
  } catch (e) { $("sysmsg").textContent = "Request failed: " + e; }
};
