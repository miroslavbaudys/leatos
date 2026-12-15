// System page: the full backup and its restore (docs/backup.md). The settings-only export and
// import are in config.tsx.
import { render } from "preact";
import { api, authAvailable, b64, ensureLogin } from "../api";
import { $ } from "../lib/util";

/** `POST /api/restore/check`. */
export interface Preview {
  build: string; arch: string; created: string | null;
  networks: { name: string; ipv4: string }[];
  leases: number; leases_fit: number;
  wireguard_key: string | null; lan: string | null;
  trial: boolean; confirm_within_s: number; notes: string[];
}

/** A full backup, not a config.toml: it has a [backup] section. */
export const isBackup = (text: string) => /^[ \t]*\[backup\]/m.test(text);

export const fileName = (d: Date) => `leatos-backup-${d.toISOString().slice(0, 10)}.toml`;

/** What the restore dialog says. */
export function Summary({ p, name }: { p: Preview; name: string }) {
  const from = [p.created && `made ${p.created.replace("T", " ").replace("Z", " UTC")}`, p.build && `by leatos ${p.build}`, p.arch && `on ${p.arch}`].filter(Boolean).join(" ");
  return <>
    <p class="msg">{name}{from && `: ${from}`}. It replaces this router's whole configuration and its DHCP leases.</p>
    <table>
      {p.networks.map((x) => <tr><th>{x.name}</th><td>{x.ipv4}</td></tr>)}
      <tr><th>Leases</th><td>{p.leases_fit === p.leases ? p.leases : `${p.leases_fit} of ${p.leases}`}</td></tr>
      {p.wireguard_key && <tr><th>WireGuard key</th><td><code>{p.wireguard_key}</code></td></tr>}
    </table>
    {p.notes.length > 0 && <ul>{p.notes.map((x) => <li>{x[0].toUpperCase() + x.slice(1)}.</li>)}</ul>}
    <p class="hint"><b>Reboot</b>: this router starts with it at {p.lan ?? "its new address"}.
      {p.trial && ` It is a trial: log in there and press Confirm within ${p.confirm_within_s} s, or it goes back to the configuration it has now.`}</p>
    <p class="hint"><b>Power off</b>: for replacing another router. It is stored for good, without a trial. Take the old router off the network (both would use the same addresses), move the cables, then switch this one on.</p>
  </>;
}

$("backup").onclick = () => {
  if (!authAvailable) { $("bkmsg").textContent = "A full backup needs a router password: set one first."; return; }
  $("bkmsg").textContent = ""; $("bkdlgmsg").textContent = ""; $("bkpass").value = "";
  $("bkdlg").showModal();
  $("bkpass").focus();
};
$("bkcancel").onclick = () => $("bkdlg").close();
$("bkdlg").onclose = () => { $("bkpass").value = ""; };
// Not through api(): the session is not enough for this one, and a wrong password must not end it.
$("bkform").onsubmit = async (ev) => {
  ev.preventDefault();
  $("bkdlgmsg").textContent = "…";
  try {
    const r = await fetch("/api/backup", { cache: "no-store", headers: { "X-Leatos-UI": "1", Authorization: "Basic " + b64("admin:" + $("bkpass").value) } });
    if (!r.ok) {
      const j = await r.json().catch(() => ({}));
      $("bkdlgmsg").textContent = r.status === 401 ? "Wrong password." : (j.error ?? `Refused (${r.status})`);
      return;
    }
    const a = document.createElement("a"), name = fileName(new Date());
    a.href = URL.createObjectURL(await r.blob());
    a.download = name;
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
    $("bkdlg").close();
    $("bkmsg").textContent = `${name} downloaded. Keep it private.`;
  } catch (e) { $("bkdlgmsg").textContent = "Request failed: " + e; }
};

async function post(path: string, text: string) {
  const { r, j } = await api("POST", path, { body: text, type: "application/toml" });
  if (!j.ok) throw new Error(`Refused (${r.status}): ${j.error}`);
  return j;
}
export async function openRestore(text: string, name: string) {
  if (!(await ensureLogin())) return;
  const say = (t: string) => { $("bkmsg").textContent = t; };
  say("Checking…");
  try {
    const p: Preview = await post("/api/restore/check", text);
    say("");
    render(<Summary p={p} name={name} />, $("rstbody"));
    const go = async (off: boolean) => {
      $("rstdlg").close();
      say("Restoring…");
      try {
        const j = await post("/api/restore" + (off ? "?then=poweroff" : ""), text);
        say(off ? `${j.detail}. Once it is off, move the cables and switch it on: it is then at http://${j.lan}/.`
          : `${j.detail}. Open http://${j.lan}/ (renew your DHCP lease if needed)` + (j.trial ? ` and press Confirm within ${j.confirm_within_s} s.` : "."));
      } catch (e) { say(e.message); }
    };
    $("rstgo").onclick = () => go(false);
    $("rstoff").onclick = () => go(true);
    $("rstcancel").onclick = () => $("rstdlg").close();
    $("rstdlg").showModal();
  } catch (e) { say(e.message); }
}
$("restore").onchange = async () => {
  const f = $("restore").files[0];
  $("restore").value = "";
  if (f) openRestore(await f.text(), f.name);
};
