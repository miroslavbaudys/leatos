// UniFi devices (docs/unifi-devices.md), in tabs: the devices (ours, and those seen on the
// networks), how they are connected (unifitopology), the Wi-Fi networks, the Wi-Fi clients of the last 24 hours, the settings. A device of
// ours and a client open in a view of their own. Each has an address: #/unifi, #/unifi/topology, #/unifi/wifi,
// #/unifi/clients, #/unifi/settings, #/unifi/device/MAC, #/unifi/client/MAC.
//
// [[unifi.device]] is two lists: the devices, and all their ports. A port row that holds the
// defaults is not in the config; a device stays in it until it is let go or turned off.
import { lastTop } from "../lib/tops";
import { render } from "preact";
import type { ComponentChildren } from "preact";
import { signal } from "@preact/signals";
import { api } from "../api";
import { ask } from "../components/dialogs";
import { Check, Choice, changedPaths, FormFoot, List, OpenTable, Picks, Rows, Switch, Text, island, issuePaths, openLast } from "../components/edittable";
import type { Row } from "../components/edittable";
import { COLORS, SignalChart, WEAK, when } from "../components/signalchart";
import { cfgOrig, updatePending } from "../config";
import { $, bits, dur, el, store } from "../lib/util";
import { copyText } from "../lib/copy";
import { guess } from "../lib/makers";
import { ClientName, leaseOf, nameOf, nameText, remembered, reservation } from "../components/clientname";
import { readNets } from "./networks";
import { Seg } from "./traffic";
import { Channels, onAir } from "./unifichannels";
import { TrafficCard, pickFlow } from "./unifitraffic";
import { TopologyCard, topology } from "./unifitopology";
import type { View } from "./unifitopology";
import { Problems, recent } from "./unifiwarn";
import type { UnifiDeviceCfg, UnifiPortCfg, UnifiRadioCfg, UnifiWifiCfg, WifiBand } from "../types/config";
import type { Status, UnifiBps, UnifiDevice, UnifiAir, UnifiChange, UnifiHeard, UnifiHost, UnifiWhy, UnifiPort, UnifiSeen, UnifiStay, UnifiTry, UnifiWaiting, UnifiWifi } from "../types/status";

type Act = "adopt" | "take" | "forget" | "drop" | "retry" | "kick" | "away" | "restart" | "locate" | "unlocate" | "power";

async function act(what: Act, d: { mac: string }, key?: string, more = "") {
  let text = "The router does not answer.";
  try {
    const { r, j } = await api("POST", `/api/unifi/${what}?mac=${encodeURIComponent(d.mac)}${more}`, key ? { body: key, type: "text/plain" } : {});
    text = r.ok ? "" : j.error;
  } catch { /* said above */ }
  $("unifimsg").textContent = text;
  return text;
}

const name = (d: { hostname: string; mac: string }) => d.hostname || d.mac;

async function adopt(d: { hostname: string; mac: string }) {
  if (await ask("Adopt this device?", `This router becomes the controller of ${name(d)}. The device's new key is sent under the public factory key: adopt only on a network you trust.`, "Adopt")) await act("adopt", d);
}

/** The key in what was typed: also the whole line of the device's file. */
export const keyIn = (s: string) => /^(?:[\w.]*authkey=)?([0-9a-f]{32})$/i.exec(s.trim())?.[1] ?? null;

function take(d: UnifiWaiting) {
  const dlg = $("keydlg"), val = $("keyval"), msg = $("keymsg");
  const close = () => { val.value = msg.textContent = ""; dlg.close(); };
  $("keyname").textContent = name(d); val.value = msg.textContent = "";
  $("keycancel").onclick = close; dlg.oncancel = close;
  $("keyform").onsubmit = async (e: Event) => {
    e.preventDefault();
    const key = keyIn(val.value);
    if (!key) { msg.textContent = "That is not a key: 32 digits and letters from a to f."; return; }
    const err = await act("take", d, key);
    if (err) msg.textContent = err; else close();
  };
  dlg.showModal();
}

/** What came of the settings pasted for a device: notes, or why not. */
const imported = signal<Record<string, { error?: string; notes?: string[] }>>({});
const came = (mac: string, what: { error?: string; notes?: string[] }) => { imported.value = { ...imported.value, [mac]: what }; };
type Settings = { management: string; spanning_tree?: boolean; spanning_tree_priority?: number; ports: (UnifiPortCfg & { tagged: string[] | null })[]; notes: string[] };

/** The old controller's settings into the form; the router reads them (docs/unifi-devices.md §12). */
export function fillIn(mac: string, s: Settings) {
  const row = devRow(mac);
  if (row) {
    devs.update(row.id, "management", s.management);
    devs.update(row.id, "spanning_tree", s.spanning_tree !== false);
    devs.update(row.id, "spanning_tree_priority", [undefined, 32768].includes(s.spanning_tree_priority) ? "" : String(s.spanning_tree_priority));
  }
  for (const p of s.ports) {
    const r = ports.rows.value.find((x) => x.orig.mac === mac && x.orig.port === p.port);
    if (!r) continue;
    const f = ports.form({ ...p, tagged: p.tagged ?? undefined, mac });
    for (const k of Object.keys(f)) ports.update(r.id, k, f[k]);
  }
  came(mac, { notes: s.notes });
}

type WifiSettings = { country: string | null; mesh: { ssid: string; password: string } | null; connect: boolean; notes: string[];
  wifis: Required<Pick<UnifiWifiCfg, "ssid" | "password" | "network" | "bands" | "hidden" | "isolated" | "iot">>[];
  radios: { band: WifiBand; channel: number | null; width: number | null; power: UnifiRadioCfg["power"] | null }[] };

/** The same of an access point: its Wi-Fi networks into the list, only for it. One of that name that is there already
    also gets this access point, if it is set the same; its password stays, unless it has none. */
export function fillInWifi(mac: string, s: WifiSettings) {
  const notes = [...s.notes], me = last?.unifi?.devices?.find((d) => d.mac === mac), ownNet = me && base(me);
  for (const w of s.wifis) {
    const r = wifis.rows.value.find((x) => x.f.ssid.trim() === w.ssid), bands = w.bands.length === 1 ? w.bands[0] : "";
    if (!r) {
      wifis.add({ ssid: w.ssid, devices: [mac] }, false);
      const id = wifis.rows.value.at(-1).id;
      for (const [k, v] of Object.entries({ password: w.password, network: w.network, bands, hidden: w.hidden, isolated: w.isolated, iot: w.iot })) wifis.update(id, k, v);
      continue;
    }
    const f = r.f;
    // Its untagged network by name is the same as left out.
    const at = (n: string) => n === ownNet ? "" : n;
    if (at(f.network) !== at(w.network) || f.bands !== bands || (["hidden", "isolated", "iot"] as const).some((k) => f[k] !== w[k]))
      notes.push(`Wi-Fi ${w.ssid} is in the list already, set differently: it stays as it is there`);
    if (f.devices.length && !f.devices.includes(mac)) wifis.update(r.id, "devices", [...f.devices, mac]);
    if (!f.enabled) notes.push(`Wi-Fi ${w.ssid} is turned off in the list`);
    if (needsPassword(r)) wifis.update(r.id, "password", w.password);
  }
  for (const x of s.radios) {
    const r = radios.rows.value.find((y) => y.orig.mac === mac && y.orig.band === x.band);
    if (r) for (const k of ["channel", "width", "power"] as const) radios.update(r.id, k, String(x[k] ?? ""));
  }
  const field = (path: string) => $("unifitabwifi").querySelector(`[data-path="${path}"]`) as HTMLInputElement;
  const country = field("unifi.country"), ssid = field("unifi.mesh.ssid");
  if (s.country && !country.value) country.value = s.country;
  else if (s.country && country.value !== s.country) notes.push(`its country is ${s.country}, here another one is set`);
  if (!s.country) notes.push("its country cannot be set here");
  // The link itself is shown nowhere: made up, or that of the old controller so that those on it stay.
  const row = devRow(mac);
  if (s.mesh && row) devs.update(row.id, s.connect ? "mesh_connect" : "mesh_parent", true);
  if (s.mesh && !ssid.value.trim()) {
    ssid.value = s.mesh.ssid;
    field("unifi.mesh.password").value = s.mesh.password;
  } else if (s.mesh && ssid.value.trim() !== s.mesh.ssid) notes.push("it has another mesh link than this router: access points without a cable that hang on it do not find it any more");
  came(mac, { notes });
}

async function importText(d: UnifiDevice, text: string) {
  try {
    const { r, j } = await api("POST", `/api/unifi/settings?mac=${encodeURIComponent(d.mac)}`, { body: text, type: "text/plain" });
    if (r.ok) (isAp(d) ? fillInWifi : fillIn)(d.mac, j); else came(d.mac, { error: j.error });
  } catch { came(d.mac, { error: "The router does not answer." }); }
  draw(); updatePending();
  return !imported.value[d.mac]?.error;
}

function Import({ d }: { d: UnifiDevice }) {
  const res = imported.value[d.mac], ap = isAp(d);
  return <div class="import">
    <label>Its settings, from the {ap ? "access point" : "switch"} itself<textarea data-x rows={4} spellcheck={false} placeholder={ap ? "aaa.1.ssid=… …" : "switch.vlan.1.id=1 …"} /></label>
    <p class="hint">Log in to it over SSH, run <code>{ap ? "grep -E '^(aaa|bridge|mesh|radio|wireless)' /tmp/system.cfg" : "grep '^switch' /tmp/system.cfg"}</code> and paste all it prints. Nothing is sent to the {ap ? "access point" : "switch"} yet.{ap && " It holds the Wi-Fi passwords: paste it nowhere else."}</p>
    <div class="row"><button type="button" class="plain" onClick={async (e) => {
      const area = (e.currentTarget as HTMLElement).closest(".import")!.querySelector("textarea")!;
      if (await importText(d, area.value)) area.value = "";
    }}>{ap ? "Fill in the Wi-Fi" : "Fill in the ports"}</button></div>
    {res?.error && <p class="warn">{res.error}</p>}
    {res?.notes && <p class={res.notes.length ? "warn" : "hint"}>{ap ? "Filled in here and in the Wi-Fi tab: look at every network, then save." : "Filled in below: look at every port, then save."}{res.notes.length > 0 && <> Not taken over:<ul>{res.notes.map((n) => <li>{n}</li>)}</ul></>}</p>}
  </div>;
}

async function forget(d: UnifiDevice) {
  if (d.foreign && d.state === "adopted") {
    if (await ask("Let this device go?", `${name(d)} is not reset: it keeps its settings and its key. Send it back to its old controller with set-inform; until then it is listed as managed elsewhere.`, "Let go")) await act("drop", d);
  } else if (d.state === "leaving") {
    if (await ask("Remove it now?", `${name(d)} has not been seen in factory state. If it still has this router's key, only its reset button frees it.`, "Remove", true)) await act("drop", d);
  } else if (await ask("Forget this device?", `${name(d)} is reset to factory settings: its configuration is gone and its network stops for a minute or two.`, "Reset and forget", true)) await act("forget", d);
}

/** Asked to restart, and when: until it reports that it has started since, five minutes at most. */
const restarts = signal<Record<string, number>>({});
const restarting = (d: UnifiDevice) => {
  const ago = (Date.now() - (restarts.value[d.mac] ?? 0)) / 1000;
  return ago < 300 && !(d.seen_s !== null && d.uptime_s + d.seen_s < ago);
};
/** The other devices that reach the router through this one, by cable or mesh. */
export function behind(d: UnifiDevice, all: UnifiDevice[]): UnifiDevice[] {
  const found = new Set<UnifiDevice>(), todo = [d];
  for (let x = todo.pop(); x; x = todo.pop()) {
    const macs = (x.ports ?? []).filter((p) => !p.uplink).flatMap((p) => pluggedIn(p, all));
    for (const o of all) if (o !== d && !found.has(o) && (macs.includes(o.mac) || parentOf(o) === x)) { found.add(o); todo.push(o); }
  }
  return [...found];
}
async function restart(d: UnifiDevice) {
  const also = behind(d, last?.unifi?.devices ?? []).map(shown).sort();
  const text = `${shown(d)} and everything connected through it is offline for a few minutes. It keeps its settings.`
    + (also.length ? ` These UniFi devices are behind it: ${also.join(", ")}.` : "")
    + (d.ports?.some((p) => p.poe) ? " Devices it powers over the cable restart, too." : "");
  if (!await ask("Restart this device?", text, "Restart", true)) return;
  restarts.value = { ...restarts.value, [d.mac]: Date.now() };
  if (await act("restart", d)) restarts.value = { ...restarts.value, [d.mac]: 0 };
}

/** What the last click asked for, until the device reports: it hears it only then. */
const asked = signal<Record<string, { on: boolean; until: number }>>({});
const blinking = (d: UnifiDevice) => { const a = asked.value[d.mac]; return a && a.until > Date.now() ? a.on : !!d.locating; };
async function blink(d: UnifiDevice) {
  const on = !blinking(d);
  asked.value = { ...asked.value, [d.mac]: { on, until: Date.now() + 5000 } };
  if (await act(on ? "locate" : "unlocate", d)) asked.value = { ...asked.value, [d.mac]: { on, until: 0 } };
}
/** Off and on again: restarts what hangs at a port. */
async function cyclePower(d: UnifiDevice, p: UnifiPort) {
  const all = last?.unifi?.devices ?? [], at = pluggedIn(p, all), ours = all.filter((o) => at.includes(o.mac));
  const more = [...new Set(ours.flatMap((o) => behind(o, all)))].filter((o) => o !== d && !ours.includes(o)).map(shown).sort();
  const text = `Port ${p.port} of ${shown(d)} is without power for about half a minute. `
    + (at.length ? `What it feeds restarts: ${at.map((m) => who(m).name).join(", ")}.` : "The device it feeds restarts.")
    + (more.length ? ` These UniFi devices are behind it and go offline, too: ${more.join(", ")}.` : "");
  if (await ask("Switch the power off and on?", text, "Off and on", true)) await act("power", d, undefined, `&port=${p.port}`);
}

/** State, and what it means. A device reports about every 10 s. */
function adoptedState(d: UnifiDevice): [string, string] {
  if (d.state === "adopting") return ["Adopting", "Taking its key: a minute or two."];
  if (d.state === "leaving") return ["Leaving", "It is told to reset with its next report, and leaves this list once it is back in factory state."];
  if (d.state === "reset") return ["Was reset", "It is in factory state again: adopt it again, or forget it."];
  if (d.seen_s === null) return ["Not seen yet", "It has not reported since the router started."];
  if (d.support === null && d.seen_s <= 60) return ["Watched", "It reports to this router, which cannot configure this model or firmware."];
  if (d.foreign && d.seen_s <= 60) return ["Taken over", "It takes orders from this router, and runs the settings of its old controller until you set its ports here."];
  return d.seen_s > 60 ? ["Not reporting", "Off, or not reachable."] : ["Connected", "It takes orders from this router."];
}

/** What can be done with one that is not ours. `reports`: it calls this router, not only announces itself. */
function waitingState(d: UnifiWaiting): [string, string, string?] {
  if (!d.factory && d.key === "checking") return ["Checking the key", "With its next report, within a minute.", "acc"];
  if (!d.factory && d.key === "wrong") return ["Wrong key", "Its reports do not open with that key. Nothing was changed.", "bad"];
  if (!d.factory) return d.reports ? ["Calls this router", "Can be taken over with its key.", "acc"] : ["With its controller", ""];
  return d.reports ? ["Ready", "In factory state, and it calls this router.", "ok"]
    : ["Found", "In factory state. It has not called this router yet."];
}

const seen = (s: number | null) => s === null ? "–" : s < 15 ? "now" : `${dur(s)} ago`;
const byMac = (a: { mac: string }, b: { mac: string }) => a.mac < b.mac ? -1 : 1;

// ---- Ports
type PortOf = UnifiPortCfg & { mac: string };
const devs = new List<UnifiDeviceCfg>((d) => ({ mac: d.mac, name: d.name ?? "", management: d.management ?? "", untested: d.untested === true,
  mesh_parent: d.mesh_parent === true, mesh_connect: d.mesh_connect === true, refuse: d.refuse ?? [], leds: d.leds !== false,
  spanning_tree: d.spanning_tree !== false, spanning_tree_priority: d.spanning_tree_priority == null || d.spanning_tree_priority === 32768 ? "" : String(d.spanning_tree_priority) }), (f, o) => {
  o.mac = f.mac;
  if (f.name.trim()) o.name = f.name.trim(); else delete o.name;
  if (f.management) o.management = f.management; else delete o.management;
  for (const k of ["untested", "mesh_parent", "mesh_connect"] as const) if (f[k]) o[k] = true; else delete o[k];
  if (f.leds) delete o.leds; else o.leds = false;
  if (f.spanning_tree) delete o.spanning_tree; else o.spanning_tree = false;
  if (f.spanning_tree_priority !== "") o.spanning_tree_priority = Number(f.spanning_tree_priority); else delete o.spanning_tree_priority;
  if (f.refuse.length) o.refuse = f.refuse; else delete o.refuse;
  return o;
});
// tagged: "all", "none" or "some" (then `nets`).
const ports = new List<PortOf>(
  (p) => ({ name: p.name ?? "", enabled: p.enabled !== false, poe: p.poe !== false, network: p.network ?? "", tagged: !p.tagged ? "all" : p.tagged.length ? "some" : "none", nets: p.tagged ?? [] }),
  (f, o) => {
    if (f.name.trim()) o.name = f.name.trim(); else delete o.name;
    if (f.enabled) delete o.enabled; else o.enabled = false;
    if (f.poe) delete o.poe; else o.poe = false;
    if (f.network) o.network = f.network; else delete o.network;
    if (f.tagged === "all") delete o.tagged; else o.tagged = f.tagged === "none" ? [] : f.nets.filter((n: string) => n !== f.network);
    return o;
  });
const isDefault = (p: UnifiPortCfg) => !p.name && p.enabled !== false && p.poe !== false && !p.network && !p.tagged;
/** A device's ports that go into the config, with their rows. */
const saved = (mac: string) => ports.rows.value.map((r) => ({ r, p: ports.out(r.f, structuredClone(r.orig)) }))
  .filter(({ p }) => p.mac === mac && !isDefault(p)).sort((a, b) => a.p.port - b.p.port);

// ---- Radios of access points: as the ports.
type RadioOf = UnifiRadioCfg & { mac: string };
const radios = new List<RadioOf>((r) => ({ channel: String(r.channel ?? ""), width: String(r.width ?? ""), power: r.power ?? "" }), (f, o) => {
  if (f.channel) o.channel = Number(f.channel); else delete o.channel;
  if (f.width) o.width = Number(f.width); else delete o.width;
  if (f.power) o.power = f.power; else delete o.power;
  return o;
});
const savedRadios = (mac: string) => radios.rows.value.map((r) => ({ r, p: radios.out(r.f, structuredClone(r.orig)) }))
  .filter(({ p }) => p.mac === mac && (p.channel || p.width || p.power)).sort((a, b) => Number(a.p.band) - Number(b.p.band));

// ---- Wi-Fi networks
const wifis = new List<UnifiWifiCfg>(
  (w) => ({ ssid: w.ssid ?? "", enabled: w.enabled !== false, password: "", network: w.network ?? "", bands: w.bands?.length === 1 ? w.bands[0] : "",
    devices: w.devices ?? [], hidden: !!w.hidden, isolated: !!w.isolated, iot: !!w.iot }),
  (f, o) => {
    o.ssid = f.ssid.trim();
    if (f.enabled) delete o.enabled; else o.enabled = false;
    if (f.password) o.password = f.password; else delete o.password; // left out: the router keeps it
    if (f.network) o.network = f.network; else delete o.network;
    if (f.bands) o.bands = [f.bands]; else delete o.bands;
    if (f.devices.length) o.devices = f.devices; else delete o.devices;
    for (const k of ["hidden", "isolated", "iot"] as const) if (f[k]) o[k] = true; else delete o[k];
    return o;
  });
export const readWifi = (): UnifiWifiCfg[] => wifis.values();
const wifiPath = (r: Row<UnifiWifiCfg>) => `unifi.wifi[${wifis.rows.value.findIndex((x) => x.id === r.id)}]`;
/** The router has no password for it: a new network, or a new name. */
const needsPassword = (r: Row<UnifiWifiCfg>) => !r.f.password && r.orig?.ssid !== r.f.ssid.trim();
wifis.draw = island(() => $("unifiwifi"), () => {
  const nets = (readNets() ?? cfgOrig?.network ?? []).map((n) => n.name).filter(Boolean);
  const aps = (last?.unifi?.devices ?? []).filter(isAp).map((d): [string, string] => [d.mac, shown(d)]);
  const apName = (mac: string) => aps.find(([m]) => m === mac)?.[1] ?? mac;
  // The third: on the closed button.
  const picks = (r: Row<UnifiWifiCfg>): [string, string, string][] => [...aps, ...r.f.devices.filter((m: string) => !aps.some(([x]) => x === m)).map((m: string): [string, string] => [m, m])].map(([m, text]) => [m, text, text]);
  return <OpenTable list={wifis} head={["On", "Name", "Network", "Bands", "Access points"]} path={wifiPath} empty="No Wi-Fi networks yet."
    summary={(r) => <>
      <td><Switch k="enabled" /></td>
      <td class="oname">{r.f.ssid.trim() || <i class="muted">new network</i>}{needsPassword(r) ? <> <span class="pill">needs a password</span></> : null}</td>
      <td>{r.f.network || "untagged"}</td><td>{r.f.bands ? `${r.f.bands} GHz` : "2.4 and 5 GHz"}</td>
      <td>{r.f.devices.length ? r.f.devices.map(apName).join(", ") : "all"}</td>
    </>}
    form={(r) => <>
      <div class="form">
        <label>Name (SSID)<Text k="ssid" spellcheck={false} /></label>
        <label>Password (8–63 characters)<Text k="password" type="password" autocomplete="new-password" placeholder={needsPassword(r) ? "" : "empty = keep"} /></label>
        <label>Network<Choice k="network" opts={[["", "The access point's own (untagged)"], ...nets]} /></label>
        <label>Bands<Choice k="bands" opts={[["", "2.4 and 5 GHz"], ["2.4", "2.4 GHz only"], ["5", "5 GHz only"]]} /></label>
        <div class="f-aps">Access points<Picks k="devices" items={picks(r)} empty="All" all="All" /></div>
        <label class="check"><Check k="iot" />For simple devices (lamps, plugs)</label>
        <label class="check"><Check k="isolated" />Clients cannot reach each other</label>
        <label class="check"><Check k="hidden" />Hide the name</label>
      </div>
      {needsPassword(r) && <p class="warn">{r.orig ? "With a new name it needs its password again" : "It needs a password"}: without one the access points are sent nothing.</p>}
      <p class="hint">For simple devices: leaves out the hints to change band or access point, which some of them cannot handle. Clients on different access points can still reach each other.</p>
      <FormFoot what="network" />
    </>} />;
});
$("addwifi").addEventListener("click", () => { wifis.add({ ssid: "" }, false); openLast(wifis, "unifiwifi", "ssid"); updatePending(); });
const COUNTRIES = ["AT", "BE", "BG", "CH", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GB", "GR", "HR", "HU", "IE", "IS", "IT", "LI", "LT", "LU", "LV", "MT", "NL", "NO", "PL", "PT", "RO", "SE", "SI", "SK"];
{
  const name = new Intl.DisplayNames(["en"], { type: "region" });
  $("unificountry").replaceChildren(el("option", { value: "", textContent: "not set" }),
    ...COUNTRIES.map((c): [string, string] => [c, name.of(c)]).sort((a, b) => a[1].localeCompare(b[1])).map(([value, textContent]) => el("option", { value, textContent })));
}

export function renderUnifiConfig(list: UnifiDeviceCfg[], wifi: UnifiWifiCfg[] = []) {
  hideLogin();
  radios.set(list.flatMap((d) => (d.radio ?? []).map((r) => ({ ...r, mac: d.mac }))));
  wifis.set(wifi);
  ports.set(list.flatMap((d) => (d.port ?? []).map((p) => ({ ...p, mac: d.mac }))));
  devs.set(list);
}
export const readUnifi = (): UnifiDeviceCfg[] => devs.values().map((d) => {
  const list = saved(d.mac).map(({ p: { mac: _, ...p } }) => p);
  if (list.length) d.port = list; else delete d.port;
  const rs = savedRadios(d.mac).map(({ p: { mac: _, ...p } }) => p);
  if (rs.length) d.radio = rs; else delete d.radio;
  return d;
});
const devRow = (mac: string) => devs.rows.value.find((r) => r.f.mac === mac);
const devPath = (mac: string) => `unifi.device[${devs.rows.value.findIndex((r) => r.f.mac === mac)}]`;

let last: Status = null;

// ---- Where on the page: a tab, or a device of ours
type Tab = "devices" | "topology" | "wifi" | "clients" | "channels" | "settings";
let tab: Tab = "devices", openMac: string = null, openClient: string = null, openPort: number = null;
const tabPath = (t: Tab) => "#/unifi" + (t === "devices" ? "" : "/" + t);
// The address whose place on the page was found again.
let placed = "";
function follow() {
  const hash = location.hash, top = lastTop();
  const [page, t, mac] = location.hash.replace(/^#\/?/, "").split("?")[0].split("/");
  // From another page the menu leads back to the tab left open, on this one to the devices.
  $("unifilink").setAttribute("href", tabPath(page === "unifi" ? "devices" : tab));
  if (page !== "unifi") { placed = ""; hideLogin(); return; }
  const to = t === "device" && mac ? mac.toLowerCase() : null, client = t === "client" && mac ? mac.toLowerCase() : null;
  if (to !== openMac) openPort = null;
  if (client !== openClient || t === "clients" && tab !== "clients") { stays = null; askedMs = 0; }
  [openMac, openClient] = [to, client];
  tab = client ? "clients" : t === "wifi" || t === "settings" || t === "clients" || t === "channels" || t === "topology" ? t : "devices";
  if (tab !== "settings") hideLogin();
  draw();
  // Once it is drawn. Not shown yet: route() does that, and this.
  if (hash !== placed && !$("unifidevice").closest(".page").hidden) { placed = hash; window.scrollTo(0, top); }
}
window.addEventListener("hashchange", follow);
/** Goes there at once; the browser's Back returns. */
export function goTo(where: "" | "topology" | "wifi" | "settings" | `device/${string}` | `client/${string}`) {
  location.hash = "#/unifi" + (where && "/" + where);
  follow();
}
/** Where a setting of [unifi] is edited, as a page's address. */
export function placeOf(path: string): string {
  const mac = devs.rows.value[Number(/^unifi\.device\[(\d+)\]/.exec(path)?.[1] ?? -1)]?.f.mac;
  return mac ? `unifi/device/${mac}` : /^unifi\.(wifi|mesh|country)/.test(path) ? "unifi/wifi" : /^unifi\.device/.test(path) ? "unifi" : "unifi/settings";
}
const within = (paths: string[], p: string) => paths.some((x) => x === p || x.startsWith(p + "."));
const Dot = ({ here }: { here: (path: string) => boolean }) => issuePaths.value.some(here) ? <i class="mk bad" title="The router refused a setting here" />
  : changedPaths.value.some(here) ? <i class="mk" title="Unsaved changes" /> : null;

/** A row for every port the switch has. */
function fillPorts(d: UnifiDevice) {
  const have = new Set(ports.rows.value.filter((r) => r.orig.mac === d.mac).map((r) => r.orig.port));
  const more = d.ports.filter((p) => !have.has(p.port)).map((p): PortOf => ({ port: p.port, mac: d.mac }));
  if (more.length) ports.rows.value = [...ports.rows.value, ...more.map(ports.row)];
}
/** The network that is untagged for it. */
const base = (d: UnifiDevice) => d.base ?? d.network;
/** The networks on the router's port that leads to the switch: only those get there. */
function netsFor(d: UnifiDevice) {
  const all = readNets() ?? cfgOrig?.network ?? [], port = (n: { ports?: string[] }) => n?.ports?.[0] ?? "lan0";
  const here = all.find((n) => n.name === d.network);
  return all.filter((n) => n.name && n.name !== base(d) && n.vlan && port(n) === port(here));
}
const speed = (p: { up: boolean; speed: number }) => !p.up ? "no link" : p.speed >= 1000 ? `${p.speed / 1000} Gbit/s` : `${p.speed} Mbit/s`;

/** What the switch really does with a port, against what it says it applied (it confirms anything). */
export function mismatch(d: UnifiDevice, p: UnifiPort, want: UnifiPortCfg | undefined, nets: { name: string; vlan?: number }[]): string {
  if ((d.config !== "applied" && d.config !== "checking" && d.config !== "lost") || p.uplink) return "";
  if (want?.enabled === false) return p.up ? "still on" : "";
  if (want?.poe === false && p.poe) return "still supplies power";
  const vlan = (n: string | undefined) => !n || n === base(d) ? 1 : nets.find((x) => x.name === n)?.vlan;
  const may = want?.tagged ? [want.network, ...want.tagged].map(vlan) : [1, ...nets.map((n) => n.vlan)];
  const odd = (p.vlans ?? []).filter((v) => !may.includes(v));
  return odd.length ? `devices in ${odd.map((v) => v === 1 ? base(d) : nets.find((n) => n.vlan === v)?.name ?? `VLAN ${v}`).join(", ")}` : "";
}

const CONFIG: Record<string, [string, string]> = {
  none: ["", ""],
  waiting: ["Waiting", "The device gets this with its next report, within about 10 s, after any other device that is being changed."],
  sent: ["Sent", "Waiting for the device to confirm it. The first configuration can stop its ports or its Wi-Fi for a minute."],
  first: ["First configuration", "With the defaults only, as this model was never tried. Your settings follow half a minute after it has it, with every port back."],
  lost: ["Look at the ports", ""],
  checking: ["Not moved yet", ""],
  applied: ["Applied", "The device has this configuration."],
  failed: ["Failed", "The device did not confirm it within 3 minutes. It is not sent again by itself."],
  refused: ["Not sent", ""],
};

/** What is sent, how far it is, and why not. */
function Delivery({ d }: { d: UnifiDevice }) {
  const [text, why] = CONFIG[d.config ?? "none"];
  return text ? <p class={["failed", "refused", "lost"].includes(d.config) ? "warn" : "hint"} data-state={d.config}><b>{text}.</b> {d.problem ?? why}{" "}
    {d.config === "failed" && <button type="button" class="plain" onClick={() => act("retry", d)}>Send again</button>}
    {d.config === "first" && d.problem && <button type="button" class="plain" onClick={() => act("retry", d)}>Go on anyway</button>}
    {d.config === "lost" && <button type="button" class="plain" onClick={() => act("retry", d)}>That is fine</button>}</p> : null;
}
const manage = (d: UnifiDevice, on: boolean) => {
  const row = devRow(d.mac);
  if (on) devs.add({ mac: d.mac }, false); else if (row) devs.remove(row.id);
  draw(); updatePending();
};
const only = (row: Row<UnifiDeviceCfg>) => ({ rows: { value: [row] }, update: (id: number, k: string, v: any) => devs.update(id, k, v) }) as unknown as List<UnifiDeviceCfg>;

/** Set from here, or only watched. */
function Managed({ d, what, off }: { d: UnifiDevice; what: string; off: ComponentChildren }) {
  const row = devRow(d.mac);
  return <>
    <label class="check"><input type="checkbox" data-x data-path={`${devPath(d.mac)}.mac`} checked={!!row} onChange={(e) => manage(d, (e.currentTarget as HTMLInputElement).checked)} /><span>{what}</span></label>
    {!row && <p class="hint">Off: it keeps the configuration it has{d.foreign && ", from its old controller"}, and is only watched. {off}</p>}
  </>;
}
const Untried = ({ d, why }: { d: UnifiDevice; why: ComponentChildren }) => d.support !== "untested" ? null
  : <Rows list={only(devRow(d.mac))} path={() => devPath(d.mac)}>{(r) => <>
    <label class="check"><Check k="untested" /><span>Use this model though leatos was never tried with it</span></label>
    {!r.f.untested && <p class="warn">{why}</p>}</>}</Rows>;

/** A device by its MAC address: one of ours, another UniFi device, or a DHCP client; else only the address. */
function who(mac: string): { name: string; known: boolean; ours?: boolean } {
  const d = last?.unifi?.devices?.find((x) => x.mac === mac);
  const text = d ? shown(d) : nameOf(last, mac);
  return { name: text || mac, known: !!text, ours: !!d };
}
/** What is plugged into a port, without what is behind another switch there. */
export function pluggedIn(p: UnifiPort | undefined, all: UnifiDevice[]): string[] {
  const at = p?.connected ?? [];
  return at.filter((m) => !at.some((x) => x !== m && all.find((d) => d.mac === x)?.ports?.some((q) => !q.uplink && q.connected?.includes(m))));
}
/** The switch port of ours a device is plugged into. */
function where(mac: string): { d: UnifiDevice; port: number } | null {
  const all = last?.unifi?.devices ?? [];
  // Seen also by a switch further up without LLDP: the one with the fewest devices there is nearest.
  const at = all.flatMap((d) => (d.ports ?? []).filter((p) => !p.uplink && pluggedIn(p, all).includes(mac)).map((p) => ({ d, port: p.port, hosts: p.hosts })));
  return at.sort((a, b) => a.hosts - b.hosts)[0] ?? null;
}
const Named = ({ mac }: { mac: string }) => { const w = who(mac); return w.ours ? <a href={`#/unifi/device/${mac}`}>{w.name}</a> : <span class={w.known ? undefined : "mono"}>{w.name}</span>; };

/** The networks a port carries, in few words. */
const carries = (d: UnifiDevice, f: Row<PortOf>["f"]) => (f.network || base(d))
  + (f.tagged === "all" ? " + all" : f.tagged === "some" && f.nets.some((n: string) => n !== f.network) ? ` + ${f.nets.filter((n: string) => n !== f.network).length}` : "");
/** Next to nothing: a device that only says that it is there. */
const IDLE = 1000;
const flowTitle = (b: UnifiBps) => `Going through now: ${bits(b[0])} down (away from the router), ${bits(b[1])} up`;
/** In the colours of download and upload on the other pages. */
const Down = () => <i class="adown">↓</i>, Up = () => <i class="aup">↑</i>;
/** What goes through now. `bps` left out or null: not known. */
const Flow = ({ bps }: { bps?: UnifiBps }) => !bps ? <span class="muted">–</span> : bps[0] < IDLE && bps[1] < IDLE ? <span class="muted" title={flowTitle(bps)}>idle</span>
  : <span class="flow" title={flowTitle(bps)}><span><Down /> {bits(bps[0])}</span> <span><Up /> {bits(bps[1])}</span></span>;
/** In a small space: 12M. */
const tiny = (n: number) => { const [v, unit] = n >= 1e9 ? [n / 1e9, "G"] : n >= 1e6 ? [n / 1e6, "M"] : [n / 1e3, "k"]; return (v < 9.95 && unit !== "k" ? v.toFixed(1) : v.toFixed(0)) + unit; };
/** All of them together; null if none is known. */
export const flowSum = (list: { bps?: UnifiBps }[]): UnifiBps => list.reduce<UnifiBps>((s, { bps: b }) => !b ? s : [(s?.[0] ?? 0) + b[0], (s?.[1] ?? 0) + b[1]], null);
/** To and from all that hangs on a device: its Wi-Fi, or the ports that do not lead to the router. */
const through = (d: UnifiDevice): UnifiBps => away(d) ? null : isAp(d) ? flowSum(d.wifis ?? []) : d.ports?.some((p) => p.uplink) ? flowSum(d.ports.filter((p) => p.up && !p.uplink)) : null;
const short = (p: UnifiPort) => !p.up ? "no link" : p.blocked ? "blocked" : p.speed >= 1000 ? `${p.speed / 1000} G` : `${p.speed} M`;

/** Opens its settings, and shows what went through it. */
function choosePort(d: UnifiDevice, n: number | null) { openPort = n; pickFlow(d.mac, n === null ? "all" : String(n)); draw(); }

function Ports({ d }: { d: UnifiDevice }) {
  const row = devRow(d.mac), nets = netsFor(d), names = nets.map((n) => n.name);
  // As saved: that is what the switch was sent.
  const sentPorts = cfgOrig?.unifi?.device?.find((x) => x.mac === d.mac)?.port ?? [];
  const mine: Row<PortOf>[] = row ? ports.rows.value.filter((r) => r.orig.mac === d.mac).sort((a, b) => a.orig.port - b.orig.port) : [];
  const path = (r: Row<PortOf>) => `${devPath(d.mac)}.port[${saved(d.mac).findIndex((s) => s.r.id === r.id)}]`;
  const odd = (n: number) => { const p = d.ports.find((x) => x.port === n); return row && p ? mismatch(d, p, sentPorts.find((x) => x.port === n), nets) : ""; };
  // Also a port that is set but not reported now.
  const all = [...new Set([...d.ports.map((p) => p.port), ...mine.map((r) => r.orig.port)])].sort((a, b) => a - b);
  const open = mine.find((r) => r.orig.port === openPort), p = d.ports.find((x) => x.port === openPort);
  // On every port or on none, so that the lines stay level.
  const flows = d.ports.some((x) => x.up && x.bps);
  return <div class="card"><h3>Ports</h3>
    <Managed d={d} what="Set this switch's ports from here" off="Turning this on replaces its whole configuration with the one below." />
    {row && <>
      <Delivery d={d} />
      {d.foreign && <p class="warn">It still runs the settings of its old controller, which its reports do not tell. Set every port below as it is there before you save, or fill them in from its settings: all of it is sent at once, and a port left as it is here gets every network.</p>}
      {d.foreign && <Import d={d} />}
      <Untried d={d} why={<>Switches of this family take the same configuration as far as is known, but nobody tried this one. If it goes wrong, only its reset button helps, and its ports are down until then. {d.foreign ? "leatos watches that every port comes back." : "leatos sends the defaults first and waits for every port to come back."}</>} />
    </>}
    <div class="uports">{all.map((n) => {
      const x = d.ports.find((q) => q.port === n), r = mine.find((q) => q.orig.port === n), wrong = odd(n), off = r && !r.f.enabled;
      const at = pluggedIn(x, last?.unifi?.devices ?? []).map(who).filter((w) => w.known).map((w) => w.name).join(", ");
      const nets = x?.uplink ? "to router" : r ? carries(d, r.f) : "";
      return <button type="button" class={"uport" + (off ? " off" : x?.up ? " up" : "") + (wrong || x?.blocked ? " odd" : "")} data-port={n} disabled={!r} aria-pressed={!!r && n === openPort}
        title={[`Port ${n}`, x && speed(x), at && `connected: ${at}`, x?.hosts && `${x.hosts} device${x.hosts > 1 ? "s" : ""}`, x?.up && x.bps && flowTitle(x.bps), x?.blocked && "blocked by the spanning tree: there is another way", wrong && `not as set: ${wrong}`].filter(Boolean).join(", ")}
        onClick={() => choosePort(d, openPort === n ? null : n)}>
        <span class="unum">{n}<span class="uname">{r?.f.name.trim()}</span>{r && <Dot here={(c) => within([c], path(r))} />}</span>
        <span class="unet">{nets || "–"}</span>
        <small>{off ? "off" : x ? short(x) : "–"}{x?.poe ? <span class="upoe" title="PoE: power it supplies"> {(x.poe / 1000).toFixed(1)} W</span> : null}</small>
        {flows && <small class="uflow">{!x?.up || !x.bps ? "\u00a0" : x.bps[0] < IDLE && x.bps[1] < IDLE ? "idle" : <><Down />{tiny(x.bps[0])} <Up />{tiny(x.bps[1])}</>}</small>}
        {at && <small class="uat">→ {at}</small>}
      </button>;
    })}</div>
    {all.map((n) => odd(n) && <p class="warn" title="The switch confirmed the configuration, but does something else.">Port {n} is not as set: {odd(n)}</p>)}
    {all.map((n) => d.ports.find((x) => x.port === n)?.blocked && <p class="warn">Port {n} is blocked by the spanning tree: there is a second way to the same place. That is right for a spare cable; otherwise unplug one of the two.</p>)}
    {row && !open && <p class="hint">Click a port to set it. “lan + all”: lan untagged, every other network tagged.</p>}
    {open && <Rows list={{ rows: { value: [open] }, update: (id: number, k: string, v: any) => ports.update(id, k, v) } as unknown as List<PortOf>} path={path}>{(r) => <div class="uportedit">
      <div class="cardhead"><h4>Port {openPort}<span class="hint">{p ? speed(p) : "not reported"}{p?.hosts ? `, ${p.hosts} device${p.hosts > 1 ? "s" : ""}` : ""}{p?.poe ? `, supplies ${(p.poe / 1000).toFixed(1)} W` : ""}</span>{p?.up && p.bps ? <span class="hint"><Flow bps={p.bps} /></span> : null}</h4>
        <button type="button" class="plain" onClick={() => choosePort(d, null)}>Close</button></div>
      {p?.connected?.length > 0 && <p class="uplugged">Connected: {pluggedIn(p, last?.unifi?.devices ?? []).map((m, i) => <>{i > 0 && ", "}<Named mac={m} /></>)}</p>}
      <div class="form"><label>Name<Text k="name" placeholder={`Port ${openPort}`} /></label>
        {!p?.uplink && <>
          <label>Network<Choice k="network" opts={[["", `${base(d)} (untagged)`], ...names]} /></label>
          <label>Tagged networks<Choice k="tagged" opts={[["all", "all others"], ["none", "none"], ["some", "only…"]]} /></label>
          {r.f.tagged === "some" && <div class="f-aps">Only these<Picks k="nets" items={[...(r.f.network ? [[base(d), base(d)] as [string, string]] : []), ...names.filter((x) => x !== r.f.network).map((x): [string, string] => [x, x])]} /></div>}
          <label class="check"><Check k="enabled" />Port on</label>
          {p?.poe != null && <label class="check"><Check k="poe" />Supply power (PoE)</label>}
        </>}</div>
      {p?.poe && !p.uplink && r.orig?.poe !== false && d.config === "applied" && !away(d) ? <div class="row"><button type="button" class="plain" disabled={d.cycling != null} onClick={() => cyclePower(d, p)}
        title="Takes the power from this port for a moment, to restart a device that hangs.">{d.cycling === openPort ? "Power is off and on again…" : "Switch power off and on"}</button></div> : null}
      {p?.uplink ? <p class="hint">Leads to this router: carries every network and stays on.</p>
        : <p class="hint">Network: for a device that knows nothing of VLANs. Tagged: for access points, servers and other switches. Only networks on the same port of this router can be chosen.</p>}
    </div>}</Rows>}
  </div>;
}

// ---- Access points
const BANDS: Record<string, string> = { ng: "2.4 GHz", na: "5 GHz", "6e": "6 GHz" };
const band = (b: string) => BANDS[b] ?? (b || "–");
const isAp = (d: UnifiDevice) => !!(d.radios?.length || d.wifis?.length);

const cfgBand = (b: string): WifiBand | undefined => b === "ng" ? "2.4" : b === "na" ? "5" : undefined;
const CHANNELS: Record<WifiBand, (width: number) => number[]> = {
  "2.4": () => [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
  "5": (w) => [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140].filter((c) => c <= (w === 80 ? 128 : w === 20 ? 140 : 136)),
};

/** Saved networks that an access point does not send, though it says it applied them (it confirms anything). */
export function missing(d: UnifiDevice, list: UnifiWifiCfg[]): string[] {
  if (d.config !== "applied") return [];
  return list.filter((w) => w.enabled !== false && (!w.devices || w.devices.includes(d.mac)))
    .flatMap((w) => (w.bands ?? ["2.4", "5"] as WifiBand[]).filter((b) => !d.wifis?.some((x) => x.up && x.ssid === w.ssid && cfgBand(x.band) === b)).map((b) => `${w.ssid} on ${b} GHz`));
}

function fillRadios(d: UnifiDevice) {
  const have = radios.rows.value.filter((r) => r.orig.mac === d.mac).map((r) => r.orig.band);
  const more = (d.radios ?? []).map((r) => cfgBand(r.band)).filter((b) => b && !have.includes(b));
  if (more.length) radios.rows.value = [...radios.rows.value, ...more.map((b) => radios.row({ band: b, mac: d.mac }))];
}

/** By radio to another access point, or others to this one: as a UniFi controller calls it. */
function Mesh({ d }: { d: UnifiDevice }) {
  return <Rows list={only(devRow(d.mac))} path={() => devPath(d.mac)}>{(r) => <><h4 class="sech">Mesh</h4>
    {r.f.mesh_connect ? <p class="hint">Mesh Parent is on with it: others can connect to this one, too.</p>
      : <label class="check"><Check k="mesh_parent" /><span>Mesh Parent<small> access points without a cable can connect to this one</small></span></label>}
    <label class="check"><Check k="mesh_connect" /><span>Mesh Connect<small> it has no cable and connects to a Mesh Parent</small></span></label>
    {r.f.mesh_connect && !d.by_radio && <p class="warn">It is connected by cable now. Once this is applied, unplug the cable and power it another way: by cable and radio at once, the network can go round in a loop.</p>}
    {!r.f.mesh_connect && d.by_radio && <p class="warn">It is connected by radio: without Mesh Connect it is sent nothing, as that would cut it off.</p>}
  </>}</Rows>;
}

/** What each radio does, and how it is set. */
function Radios({ d }: { d: UnifiDevice }) {
  const row = devRow(d.mac), away = missing(d, cfgOrig?.unifi?.wifi ?? []);
  const mine = row ? radios.rows.value.filter((r) => r.orig.mac === d.mac).sort((a, b) => Number(a.orig.band) - Number(b.orig.band)) : [];
  const path = (r: Row<RadioOf>) => `${devPath(d.mac)}.radio[${savedRadios(d.mac).findIndex((s) => s.r.id === r.id)}]`;
  const wifis = [...d.wifis ?? []].sort((a, b) => Number(a.mesh) - Number(b.mesh) || a.ssid.localeCompare(b.ssid) || a.band.localeCompare(b.band));
  return <div class="card"><h3>Wi-Fi</h3>
    {d.support ? <Managed d={d} what="Set this access point's Wi-Fi from here" off={<>Turning this on replaces its whole configuration with the networks of the <a href="#/unifi/wifi">Wi-Fi</a> tab.</>} />
      : <p class="hint">Only watched: this router cannot set up this model or firmware.</p>}
    {row && d.support && <>
      <Delivery d={d} />
      {away.length > 0 && <p class="warn">Not on the air: {away.join(", ")}. After a change this can take a minute, on channels 52 to 140 up to ten.</p>}
      {d.foreign && <p class="warn">It still runs the settings of its old controller. Fill in its Wi-Fi from them, or enter every network in the <a href="#/unifi/wifi">Wi-Fi</a> tab before you save, with the same names and passwords: its clients then find them again.</p>}
      {d.foreign && <Import d={d} />}
      <Untried d={d} why="What it is sent follows the settings of one of this model, but none was ever sent it. If it goes wrong, its Wi-Fi is gone until its reset button is pressed." />
    </>}
    {mine.length > 0 && d.support && <><h4 class="sech">Radios</h4><div class="tw"><table class="etab">
      <tr>{["Band", "Channel", "Width", "Power"].map((h) => <th>{h}</th>)}</tr>
      <Rows list={{ rows: { value: mine }, update: (id: number, k: string, v: any) => radios.update(id, k, v) } as unknown as List<RadioOf>} path={path}>{(r) => {
        const b = r.orig.band;
        return <tr><td>{b} GHz</td>
          <td>{b === "5" && row.f.mesh_connect ? <span class="muted" title="On the mesh link it uses the channel of its Mesh Parent.">as its parent</span> : <Choice k="channel" opts={[["", "automatic"], ...CHANNELS[b](Number(r.f.width)).map(String)]} />}</td>
          <td><Choice k="width" opts={[["", b === "5" ? "40 MHz (default)" : "20 MHz (default)"], ["20", "20 MHz"], ["40", "40 MHz"], ...(b === "5" ? [["80", "80 MHz"] as [string, string]] : [])]} /></td>
          <td><Choice k="power" opts={[["", "automatic"], "low", "medium", "high"]} /></td></tr>;
      }}</Rows>
    </table></div></>}
    {mine.length > 0 && cfgOrig?.unifi?.choose_channels && <p class="hint">The router may use another channel {cfgOrig.unifi.choose_channels === "all" ? "than the one set here" : "where it is automatic"}: <a href="#/unifi/channels">Channels</a>.</p>}
    {row && d.support && <Mesh d={d} />}
    {wifis.length > 0 && <><h4 class="sech">On the air</h4><div class="tw"><table class="etab">
      <tr>{["Wi-Fi", "Band", "Channel", "Power", "Channel busy", "Clients", "Traffic now"].map((h) => <th>{h}</th>)}</tr>
      {wifis.map((w) => <tr><td>{wifiName(w)}</td><td>{band(w.band)}</td>
        {w.up ? <><td>{w.channel}{w.width ? <small> {w.width} MHz</small> : null}</td><td>{w.power ? `${w.power} dBm` : "–"}</td></> : <td colSpan={2} class="muted">off</td>}
        <td>{(() => { const r = d.radios?.find((r) => r.band === w.band); return r ? `${r.busy} %` : "–"; })()}</td><td>{w.clients.length}</td><td class="nowrap"><Flow bps={w.bps} /></td></tr>)}
    </table></div><p class="hint">Traffic is an average over about 10 seconds. <Down /> goes to the clients, <Up /> comes from them.</p></>}
  </div>;
}
const wifiName = (w: UnifiWifi) => w.mesh ? "Mesh link" : w.ssid || "no name";

// ---- Mesh links: an access point uses another MAC address there than the one it is known by.
const NO_MAC = "00:00:00:00:00:00";
const parentOf = (d: UnifiDevice) => !d.joined || d.joined === NO_MAC ? undefined
  : last?.unifi?.devices.find((p) => p !== d && p.wifis?.some((w) => w.mesh && w.bssid === d.joined));
/** Which of our devices is `mac` on the mesh link `w`: of those that say they hang on it, the one
 * with that address but for its first byte (marked as made up), or the only one there. */
function hangingOn(w: UnifiWifi, mac: string) {
  const there = !w.bssid || w.bssid === NO_MAC ? [] : (last?.unifi?.devices ?? []).filter((d) => d.joined === w.bssid);
  return there.find((d) => [d.mac, ...(d.wifis ?? []).map((x) => x.bssid)].some((m) => m?.slice(2) === mac.slice(2)))
    ?? (there.length === 1 && w.clients.length === 1 ? there[0] : undefined);
}
const Signal = ({ dbm }: { dbm: number }) => <td class={dbm < WEAK ? "warn" : undefined} title="Closer to 0 is better; below −75 dBm is weak.">{dbm ? `${dbm} dBm` : "–"}</td>;
const rateText = (c: { rate: number }) => c.rate ? `${Math.round(c.rate / 1000)} Mbit/s` : "–";
/** The access points that hang on this one by radio. */
function MeshLinks({ d }: { d: UnifiDevice }) {
  const list = (d.wifis ?? []).filter((w) => w.mesh).flatMap((w) => w.clients.map((c) => ({ c, ap: hangingOn(w, c.mac) })))
    .sort((a, b) => Number(!a.ap) - Number(!b.ap) || byMac(a.c, b.c));
  return !list.length ? null : <div class="card"><h3>Connected by mesh <span class="pill">{list.length}</span></h3>
    <p class="hint">Access points without a cable that use this one. They are offline whenever it is.</p>
    <div class="tw"><table class="etab">
      <tr>{["Access point", "Address", "Signal", "Link speed", "Traffic now", "Last heard"].map((h) => <th>{h}</th>)}</tr>
      {list.map(({ c, ap }) => <tr>
        <td>{ap ? <a href={`#/unifi/device/${ap.mac}`}>{shown(ap)}</a> : <><span class="muted">not known here</span><small class="mono"> {c.mac}</small></>}</td>
        <td class="mono">{ap?.ip || c.ip || "–"}</td><Signal dbm={c.signal} /><td>{rateText(c)}</td><td class="nowrap"><Flow bps={c.bps} /></td><td>{seen(c.idle_s)}</td></tr>)}
    </table></div>
  </div>;
}

/** Clients asked to connect again, until when to say so: the access point hears it with its next report. */
const kicked = signal<Record<string, number>>({});
async function reconnect(d: UnifiDevice, mac: string) {
  kicked.value = { ...kicked.value, [mac]: Date.now() + 15000 };
  if (await act("kick", d, undefined, `&client=${encodeURIComponent(mac)}`)) kicked.value = { ...kicked.value, [mac]: 0 };
}
function Reconnect({ d, mac }: { d: UnifiDevice; mac: string }) {
  const asked = kicked.value[mac] > Date.now();
  return <button type="button" class="plain" disabled={asked} onClick={() => reconnect(d, mac)}
    title="Disconnects it for a moment. It then connects again by itself and chooses the access point anew, which can be this one.">{asked ? "Asked" : "Reconnect"}</button>;
}
/** Kept away from there for 3 minutes: some devices always choose the first access point they find. */
function Elsewhere({ d, mac }: { d: UnifiDevice; mac: string }) {
  const asked = kicked.value[mac] > Date.now();
  const run = async () => {
    if (!(await ask("Try another access point?", `${shown(d)} does not take this device for 3 minutes, so it has to choose another one. If none is in reach, it is offline until then.`, "Try"))) return;
    kicked.value = { ...kicked.value, [mac]: Date.now() + 180_000 };
    if (await act("away", d, undefined, `&client=${encodeURIComponent(mac)}`)) kicked.value = { ...kicked.value, [mac]: 0 };
  };
  return <button type="button" class="plain" disabled={asked} onClick={run}>Try another access point</button>;
}

function Clients({ d }: { d: UnifiDevice }) {
  const list = (d.wifis ?? []).filter((w) => !w.mesh).flatMap((w) => w.clients.map((c) => ({ w, c, name: nameOf(last, c.mac, c.hostname), ip: leaseOf(last, c.mac)?.ip || c.ip })))
    .sort((a, b) => a.w.ssid.localeCompare(b.w.ssid) || Number(!a.name) - Number(!b.name) || (a.name ?? "").localeCompare(b.name ?? "") || byMac(a.c, b.c));
  const refused: string[] = devRow(d.mac)?.f.refuse ?? [];
  return <div class="card"><h3>Clients <span class="pill">{list.length}</span></h3>
    {refused.length > 0 && <p class="hint">Not taken here: {refused.map((m, i) => <>{i > 0 && ", "}<a href={`#/unifi/client/${m}`}><ClientName st={last} mac={m} none={m} /></a></>)}.</p>}
    {!list.length ? <p class="hint">Nobody is connected.</p> : <div class="tw"><table class="etab">
      <tr>{["Client", "Address", "Wi-Fi", "Signal", "Link speed", "Traffic now", "Last heard", ""].map((h) => <th>{h}</th>)}</tr>
      {list.map(({ w, c, name, ip }) => <tr>
        <td><a href={`#/unifi/client/${c.mac}`} title="Where it was in the last 24 hours"><ClientName st={last} mac={c.mac} told={c.hostname} /></a><small class="mono"> {c.mac}</small></td>
        <td class="mono">{ip || <span class="muted" title="It has no DHCP lease here, and the access point does not know its address.">not known</span>}</td><td>{wifiName(w)}<small> {band(w.band)}</small></td>
        <Signal dbm={c.signal} /><td>{rateText(c)}</td><td class="nowrap"><Flow bps={c.bps} /></td><td>{seen(c.idle_s)}</td><td>{d.state === "adopted" && <Reconnect d={d} mac={c.mac} />}</td></tr>)}
    </table></div>}
  </div>;
}

// ---- The view of one device
const shown = (d: UnifiDevice) => nameOf(last, d.mac, d.hostname, devRow(d.mac)?.f.name) || d.mac;
const away = (d: UnifiDevice) => d.seen_s === null || d.seen_s > 60;
/** Its state as a coloured word; a configuration on its way, or one that needs a look, comes first. */
function State({ d }: { d: UnifiDevice }) {
  if (restarting(d)) return <span class="pill acc" title="It was told to restart. It is back in a few minutes.">Restarting</span>;
  const [text, why] = adoptedState(d), c = devRow(d.mac) && d.state === "adopted" && !away(d) ? d.config : undefined;
  if (["failed", "refused", "lost"].includes(c)) return <span class="pill bad" title={d.problem ?? CONFIG[c][1]}>Needs a look</span>;
  if (["waiting", "sent", "first", "checking"].includes(c)) return <span class="pill acc" title={d.problem ?? CONFIG[c][1]}>{c === "checking" ? CONFIG[c][0] : "Updating"}</span>;
  return <span class={"pill" + (text === "Connected" ? " ok" : text === "Not reporting" || text === "Was reset" ? " bad" : "")} title={why}>{text}</span>;
}

function DeviceSettings({ d }: { d: UnifiDevice }) {
  const row = devRow(d.mac), ap = isAp(d);
  if (!row || (ap && !d.support)) return null;
  return <div class="card"><h3>Name, address and light</h3>
    <Rows list={only(row)} path={() => devPath(d.mac)}>{() => <>
      <div class="form"><label>Name<Text k="name" placeholder={d.hostname} /></label>
        {/* Refused by the router with Mesh Connect; one set before can still be taken back. */}
        <label>Management network{row.f.mesh_connect && !row.f.management ? <select disabled><option>{base(d)} (untagged)</option></select>
          : <Choice k="management" opts={[["", `${base(d)} (untagged)`], ...(row.f.mesh_connect ? [row.f.management] : netsFor(d).map((n) => n.name))]} />}</label></div>
      {row.f.mesh_connect && <p class={row.f.management ? "warn" : "hint"}>{row.f.management ? `With Mesh Connect its own address has to be in ${base(d)}: choose that, or it is sent nothing.` : `With Mesh Connect its own address stays in ${base(d)}. Its Wi-Fi networks can be in any network.`}</p>}
      {row.f.management && !row.f.mesh_connect && row.f.management !== d.network && <p class="hint">{ap ? <>The network of the access point's own address; its Wi-Fi networks stay where they are. It first gets a second address there and moves once this router reaches it at that one; until then it stays in {d.network}. Every switch port on the way must carry the network. If it is lost afterwards, only its reset button brings it back.</> : <>The network of the switch's own address. It moves once it hears this router there; until then it stays in {d.network}. If it is lost on the way, only its reset button brings it back.</>}</p>}
      <label class="check"><Check k="leds" /><span>Status light on<small> {ap ? "its Wi-Fi may stop for some seconds when this is changed" : "the light of the device, not those of its ports"}</small></span></label>
    </>}</Rows>
  </div>;
}

/** Lowest first: the root. */
const PRIORITIES = Array.from({ length: 16 }, (_, i) => i * 4096);
function SpanningTree({ d }: { d: UnifiDevice }) {
  const row = devRow(d.mac);
  if (!row || !d.support || !d.ports?.length) return null;
  if (!d.stp) return <div class="card"><h3>Spanning tree</h3><p class="hint">This switch has none. If two of its ports are connected in a loop, it does not stop that.</p></div>;
  const sent = cfgOrig?.unifi?.device?.find((x) => x.mac === d.mac), want = sent?.spanning_tree_priority ?? 32768, { priority, root } = d.stp;
  return <div class="card" id="unifistp"><h3>Spanning tree</h3>
    <p class="hint">If cables form a loop, the switches leave one of them unused; without that a loop stops the whole network. It also lets a spare cable take over. The switch with the lowest priority number is the root, the one all ways lead to: best the switch right at this router. Switches with the same number choose by their MAC addresses.</p>
    <Rows list={only(row)} path={() => devPath(d.mac)}>{(r) => <>
      <div class="form"><label>Priority<Choice k="spanning_tree_priority" opts={PRIORITIES.map((p): [string, string] => [p === 32768 ? "" : String(p), `${p}${p === 32768 ? " (default)" : p === 4096 ? " (for the root)" : ""}`])} /></label></div>
      <label class="check"><Check k="spanning_tree" /><span>Spanning tree on</span></label>
      {!r.f.spanning_tree && <p class="warn">Off, a loop is not stopped any more: one cable plugged in wrong can bring down your whole network, also this page.</p>}
    </>}</Rows>
    {sent?.spanning_tree !== false && root && <p class="hint">Root now: {root === d.mac ? "this switch" : <Named mac={root} />}.</p>}
    {d.config === "applied" && sent?.spanning_tree !== false && root === d.mac && priority != null && priority !== want && <p class="warn">The switch confirmed the configuration, but still reports priority {priority} instead of {want}.</p>}
  </div>;
}

/** Newer firmware, and what would become of the device with it. */
function NewFirmware({ d }: { d: UnifiDevice }) {
  const r = d.release;
  if (!r?.newer) return null;
    return <p class="hint" id="unifinewer"><b>Firmware {r.version} is available</b>{r.date && ` (from ${r.date})`}, this device has {d.version}. {!d.support ? ""
    : r.support === "tested" ? "leatos works with it. "
    : r.support === "untested" ? `leatos was never tried with it${d.support === "tested" ? ": after an update you would have to allow that here before its settings can be changed" : ""}. `
    : "leatos does not know it: after an update the device could only be watched, its settings no longer changed here. "}leatos does not install firmware.</p>;
}
/** Of the daily look, in the settings. */
function FirmwareCheck({ f }: { f: { checked_s: number | null; error: string | null } | null | undefined }) {
  if (!f) return null;
  return <p class="hint">{f.error ? `The last look failed: ${f.error}.` : f.checked_s === null ? "Not looked yet." : `Last look: ${seen(f.checked_s)}.`}</p>;
}

function Details({ d }: { d: UnifiDevice }) {
  const line = (k: string, v: ComponentChildren) => <tr><th>{k}</th><td>{v}</td></tr>;
  // With a login of ours only once it has our configuration.
  const at = where(d.mac), parent = parentOf(d);
  const ssh = last?.unifi?.ssh && d.config === "applied" && d.ip;
  return <div class="card"><h3>Details</h3>
    <table class="kv">
      {line("Model", <>{d.model || "–"}{d.model && d.support === "untested" && <small> not tried</small>}{d.model && d.support === null && <small> only watched</small>}</>)}
      {line("Firmware", <>{d.version || "–"}{d.release && <small> {d.release.newer ? `${d.release.version} available` : "up to date"}</small>}</>)}
      {line("Address", <span class="mono">{d.ip ?? "–"}</span>)}
      {line("Network", d.network || "–")}
      {d.by_radio && line("Connected by", <>mesh{parent && <>, to <a href={`#/unifi/device/${parent.mac}`}>{shown(parent)}</a></>}</>)}
      {at && line("Connected to", <><a href={`#/unifi/device/${at.d.mac}`}>{shown(at.d)}</a>, port {at.port}</>)}
      {line("MAC address", <span class="mono">{d.mac}</span>)}
      {!away(d) && d.cpu != null && line("CPU", <>{d.cpu} %</>)}
      {!away(d) && d.memory != null && line("Memory", <>{d.memory} %{d.memory_mib ? <small> of {d.memory_mib} MiB</small> : null}</>)}
      {line("Running for", d.seen_s === null ? "–" : dur(d.uptime_s))}
      {line("Last report", seen(d.seen_s))}
      {ssh && line("SSH", <><code>ssh leatos@{d.ip}</code> <a href="#/unifi/settings">password</a></>)}
    </table>
    <div class="row ofoot"><span class="grow"></span>
      {d.state === "adopted" && !away(d) && <button type="button" class="plain" onClick={() => blink(d)} title="Its light blinks, so that you find it. It stops by itself after 5 minutes.">{blinking(d) ? "Stop blinking" : "Blink"}</button>}
      {d.state === "adopted" && !away(d) && <button type="button" class="plain" disabled={restarting(d)} onClick={() => restart(d)}>Restart</button>}
      {d.state === "adopted" && !d.foreign && away(d) && <button type="button" class="plain dangertext" onClick={() => removeAway(d)}>Remove from the list</button>}
      <button type="button" class="plain dangertext" onClick={() => forget(d)}>{forgetText(d)}</button></div>
  </div>;
}
const forgetText = (d: UnifiDevice) => d.state === "leaving" ? "Remove now" : d.foreign && d.state === "adopted" ? "Let go" : "Forget";
/** One that does not report cannot be told to reset, for example as another controller has it now. */
async function removeAway(d: UnifiDevice) {
  if (await ask("Remove it from the list?", `${name(d)} does not report here, so it cannot be told to reset. Right if another controller has it now. If it still has this router's key, only its reset button frees it. Forget instead resets it once it reports again.`, "Remove", true)) await act("drop", d);
}

function Device({ d }: { d: UnifiDevice | undefined }) {
  const back = <a class="uback" href="#/unifi">← All devices</a>;
  if (!d) return <>{back}<div class="card"><p class="hint">This device is not one of this router's.</p></div></>;
  const [, why] = adoptedState(d), ap = isAp(d);
  const portName = (n: number) => { const own = ports.rows.value.find((r) => r.orig.mac === d.mac && r.orig.port === n)?.f.name.trim(); return `Port ${n}${own ? ` · ${own}` : ""}${d.ports?.find((p) => p.port === n)?.uplink ? " (to the router)" : ""}`; };
  const flow = d.state === "adopted" && <TrafficCard key="flow" mac={d.mac} ap={ap} port={portName} width={($("unifidevice").clientWidth || 800) - 38} draw={draw} />;
  return <>{back}
    <div class="uhead"><h3>{shown(d)}</h3><State d={d} /><span class="muted">{[d.model, d.ip, d.network].filter(Boolean).join(" · ")}</span>
      {d.state === "reset" && last?.unifi?.can_adopt && <button type="button" onClick={() => adopt(d)}>Adopt again</button>}</div>
    {why && adoptedState(d)[0] !== "Connected" && <p class="hint">{why}</p>}
    <NewFirmware d={d} />
    {ap ? <><Radios d={d} />{flow}<MeshLinks d={d} /><Clients d={d} /></> : d.ports?.length ? <><Ports d={d} />{flow}</> : null}
    {!ap && <SpanningTree d={d} />}
    <DeviceSettings d={d} />
    <Details d={d} />
  </>;
}

// ---- The list
function summary(d: UnifiDevice): string {
  if (isAp(d)) { const n = (d.wifis ?? []).filter((w) => !w.mesh).reduce((n, w) => n + w.clients.length, 0); return `${n} client${n === 1 ? "" : "s"}`; }
  return d.ports?.length ? `${d.ports.filter((p) => p.up).length} of ${d.ports.length} ports up` : "–";
}
function Ours({ list }: { list: UnifiDevice[] }) {
  return <div class="tw"><table class="ulist">
    <tr>{["Device", "State", "Address", "In use", "Traffic now", "Seen", ""].map((h) => <th class={["Address", "Traffic now", "Seen"].includes(h) ? "roomy" : undefined}>{h}</th>)}</tr>
    {[...list].sort(byMac).map((d) => <tr key={d.mac} class="orow" data-mac={d.mac} onClick={(e) => { if (!(e.target as Element).closest("a")) goTo(`device/${d.mac}`); }}>
      <td class="oname"><a href={`#/unifi/device/${d.mac}`}>{shown(d)}</a> <Dot here={(p) => within([p], devPath(d.mac))} /><small>{d.model || "model not known"}{d.release?.newer && ` · firmware ${d.release.version} available`}</small></td>
      <td><State d={d} /></td>
      <td class="roomy"><span class="mono">{d.ip ?? "–"}</span><small>{d.network}</small></td>
      <td class="nowrap">{summary(d)}</td><td class="nowrap roomy"><Flow bps={through(d)} /></td><td class="nowrap roomy">{seen(d.seen_s)}</td><td class="ugo" aria-hidden="true">›</td></tr>)}
  </table></div>;
}
function Others({ list, buttons }: { list: UnifiWaiting[]; buttons: (d: UnifiWaiting) => [string, () => void][] }) {
  return <div class="tw"><table class="ulist">
    <tr>{["Device", "State", "Address", "Seen", ""].map((h) => <th class={["Address", "Seen"].includes(h) ? "roomy" : undefined}>{h}</th>)}</tr>
    {[...list].sort((a, b) => Number(b.reports) - Number(a.reports) || byMac(a, b)).map((d) => {
      const [text, why, look] = waitingState(d), unnamed = !d.hostname && !d.model;
      return <tr key={d.mac} data-mac={d.mac}>
        <td class="oname">{d.hostname || d.model || "UniFi device"}<small>{unnamed ? "" : <>{d.model || "model not known"}</>}{d.model && d.support === "untested" && " (not tried)"}{d.model && d.support === null && " (only watched)"}{!unnamed && " · "}<span class="mono">{d.mac}</span></small></td>
        <td><span class={"pill" + (look ? ` ${look}` : "")}>{text}</span>{why && <small>{why}</small>}</td><td class="roomy"><span class="mono">{d.ip ?? "–"}</span><small>{d.network}</small></td><td class="nowrap roomy">{seen(d.seen_s)}</td>
        <td>{buttons(d).map(([label, run]) => <button type="button" class={label === "Adopt" ? "" : "plain"} onClick={run}>{label}</button>)}</td></tr>;
    })}
  </table></div>;
}

// ---- The SSH login of configured devices. The router sends the password only when asked for it.
// ---- Where Wi-Fi clients were (GET /api/unifi/clients), asked for while they are shown
const ASK_MS = 10_000;
let seenClients: UnifiSeen[] = null, stays: UnifiStay[] = null, tries: UnifiTry[] = [], askedMs = 0, noClients = "", onDisk = true, period = "1";
async function askClients() {
  const mac = openClient;
  askedMs = Date.now();
  try {
    const { r, j } = await api("GET", "/api/unifi/clients" + (mac ? `?mac=${encodeURIComponent(mac)}` : ""));
    if (mac !== openClient) return; // another one was opened meanwhile
    noClients = r.ok ? "" : j.error;
    if (r.ok) onDisk = j.saved !== false;
    if (r.ok) if (mac) { stays = j.stays; tries = j.tries ?? []; } else remembered(seenClients = j.clients);
  } catch { noClients = "The router does not answer."; }
  draw();
}
const apName = (mac: string) => who(mac).name;
const apLink = (mac: string) => who(mac).ours ? <a href={`#/unifi/device/${mac}`}>{apName(mac)}</a> : <>{apName(mac)}</>;
/** Colours stay with the access point: by address, whatever a client used. */
const apColor = (mac: string) => COLORS[(last?.unifi?.devices ?? []).filter(isAp).map((d) => d.mac).sort().indexOf(mac)] ?? "var(--muted)";
const span = (s: { from_s: number; to_s: number }) => dur(Math.max(0, s.from_s - s.to_s));

type SeenRow = UnifiSeen & { name: string; ip: string; bps: UnifiBps };
/** What goes through its connection now, at the access point it is at. */
const clientFlow = (mac: string, ap: string): UnifiBps => { const d = last?.unifi?.devices?.find((x) => x.mac === ap); return !d || away(d) ? null : flowSum((d.wifis ?? []).flatMap((w) => w.clients).filter((c) => c.mac === mac)); };
/** The sortable columns; `down`: the other way round first. */
/** Its address: the lease, what the access point says, or else its reservation. */
const clientIp = (mac: string) => leaseOf(last, mac)?.ip || (last?.unifi?.devices ?? []).flatMap((d) => d.wifis ?? []).flatMap((w) => w.clients).find((c) => c.mac === mac && c.ip)?.ip || reservation(mac)?.ip || "";
const SEEN_COLS: { k: string; label: string; key: (c: SeenRow) => string | number; down?: boolean; title?: string }[] = [
  { k: "name", label: "Client", key: (c) => c.name.toLowerCase() || "\uffff" },
  // By number; those without one last.
  { k: "ip", label: "IP address", key: (c) => c.ip.split(".").map((n) => n.padStart(3, "0")).join(".") || "\uffff" },
  { k: "ap", label: "Access point", key: (c) => `${apName(c.ap).toLowerCase()} ${c.ap}` },
  { k: "for", label: "Connected for", key: (c) => c.on ? c.from_s : 1e9 + c.to_s },
  { k: "signal", label: "Signal", key: (c) => c.signal ?? 0 },
  { k: "flow", label: "Traffic now", key: (c) => c.bps ? c.bps[0] + c.bps[1] : -1, down: true, title: "Down and up together decide the order. An average over about 10 seconds" },
  { k: "moves", label: "Moves", key: (c) => c.moves, down: true, title: "How often it changed the access point in the last 24 hours" },
];
const SHOW: [string, string][] = [["", "All"], ["on", "Connected"], ["weak", "Weak"]];
interface SeenView { q: string; ap: string; show: string; k: string; dir: number }
let seenView: SeenView = (() => {
  const [k, dir] = (store.get("unifi.clients.sort") ?? "").split(":"), known = SEEN_COLS.some((c) => c.k === k);
  return { q: "", ap: "", show: "", k: known ? k : "ap", dir: known && dir === "-1" ? -1 : 1 };
})();
/** A new object: a component whose props did not change is not drawn again. */
function setSeen(f: Partial<SeenView>) { seenView = { ...seenView, ...f }; drawClients(); }
function sortSeen(c: { k: string; down?: boolean }) {
  setSeen(c.k === seenView.k ? { dir: -seenView.dir } : { k: c.k, dir: c.down ? -1 : 1 });
  store.set("unifi.clients.sort", `${seenView.k}:${seenView.dir}`);
}
function SeenClients({ list, view: v }: { list: UnifiSeen[]; view: SeenView }) {
  const aps = [...new Set(list.map((c) => c.ap))].map((ap): [string, string] => [ap, apName(ap)]).sort((a, b) => a[1].localeCompare(b[1]) || (a[0] < b[0] ? -1 : 1));
  // One that nobody is at any more: all again.
  const ap = aps.some(([a]) => a === v.ap) ? v.ap : "", q = v.q.trim().toLowerCase(), key = SEEN_COLS.find((c) => c.k === v.k).key;
  const all = list.map((c): SeenRow => ({ ...c, name: nameOf(last, c.mac) ?? "", ip: clientIp(c.mac), bps: c.on ? clientFlow(c.mac, c.ap) : null }));
  const rows = all.filter((c) => (!ap || c.ap === ap) && (!v.show || c.on && (v.show === "on" || (c.signal ?? 0) < WEAK))
    && (!q || [nameText(last, c.mac), leaseOf(last, c.mac)?.hostname, c.mac, c.ssid, c.ip].some((t) => (t ?? "").toLowerCase().includes(q))));
  // Alike: those here now first, then by name.
  rows.sort((a, b) => { const x = key(a), y = key(b); return (x < y ? -1 : x > y ? 1 : 0) * v.dir || Number(b.on) - Number(a.on) || a.name.localeCompare(b.name) || byMac(a, b); });
  return <div class="card"><h3>Wi-Fi clients <span class="pill">{list.filter((c) => c.on).length} now</span></h3>
    <p class="hint">Every device seen on your Wi-Fi. {onDisk ? "" : "In memory only: a restart of the router starts it anew. "}How long it is kept: <a href="#/unifi/settings">Settings</a>.</p>
    {!list.length ? <p class="hint">None seen yet.</p> : <><div class="row toolbar">
      <label class="search"><svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-4-4" /></svg>
        <input type="search" placeholder="Name, address, MAC or Wi-Fi" aria-label="Filter Wi-Fi clients" value={v.q} onInput={(e) => setSeen({ q: (e.currentTarget as HTMLInputElement).value })} /></label>
      {aps.length > 1 && <Seg label="Access point" opts={[["", "All"], ...aps]} value={ap} pick={(x) => setSeen({ ap: x })} />}
      <Seg label="Which" opts={SHOW} value={v.show} pick={(x) => setSeen({ show: x })} />
      {rows.length < list.length && <span class="muted">{rows.length} of {list.length}</span>}</div>
    {!rows.length ? <p class="hint">None of them matches.</p> : <div class="tw"><table class="ulist">
      <tr>{SEEN_COLS.map((c) => <th title={c.title} aria-sort={c.k !== v.k ? undefined : v.dir > 0 ? "ascending" : "descending"}><button type="button" class="sort" data-sort={c.k} onClick={() => sortSeen(c)}>{c.label}</button></th>)}<th></th></tr>
      {rows.map((c) => <tr key={c.mac} class="orow" data-mac={c.mac} onClick={(e) => { if (!(e.target as Element).closest("a")) goTo(`client/${c.mac}`); }}>
        <td class="oname"><a href={`#/unifi/client/${c.mac}`}><ClientName st={last} mac={c.mac} /></a><small class="mono">{c.mac}</small></td>
        <td class="mono nowrap">{c.ip || <span class="muted">–</span>}</td>
        <td>{apName(c.ap)}<small>{c.ssid} {band(c.band)}</small></td>
        <td class="nowrap">{c.on ? dur(c.from_s) : <span class="muted">left {dur(c.to_s)} ago</span>}</td>
        <Signal dbm={c.signal ?? 0} /><td class="nowrap"><Flow bps={c.bps} /></td><td>{c.moves}</td><td class="ugo" aria-hidden="true">›</td></tr>)}
    </table></div>}</>}
  </div>;
}
const PERIODS: [string, string][] = [["1", "24 hours"], ["7", "7 days"], ["31", "All"]];
/** The part of it in the last so many days. */
const lately = (list: UnifiStay[], days: number) => list.filter((s) => s.to_s <= days * 86400).map((s) => ({ ...s, signals: s.signals?.filter((p) => p[0] <= days * 86400) }));
/** What came of a try. */
const cameOf = (t: UnifiTry) => t.outcome === "open" ? <span class="muted">Not known yet</span>
  : t.outcome === "better" ? <><span class="pill ok">Helped</span> {apName(t.to)}, {t.to_signal} dBm</>
  : t.outcome === "no better" ? <><span class="pill">No better</span> {apName(t.to)}, {t.to_signal} dBm</>
  : t.outcome === "same" ? <><span class="pill">Did not help</span> The same access point again</> : <><span class="pill">Not seen again</span></>;
/** Which access points take it: each has a list of those it refuses. */
function MayUse({ mac, aps }: { mac: string; aps: UnifiDevice[] }) {
  const list = aps.filter((d) => d.support && devRow(d.mac)).sort((a, b) => shown(a).localeCompare(shown(b)));
  if (!list.length) return null;
  const refuses = (d: UnifiDevice): string[] => devRow(d.mac).f.refuse;
  const set = (d: UnifiDevice, may: boolean) => {
    devs.update(devRow(d.mac).id, "refuse", may ? refuses(d).filter((m) => m !== mac) : [...refuses(d), mac]);
    draw(); updatePending();
  };
  const none = list.every((d) => refuses(d).includes(mac));
  return <div class="card" id="unifimayuse"><h3>Access points it may use</h3>
    {list.map((d) => <label class="check"><input type="checkbox" checked={!refuses(d).includes(mac)} onChange={(e) => set(d, (e.currentTarget as HTMLInputElement).checked)} /><span>{shown(d)}</span></label>)}
    {none && <p class="warn">None: it cannot use your Wi-Fi at all.</p>}
    <p class="hint">For a device that stays at an access point far away. Without the others in reach it is offline. After saving, the Wi-Fi of the access point stops for some seconds. A phone that makes up its address for each network (private address) can come back with another one.</p></div>;
}
function ClientView({ mac, list: all, tries, days }: { mac: string; list: UnifiStay[] | null; tries: UnifiTry[]; days: string }) {
  const now = all?.[all.length - 1], older = all?.some((s) => s.from_s > 86400), list = all && lately(all, older ? Number(days) : 31), used = [...new Set((list ?? []).map((s) => s.ap))].sort();
  const at = now?.on ? last?.unifi?.devices?.find((d) => d.mac === now.ap) : undefined;
  return <><a class="uback" href="#/unifi/clients">← All clients</a>
    <div class="uhead"><h3><ClientName st={last} mac={mac} /></h3>{now && <span class={`pill ${now.on ? "ok" : ""}`}>{now.on ? "Connected" : `Left ${dur(now.to_s)} ago`}</span>}
      <span class="muted">{[clientIp(mac), mac].filter(Boolean).join(" · ")}</span>{now?.on && clientFlow(mac, now.ap) && <span title="An average over about 10 seconds"><Flow bps={clientFlow(mac, now.ap)} /></span>}{at?.state === "adopted" && <><Reconnect d={at} mac={mac} />{(last?.unifi?.devices ?? []).filter(isAp).length > 1 && <Elsewhere d={at} mac={mac} />}</>}</div>
    <MayUse mac={mac} aps={(last?.unifi?.devices ?? []).filter(isAp)} />
    {older && <p><Seg label="Period" opts={PERIODS} value={days} pick={(v) => { period = v; draw(); }} /></p>}
    {list && !list.length && <p class="hint">{all.length ? "Not seen on your Wi-Fi in this period." : "Not seen on your Wi-Fi in the time that is kept."}</p>}
    {list?.length > 0 && <><div class="card"><h3>Signal</h3>
      <div class="legend">{used.map((ap) => <span><i style={`background:${apColor(ap)}`}></i>{apName(ap)}</span>)}</div>
      <SignalChart stays={list} name={apName} color={apColor} width={$("unifitabclients").clientWidth - 34} />
      <p class="hint">How well the access point hears it, in dBm, averaged over 5 minutes (an hour, for what is older than a day). Closer to 0 is better.</p></div>
    <div class="card"><h3>Where it was</h3><div class="tw"><table class="etab">
      <tr>{["Access point", "Wi-Fi", "From", "For", "Signal", "Weakest", "Reconnects"].map((h) => <th>{h}</th>)}</tr>
      {[...list].reverse().map((s) => <tr><td><i class="dot" style={`background:${apColor(s.ap)}`}></i>{apLink(s.ap)}</td><td>{s.ssid}<small> {band(s.band)}</small></td>
        <td class="nowrap">{when(s.from_s)}</td><td class="nowrap">{span(s)}{s.on && <small> until now</small>}</td><Signal dbm={s.signal ?? 0} /><Signal dbm={s.worst} /><td>{s.again || "–"}</td></tr>)}
    </table></div></div></>}
    {all && tries.length > 0 && <div class="card"><h3>Automatic reconnects</h3><div class="tw"><table class="etab tries">
      <tr>{["When", "It was at", "Better before at", "Result"].map((h) => <th>{h}</th>)}</tr>
      {[...tries].reverse().map((t) => <tr><td class="nowrap">{when(t.ago_s)}</td><td>{apName(t.from)}, {t.signal} dBm</td><td>{t.hope ? `${apName(t.hope)}, ${t.hoped} dBm` : <span class="muted">never seen elsewhere</span>}{t.away && <small> kept away for 3 min</small>}</td><td>{cameOf(t)}</td></tr>)}
    </table></div><p class="hint">The last ones since the router started. <a href="#/unifi/settings">Settings</a></p></div>}</>;
}
function drawClients() {
  if (tab !== "clients") return;
  if (last?.unifi && Date.now() - askedMs >= ASK_MS && !document.hidden) askClients();
  render(<>{noClients && <p class="msg err">{noClients}</p>}{openClient ? <ClientView key={openClient} mac={openClient} list={stays} tries={tries} days={period} /> : seenClients ? <SeenClients list={seenClients} view={seenView} /> : null}</>, $("unifitabclients"));
}

// ---- Channels (GET /api/unifi/channels), asked for while they are shown
let heard: UnifiHeard[] = null, heardMs = 0, noHeard = "", was: UnifiAir[] = [], wasMs = 0, wasSaved = true, choose: UnifiWhy[] = [], changes: UnifiChange[] = [];
async function askChannels() {
  heardMs = Date.now();
  try {
    const { r, j } = await api("GET", "/api/unifi/channels");
    noHeard = r.ok ? "" : j.error;
    if (r.ok) heard = j.radios;
    // Averages of hours: not as often.
    if (Date.now() - wasMs >= 300_000) {
      wasMs = Date.now();
      const a = await api("GET", "/api/unifi/air");
      if (a.r.ok) { was = a.j.radios; wasSaved = a.j.saved; choose = a.j.choose ?? []; changes = a.j.changes ?? []; }
    }
  } catch { noHeard = "The router does not answer."; }
  draw();
}
function drawChannels() {
  if (tab !== "channels") return;
  if (last?.unifi && Date.now() - heardMs >= ASK_MS && !document.hidden) askChannels();
  render(<>{noHeard && <p class="msg err">{noHeard}</p>}{heard && <Channels air={onAir(last?.unifi?.devices ?? [], heard, shown)} was={was} saved={wasSaved} choose={choose} changes={changes} width={$("unifitabchannels").clientWidth - 34} link={(mac, name) => <a href={`#/unifi/device/${mac}`}>{name}</a>} />}</>, $("unifitabchannels"));
}

// ---- How they are connected; the clients at switch ports (GET /api/unifi/hosts), asked for while it is shown
let hosts: UnifiHost[] = [], hostsMs = 0, noHosts = "", topoView: View = { mode: "count", open: new Set(), shut: new Set() };
async function askHosts() {
  hostsMs = Date.now();
  try {
    const { r, j } = await api("GET", "/api/unifi/hosts");
    noHosts = r.ok ? "" : j.error;
    if (r.ok) hosts = j.hosts;
  } catch { noHosts = "the router does not answer."; }
  draw();
}
/** Of its mesh link: what the access point it hangs on hears. */
const meshSignal = (d: UnifiDevice) => (parentOf(d)?.wifis ?? []).filter((w) => w.mesh).flatMap((w) => w.clients.filter((c) => hangingOn(w, c.mac) === d))[0]?.signal ?? 0;
function deviceState(d: UnifiDevice) {
  const c = devRow(d.mac) ? d.config : undefined;
  return d.state === "reset" || ["failed", "refused", "lost"].includes(c) ? "bad" : d.state !== "adopted" || ["waiting", "sent", "first", "checking"].includes(c) ? "acc" : "ok";
}
function drawTopology() {
  if (tab !== "topology") return;
  if (last?.unifi && Date.now() - hostsMs >= ASK_MS && !document.hidden) askHosts();
  const theirs = (mac: string) => { const w = last.unifi?.waiting.find((x) => x.mac === mac); return w && (w.hostname || w.model || mac); };
  render(!last?.unifi ? null : <TopologyCard v={topoView} room={($("unifitabtopology").clientWidth || 900) - 50} error={noHosts} ago={(d) => d.seen_s === null ? "not seen yet" : seen(d.seen_s)} name={shown}
    set={(v) => { topoView = { ...topoView, ...v }; drawTopology(); }}
    t={topology(last, hosts, { name: shown, away, state: deviceState, through, parent: parentOf, signal: meshSignal, plugged: pluggedIn, client: (mac) => nameOf(last, mac), guess, foreign: theirs })} />, $("unifitabtopology"));
}
window.addEventListener("resize", () => drawTopology());

$("unificlear").onclick = async () => {
  if (!(await ask("Delete the UniFi history?", "Where your devices were and what went through the switches and access points is deleted, on the disk too. This cannot be undone.", "Delete", true))) return;
  let text = "The router does not answer.";
  try { const { r, j } = await api("POST", "/api/unifi/clients/clear"); text = r.ok ? "Deleted." : j.error; } catch { /* said above */ }
  $("unificlearmsg").textContent = text;
  seenClients = stays = null;
  remembered([]);
  askedMs = 0;
  pickFlow("", "all");
};

type Login = { set: boolean; password: string | null };
const login = signal<{ got?: Login; msg?: string; copied?: boolean }>({});
function hideLogin() { if (login.value.got || login.value.msg) login.value = {}; }
async function fetchLogin(): Promise<Login | null> {
  try {
    const { r, j } = await api("GET", "/api/unifi/ssh");
    if (!r.ok) { login.value = { msg: j.error }; return null; }
    const l = j as Login;
    if (l.password === null) login.value = { msg: l.set ? "This password was saved when the router kept only its hash, so it cannot be shown. Type it once more below and save: the devices are not configured again for it."
      : "No password is set: nobody can log in to the devices." };
    return l.password === null ? null : l;
  } catch { login.value = { msg: "The router does not answer." }; return null; }
}
export async function showLogin() { const l = await fetchLogin(); if (l) login.value = { got: l }; }
async function copyLogin() {
  const was = login.value.got, l = was ?? await fetchLogin();
  if (l) login.value = await copyText(l.password) ? { got: was, copied: true } : { got: l, msg: "The browser did not allow it: select the password and copy it." };
}
function LoginCard() {
  const { got, msg, copied } = login.value;
  return <>
    <table class="kv"><tr><th>User</th><td class="mono">leatos</td></tr>
      <tr><th>Password</th><td><span class="ulogin"><span class="mono" id="unifipass">{got ? got.password : "••••••••••"}</span>
        <button type="button" class="plain" onClick={() => got ? hideLogin() : showLogin()}>{got ? "Hide" : "Show"}</button>
        <button type="button" class="plain" onClick={copyLogin}>{copied ? "Copied" : "Copy"}</button></span></td></tr></table>
    {msg && <p class="hint" role="status">{msg}</p>}
  </>;
}

export function renderUnifi(st: Status) {
  last = st;
  draw();
}
function Tabs({ wifi, adopted }: { wifi: boolean; adopted: boolean }) {
  const t = (id: Tab, text: string, here: (p: string) => boolean) => <a href={tabPath(id)} aria-current={tab === id ? "page" : undefined}>{text} <Dot here={here} /></a>;
  const place = (p: string) => p.startsWith("unifi") ? placeOf(p) : "";
  return <>{t("devices", "Devices", (p) => /^unifi(\/device|$)/.test(place(p)))}{adopted && t("topology", "Topology", () => false)}{wifi && t("wifi", "Wi-Fi", (p) => place(p) === "unifi/wifi")}{wifi && t("clients", "Clients", () => false)}{wifi && t("channels", "Channels", () => false)}{t("settings", "Settings", (p) => place(p) === "unifi/settings")}</>;
}
function draw() {
  // Copies: a component whose props did not change is not drawn again (components/edittable, View).
  const st = last, u = st?.unifi, list = u?.waiting ?? [], ours = (u?.devices ?? []).map((d) => ({ ...d })), can = !!u?.can_adopt;
  const wifi = ours.some(isAp) || wifis.rows.value.length > 0 || tab === "wifi" || tab === "clients" || tab === "channels";
  render(<Tabs wifi={wifi} adopted={ours.length > 0 || tab === "topology"} />, $("unifitabs"));
  $("unifitabdevices").hidden = tab !== "devices" || !!openMac;
  $("unifidevice").hidden = tab !== "devices" || !openMac;
  $("unifitabtopology").hidden = tab !== "topology";
  $("unifitabwifi").hidden = tab !== "wifi";
  $("unifitabclients").hidden = tab !== "clients";
  $("unifitabchannels").hidden = tab !== "channels";
  $("unifitabsettings").hidden = tab !== "settings";
  if (!st) return;
  render(<FirmwareCheck f={u?.firmware} />, $("unififirmware"));
  const problems = u?.problems ?? [], news = recent(problems), portName = (mac: string, n: number) => { const own = ports.rows.value.find((r) => r.orig.mac === mac && r.orig.port === n)?.f.name; return own ? `Port ${n}, ${own}` : `Port ${n}`; };
  $("unifiproblems").hidden = !news.length;
  render(news.length ? <><h3>UniFi problems</h3><Problems list={news} name={apName} port={portName} /></> : null, $("unifiproblems"));
  $("unifiproblemlist").hidden = !problems.length;
  render(problems.length ? <><h3>Problems</h3><Problems list={problems} name={apName} port={portName} /><p class="hint">The last ones since the router started.</p></> : null, $("unifiproblemlist"));
  const dev = ours.find((d) => d.mac === openMac);
  // Also after a save, which reads the config again.
  if (dev && devRow(dev.mac)) if (isAp(dev)) fillRadios(dev); else if (dev.ports?.length) fillPorts(dev);
  wifis.draw();
  drawClients();
  drawChannels();
  drawTopology();
  render(openMac ? <Device key={openMac} d={dev} /> : null, $("unifidevice"));
  $("unificard").hidden = !ours.length;
  render(ours.length ? <Ours list={ours} /> : null, $("unifiadopted"));
  // On top only what waits for somebody; what another controller has comes last.
  const fresh = list.filter((d) => d.factory || d.key), theirs = list.filter((d) => !d.factory && !d.key);
  const buttons = (d: UnifiWaiting): [string, () => void][] => !can ? [] : d.factory ? [["Adopt", () => adopt(d)]] : d.reports ? [["Take over", () => take(d)]] : [];
  $("unifinew").hidden = !fresh.length;
  render(fresh.length ? <Others list={fresh} buttons={buttons} /> : null, $("unifidevices"));
  render(!u ? <p class="hint">Off. Turn it on in the <a href="#/unifi/settings">settings</a> to look for UniFi switches and access points.</p>
    : <>
      {theirs.length > 0 && <div class="card"><h3>Managed by another controller</h3>
        <p class="hint">To take one over with its settings, run <code>mca-cli-op set-inform http://{/^[\d.]+$/.test(location.hostname ?? "") ? location.hostname : "ROUTER"}:8080/inform</code> on it over SSH: it then calls this router. Until it is taken over with its key, its name and model cannot be read.</p>
        <Others list={theirs} buttons={buttons} /></div>}
      {!list.length && <p class="hint">No {ours.length ? "other " : ""}devices seen on {u.networks.join(", ")} yet. A device in factory state shows up within a minute; one that another controller manages has to be reset, or sent here with <code>set-inform http://ROUTER:8080/inform</code> on the device.</p>}
      {u.can_adopt === false && <p class="hint">Devices cannot be adopted: this router has nowhere to keep their keys.</p>}
    </>, $("unifiothers"));
}
render(<LoginCard />, $("unifilogin"));
follow();
devs.draw = ports.draw = radios.draw = draw;
