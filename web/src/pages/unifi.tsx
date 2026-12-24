// UniFi devices (docs/unifi-devices.md): the adopted ones with their switch ports, and those seen on
// the networks that are not ours, with Adopt and Forget.
//
// [[unifi.device]] is two lists: the devices, and all their ports. A port row that holds the
// defaults is not in the config; a device stays in it until it is let go or turned off.
import { Fragment, render } from "preact";
import type { ComponentChildren } from "preact";
import { signal } from "@preact/signals";
import { api } from "../api";
import { ask } from "../components/dialogs";
import { Check, Choice, FormFoot, List, OpenTable, Picks, Rows, Switch, Text, island, issuePaths, openLast } from "../components/edittable";
import type { Row } from "../components/edittable";
import { cfgOrig, updatePending } from "../config";
import { $, dur, el } from "../lib/util";
import { readNets } from "./networks";
import type { UnifiDeviceCfg, UnifiPortCfg, UnifiRadioCfg, UnifiWifiCfg, WifiBand } from "../types/config";
import type { Status, UnifiDevice, UnifiPort, UnifiWaiting, UnifiWifi } from "../types/status";

type Act = "adopt" | "take" | "forget" | "drop" | "retry";

async function act(what: Act, d: { mac: string }, key?: string) {
  let text = "The router does not answer.";
  try {
    const { r, j } = await api("POST", `/api/unifi/${what}?mac=${encodeURIComponent(d.mac)}`, key ? { body: key, type: "text/plain" } : {});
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
type Settings = { management: string; ports: (UnifiPortCfg & { tagged: string[] | null })[]; notes: string[] };

/** The old controller's settings into the form; the router reads them (docs/unifi-devices.md §12). */
export function fillIn(mac: string, s: Settings) {
  const row = devRow(mac);
  if (row) devs.update(row.id, "management", s.management);
  for (const p of s.ports) {
    const r = ports.rows.value.find((x) => x.orig.mac === mac && x.orig.port === p.port);
    if (!r) continue;
    const f = ports.form({ ...p, tagged: p.tagged ?? undefined, mac });
    for (const k of Object.keys(f)) ports.update(r.id, k, f[k]);
  }
  came(mac, { notes: s.notes });
}

type WifiSettings = { country: string | null; mesh: { ssid: string; password: string } | null; notes: string[];
  wifis: Required<Pick<UnifiWifiCfg, "ssid" | "password" | "network" | "bands" | "hidden" | "isolated" | "iot">>[];
  radios: { band: WifiBand; channel: number | null; width: number | null; power: UnifiRadioCfg["power"] | null }[] };

/** The same of an access point: its Wi-Fi networks into the list, only for it. One of that name that is there already
    also gets this access point, if it is set the same; its password stays, unless it has none. */
export function fillInWifi(mac: string, s: WifiSettings) {
  const notes = [...s.notes];
  for (const w of s.wifis) {
    const r = wifis.rows.value.find((x) => x.f.ssid.trim() === w.ssid), bands = w.bands.length === 1 ? w.bands[0] : "";
    if (!r) {
      wifis.add({ ssid: w.ssid, devices: [mac] }, false);
      const id = wifis.rows.value.at(-1).id;
      for (const [k, v] of Object.entries({ password: w.password, network: w.network, bands, hidden: w.hidden, isolated: w.isolated, iot: w.iot })) wifis.update(id, k, v);
      continue;
    }
    const f = r.f;
    if (f.network !== w.network || f.bands !== bands || (["hidden", "isolated", "iot"] as const).some((k) => f[k] !== w[k]))
      notes.push(`Wi-Fi ${w.ssid} is in the list already, set differently: it stays as it is there`);
    if (f.devices.length && !f.devices.includes(mac)) wifis.update(r.id, "devices", [...f.devices, mac]);
    if (!f.enabled) notes.push(`Wi-Fi ${w.ssid} is turned off in the list`);
    if (needsPassword(r)) wifis.update(r.id, "password", w.password);
  }
  for (const x of s.radios) {
    const r = radios.rows.value.find((y) => y.orig.mac === mac && y.orig.band === x.band);
    if (r) for (const k of ["channel", "width", "power"] as const) radios.update(r.id, k, String(x[k] ?? ""));
  }
  const field = (path: string) => $("unifiwificard").querySelector(`[data-path="${path}"]`) as HTMLInputElement;
  const country = field("unifi.country"), ssid = field("unifi.mesh.ssid");
  if (s.country && !country.value) country.value = s.country;
  else if (s.country && country.value !== s.country) notes.push(`its country is ${s.country}, here another one is set`);
  if (!s.country) notes.push("its country cannot be set here");
  if (s.mesh && !ssid.value.trim()) {
    ssid.value = s.mesh.ssid;
    field("unifi.mesh.password").value = s.mesh.password;
  } else if (s.mesh && ssid.value.trim() !== s.mesh.ssid) notes.push("it has another mesh link than the one that is set here");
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
    {res?.notes && <p class={res.notes.length ? "warn" : "hint"}>{ap ? "Filled in here and in the next card: look at every network, then save." : "Filled in below: look at every port, then save."}{res.notes.length > 0 && <> Not taken over:<ul>{res.notes.map((n) => <li>{n}</li>)}</ul></>}</p>}
  </div>;
}

async function forget(d: UnifiDevice) {
  if (d.foreign && d.state === "adopted") {
    if (await ask("Let this device go?", `${name(d)} is not reset: it keeps its settings and its key. Send it back to its old controller with set-inform; until then it is listed as managed elsewhere.`, "Let go")) await act("drop", d);
  } else if (d.state === "leaving") {
    if (await ask("Remove it now?", `${name(d)} has not been seen in factory state. If it still has this router's key, only its reset button frees it.`, "Remove", true)) await act("drop", d);
  } else if (await ask("Forget this device?", `${name(d)} is reset to factory settings: its configuration is gone and its network stops for a minute or two.`, "Reset and forget", true)) await act("forget", d);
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
function waitingState(d: UnifiWaiting): [string, string] {
  if (!d.factory && d.key === "checking") return ["Checking the key", "With its next report, within a minute."];
  if (!d.factory && d.key === "wrong") return ["Wrong key", "Its reports do not open with that key. Nothing was changed."];
  if (!d.factory) return ["Managed elsewhere", d.reports ? "It has another controller's key, and it calls this router: take it over with that key, or reset it."
    : "It has another controller's key. Reset it to factory settings, or point it here with set-inform to take it over."];
  return d.reports ? ["Ready", "In factory state, and it calls this router."]
    : ["Found", "In factory state. It has not called this router yet."];
}

const seen = (s: number | null) => s === null ? "–" : s < 15 ? "now" : `${dur(s)} ago`;
const byMac = (a: { mac: string }, b: { mac: string }) => a.mac < b.mac ? -1 : 1;

// ---- Ports
type PortOf = UnifiPortCfg & { mac: string };
const devs = new List<UnifiDeviceCfg>((d) => ({ mac: d.mac, name: d.name ?? "", management: d.management ?? "", untested: d.untested === true }), (f, o) => {
  o.mac = f.mac;
  if (f.name.trim()) o.name = f.name.trim(); else delete o.name;
  if (f.management) o.management = f.management; else delete o.management;
  if (f.untested) o.untested = true; else delete o.untested;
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
  const aps = (last?.unifi?.devices ?? []).filter(isAp).map((d): [string, string] => [d.mac, devRow(d.mac)?.f.name || d.hostname || d.mac]);
  const apName = (mac: string) => aps.find(([m]) => m === mac)?.[1] ?? mac;
  const picks = (r: Row<UnifiWifiCfg>) => [...aps, ...r.f.devices.filter((m: string) => !aps.some(([x]) => x === m)).map((m: string): [string, string] => [m, m])];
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
const openMacs = new Set<string>();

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
  openMacs.add(d.mac); draw(); updatePending();
};
const only = (row: Row<UnifiDeviceCfg>) => ({ rows: { value: [row] }, update: (id: number, k: string, v: any) => devs.update(id, k, v) }) as unknown as List<UnifiDeviceCfg>;

function Ports({ d }: { d: UnifiDevice }) {
  const row = devRow(d.mac), nets = netsFor(d), names = nets.map((n) => n.name);
  // As saved: that is what the switch was sent.
  const sentPorts = cfgOrig?.unifi?.device?.find((x) => x.mac === d.mac)?.port ?? [];
  const mine: Row<PortOf>[] = ports.rows.value.filter((r) => r.orig.mac === d.mac).sort((a, b) => a.orig.port - b.orig.port);
  const one = only(row);
  const anyPoe = d.ports.some((p) => p.poe != null);
  const path = (r: Row<PortOf>) => `${devPath(d.mac)}.port[${saved(d.mac).findIndex((s) => s.r.id === r.id)}]`;
  const state = (r: Row<PortOf>) => d.ports.find((p) => p.port === r.orig.port);
  return <>
    <label class="check"><input type="checkbox" data-x checked={!!row} onChange={(e) => manage(d, (e.currentTarget as HTMLInputElement).checked)} /><span>Set this switch's ports from here</span></label>
    {!row ? <p class="hint">Off: it keeps the configuration it has{d.foreign && ", from its old controller"}, and is only watched. Turning this on replaces its whole configuration with the one below.</p> : <>
      <Delivery d={d} />
      {d.foreign && <p class="warn">It still runs the settings of its old controller, which its reports do not tell. Set every port below as it is there before you save, or fill them in from its settings: all of it is sent at once, and a port left as it is here gets every network.</p>}
      {d.foreign && <Import d={d} />}
      {d.support === "untested" && <Rows list={one} path={() => devPath(d.mac)}>{() => <>
        <label class="check"><Check k="untested" /><span>Use this model though leatos was never tried with it</span></label>
        {!row.f.untested && <p class="warn">Switches of this family take the same configuration as far as is known, but nobody tried this one. If it goes wrong, only its reset button helps, and its ports are down until then. {d.foreign ? "leatos watches that every port comes back." : "leatos sends the defaults first and waits for every port to come back."}</p>}</>}</Rows>}
      <Rows list={one} path={() => devPath(d.mac)}>{() =>
        <><label>Name<Text k="name" placeholder={d.hostname} /></label>
          <label>Management network<Choice k="management" opts={[["", `${base(d)} (untagged)`], ...names]} /></label>
          {row.f.management && row.f.management !== d.network && <p class="hint">The network of the switch's own address. It moves once it hears this router there; until then it stays in {d.network}. If it is lost on the way, only its reset button brings it back.</p>}</>}</Rows>
      <div class="tw"><table class="etab">
        <tr>{["Port", "Link", "Name", "On", ...(anyPoe ? ["PoE"] : []), "Network", "Tagged networks"].map((h) => <th>{h}</th>)}</tr>
        <Rows list={{ rows: { value: mine }, update: (id: number, k: string, v: any) => ports.update(id, k, v) } as unknown as List<PortOf>} path={path}>{(r) => {
          const p = state(r), odd = p ? mismatch(d, p, sentPorts.find((x) => x.port === r.orig.port), nets) : "", bad = issuePaths.value.some((x) => x.startsWith(path(r) + "."));
          const own = `${base(d)} (untagged)`;
          return <tr class={bad ? "bad" : undefined}><td>{r.orig.port}</td>
            <td>{p ? speed(p) : "–"}{p?.hosts ? <small> {p.hosts} device{p.hosts > 1 ? "s" : ""}</small> : null}{odd && <p class="warn" title="The switch confirmed the configuration, but does something else.">Not as set: {odd}</p>}</td>
            <td><Text k="name" placeholder={`Port ${r.orig.port}`} /></td>
            {p?.uplink ? <td colSpan={anyPoe ? 4 : 3} class="muted">Leads to this router: carries every network and stays on.</td> : <>
              <td><Check k="enabled" /></td>
              {anyPoe && <td>{p?.poe != null ? <><Check k="poe" />{p.poe > 0 && <small> {(p.poe / 1000).toFixed(1)} W</small>}</> : "–"}</td>}
              <td><Choice k="network" opts={[["", own], ...names]} /></td>
              <td><Choice k="tagged" opts={[["all", "all others"], ["none", "none"], ["some", "only…"]]} />
                {r.f.tagged === "some" && <Picks k="nets" items={[...(r.f.network ? [[base(d), base(d)] as [string, string]] : []), ...names.filter((n) => n !== r.f.network).map((n): [string, string] => [n, n])]} />}</td>
            </>}</tr>;
        }}</Rows>
      </table></div>
      <p class="hint">Network: for a device that knows nothing of VLANs. Tagged: for access points, servers and other switches. Only networks on the same port of this router can be chosen.</p>
    </>}
  </>;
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

function ApSettings({ d }: { d: UnifiDevice }) {
  const row = devRow(d.mac), away = missing(d, cfgOrig?.unifi?.wifi ?? []);
  if (!d.support) return <p class="hint">Only watched: this router cannot set up this model or firmware.</p>;
  const mine = radios.rows.value.filter((r) => r.orig.mac === d.mac).sort((a, b) => Number(a.orig.band) - Number(b.orig.band));
  const path = (r: Row<RadioOf>) => `${devPath(d.mac)}.radio[${savedRadios(d.mac).findIndex((s) => s.r.id === r.id)}]`;
  return <>
    <label class="check"><input type="checkbox" data-x checked={!!row} onChange={(e) => manage(d, (e.currentTarget as HTMLInputElement).checked)} /><span>Set this access point's Wi-Fi from here</span></label>
    {!row ? <p class="hint">Off: it keeps the configuration it has{d.foreign && ", from its old controller"}, and is only watched. Turning this on replaces its whole configuration with the Wi-Fi networks of the next card.</p> : <>
      <Delivery d={d} />
      {away.length > 0 && <p class="warn">Not on the air: {away.join(", ")}. After a change this can take a minute, on channels 52 to 140 up to ten.</p>}
      {d.foreign && <p class="warn">It still runs the settings of its old controller. Fill in its Wi-Fi from them, or enter every network in the next card before you save, with the same names and passwords: its clients then find them again.</p>}
      {d.foreign && <Import d={d} />}
      {d.support === "untested" && <Rows list={only(row)} path={() => devPath(d.mac)}>{() => <>
        <label class="check"><Check k="untested" /><span>Use this model though leatos was never tried with it</span></label>
        {!row.f.untested && <p class="warn">What it is sent follows the settings of one of this model, but none was ever sent it. If it goes wrong, its Wi-Fi is gone until its reset button is pressed.</p>}</>}</Rows>}
      <Rows list={only(row)} path={() => devPath(d.mac)}>{() => <><label>Name<Text k="name" placeholder={d.hostname} /></label>
        <label>Management network<Choice k="management" opts={[["", `${base(d)} (untagged)`], ...netsFor(d).map((n) => n.name)]} /></label>
        {row.f.management && row.f.management !== d.network && <p class="hint">The network of the access point's own address; its Wi-Fi networks stay where they are. It first gets a second address there and moves once this router reaches it at that one; until then it stays in {d.network}. Every switch port on the way must carry the network. If it is lost afterwards, only its reset button brings it back.</p>}</>}</Rows>
      <div class="tw"><table class="etab">
        <tr>{["Band", "Channel", "Width", "Power"].map((h) => <th>{h}</th>)}</tr>
        <Rows list={{ rows: { value: mine }, update: (id: number, k: string, v: any) => radios.update(id, k, v) } as unknown as List<RadioOf>} path={path}>{(r) => {
          const b = r.orig.band;
          return <tr><td>{b} GHz</td>
            <td><Choice k="channel" opts={[["", "automatic"], ...CHANNELS[b](Number(r.f.width)).map(String)]} /></td>
            <td><Choice k="width" opts={[["", b === "5" ? "40 MHz (default)" : "20 MHz (default)"], ["20", "20 MHz"], ["40", "40 MHz"], ...(b === "5" ? [["80", "80 MHz"] as [string, string]] : [])]} /></td>
            <td><Choice k="power" opts={[["", "automatic"], "low", "medium", "high"]} /></td></tr>;
        }}</Rows>
      </table></div>
    </>}
  </>;
}

function Wifi({ d }: { d: UnifiDevice }) {
  const wifis = [...d.wifis ?? []].sort((a, b) => Number(a.mesh) - Number(b.mesh) || a.ssid.localeCompare(b.ssid) || a.band.localeCompare(b.band));
  const label = (w: UnifiWifi) => w.mesh ? "Mesh link" : w.ssid || "no name";
  const clients = wifis.flatMap((w) => w.clients.map((c) => ({ w, c, lease: last?.dhcp_leases?.find((l) => l.mac === c.mac) })));
  const linked = clients.filter(({ w }) => w.mesh).length;
  return <>
    {linked > 0 && <p class="warn">{linked === 1 ? "Another access point hangs" : `${linked} other access points hang`} on this one by radio: it is offline whenever this one is.</p>}
    <div class="tw"><table class="etab">
      <tr>{["Wi-Fi", "Band", "Channel", "Power", "Channel busy", "Clients"].map((h) => <th>{h}</th>)}</tr>
      {wifis.map((w) => <tr><td>{label(w)}</td><td>{band(w.band)}</td>
        {w.up ? <><td>{w.channel}{w.width ? <small> {w.width} MHz</small> : null}</td><td>{w.power ? `${w.power} dBm` : "–"}</td></> : <td colSpan={2} class="muted">off</td>}
        <td>{(() => { const r = d.radios?.find((r) => r.band === w.band); return r ? `${r.busy} %` : "–"; })()}</td><td>{w.clients.length}</td></tr>)}
    </table></div>
    {clients.length > 0 && <div class="tw"><table class="etab">
      <tr>{["Client", "Address", "Wi-Fi", "Signal", "Speed", "Last heard"].map((h) => <th>{h}</th>)}</tr>
      {clients.map(({ w, c, lease }) => <tr>
        <td>{lease?.hostname || c.hostname || <span class="muted">no name</span>}<small class="mono"> {c.mac}</small></td>
        <td class="mono">{lease?.ip || c.ip || "–"}</td><td>{label(w)}<small> {band(w.band)}</small></td>
        <td class={c.signal < -75 ? "warn" : undefined} title="Closer to 0 is better; below −75 dBm is weak.">{c.signal ? `${c.signal} dBm` : "–"}</td>
        <td>{c.rate ? `${Math.round(c.rate / 1000)} Mbit/s` : "–"}</td><td>{seen(c.idle_s)}</td></tr>)}
    </table></div>}
    <ApSettings d={d} />
  </>;
}

function Table<D extends UnifiDevice | UnifiWaiting>({ list, state, buttons, below }:
  { list: D[]; state: (d: D) => [string, string]; buttons: (d: D) => [string, () => void][]; below?: (d: D) => ComponentChildren }) {
  return <div class="tw"><table class="ctab">
    <tr>{["Device", "Model", "Address", "Network", "Firmware", "State", "Seen", ""].map((h) => <th>{h}</th>)}</tr>
    {[...list].sort(byMac).map((d) => {
      const [text, why] = state(d);
      return <Fragment key={d.mac}><tr>
        <td>{devRow(d.mac)?.f.name || d.hostname || <span class="muted">no name</span>}<small class="mono"> {d.mac}</small></td>
        <td>{d.model || "–"}{d.model && d.support === "untested" && <small title="Same family as switches that work, but leatos was never tried with it."> not tried</small>}{d.model && d.support === null && <small title="This router can watch it, not configure it."> only watched</small>}</td><td class="mono">{d.ip ?? "–"}</td><td>{d.network || "–"}</td><td>{d.version || "–"}</td>
        <td title={why}><b>{text}</b></td><td>{seen(d.seen_s)}</td>
        <td>{buttons(d).map(([label, run]) => <><button type="button" class={label.startsWith("Adopt") ? "" : "plain"} onClick={run}>{label}</button>{" "}</>)}</td>
      </tr>{below?.(d)}</Fragment>;
    })}
  </table></div>;
}

export function renderUnifi(st: Status) {
  last = st;
  draw();
}
function draw() {
  const st = last;
  if (!st) return;
  const u = st.unifi, list = u?.waiting ?? [], ours = u?.devices ?? [], can = !!u?.can_adopt;
  // Also after a save, which reads the config again.
  for (const d of ours) if (openMacs.has(d.mac)) if (isAp(d)) fillRadios(d); else if (d.ports?.length) fillPorts(d);
  $("unifiwificard").hidden = !ours.some(isAp) && !wifis.rows.value.length;
  wifis.draw();
  $("unificard").hidden = !ours.length;
  render(<Table list={ours} state={adoptedState} buttons={(d) => [
    ...(d.state === "reset" && can ? [["Adopt again", () => adopt(d)] as [string, () => void]] : []),
    ...(d.ports?.length || isAp(d) ? [[openMacs.has(d.mac) ? "Close" : isAp(d) ? "Wi-Fi" : "Ports", () => {
      if (!openMacs.delete(d.mac)) openMacs.add(d.mac);
      draw();
    }] as [string, () => void]] : []),
    [d.state === "leaving" ? "Remove now" : d.foreign && d.state === "adopted" ? "Let go" : "Forget", () => forget(d)],
  ]} below={(d) => openMacs.has(d.mac) && (isAp(d) || d.ports?.length) ? <tr class="oedit"><td colSpan={8}>{isAp(d) ? <Wifi d={d} /> : <Ports d={d} />}</td></tr> : null} />, $("unifiadopted"));
  render(!u ? <p class="hint">Off. Turn it on below to look for UniFi switches and access points.</p>
    : <>
      {list.length ? <Table list={list} state={waitingState} buttons={(d) => !can ? [] : d.factory ? [["Adopt", () => adopt(d)]] : d.reports ? [["Take over", () => take(d)]] : []} />
        : <p class="hint">No {ours.length ? "other " : ""}devices seen on {u.networks.join(", ")} yet. A device in factory state shows up within a minute; one that another controller manages has to be reset, or sent here with <code>set-inform http://ROUTER:8080/inform</code> on the device.</p>}
      {u.can_adopt === false && <p class="hint">Devices cannot be adopted: this router has nowhere to keep their keys.</p>}
    </>,
  $("unifidevices"));
}
devs.draw = ports.draw = radios.draw = draw;
