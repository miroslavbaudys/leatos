// UniFi devices (docs/unifi-devices.md): the adopted ones, and those seen on the networks that are
// not ours, with Adopt and Forget.
import { render } from "preact";
import { api } from "../api";
import { ask } from "../components/dialogs";
import { $, dur } from "../lib/util";
import type { Status, UnifiDevice, UnifiWaiting } from "../types/status";

type Act = "adopt" | "forget" | "drop";

async function act(what: Act, d: { mac: string }) {
  let text = "The router does not answer.";
  try {
    const { r, j } = await api("POST", `/api/unifi/${what}?mac=${encodeURIComponent(d.mac)}`);
    text = r.ok ? "" : j.error;
  } catch { /* said above */ }
  $("unifimsg").textContent = text;
}

const name = (d: { hostname: string; mac: string }) => d.hostname || d.mac;

async function adopt(d: { hostname: string; mac: string }) {
  if (await ask("Adopt this device?", `This router becomes the controller of ${name(d)}. The device's new key is sent under the public factory key: adopt only on a network you trust.`, "Adopt")) await act("adopt", d);
}

async function forget(d: UnifiDevice) {
  if (d.state === "leaving") {
    if (await ask("Remove it now?", `${name(d)} has not been seen in factory state. If it still has this router's key, only its reset button frees it.`, "Remove", true)) await act("drop", d);
  } else if (await ask("Forget this device?", `${name(d)} is reset to factory settings: its configuration is gone and its network stops for a minute or two.`, "Reset and forget", true)) await act("forget", d);
}

/** State, and what it means. A device reports about every 10 s. */
function adoptedState(d: UnifiDevice): [string, string] {
  if (d.state === "adopting") return ["Adopting", "Taking its key: a minute or two."];
  if (d.state === "leaving") return ["Leaving", "It is told to reset with its next report, and leaves this list once it is back in factory state."];
  if (d.state === "reset") return ["Was reset", "It is in factory state again: adopt it again, or forget it."];
  if (d.seen_s === null) return ["Not seen yet", "It has not reported since the router started."];
  return d.seen_s > 60 ? ["Not reporting", "Off, or not reachable."] : ["Connected", "It takes orders from this router."];
}

/** What can be done with one that is not ours. `reports`: it calls this router, not only announces itself. */
function waitingState(d: UnifiWaiting): [string, string] {
  if (!d.factory) return ["Managed elsewhere", "It has another controller's key. Reset it to factory settings to use it here."];
  return d.reports ? ["Ready", "In factory state, and it calls this router."]
    : ["Found", "In factory state. It has not called this router yet."];
}

const seen = (s: number | null) => s === null ? "–" : s < 15 ? "now" : `${dur(s)} ago`;
const byMac = (a: { mac: string }, b: { mac: string }) => a.mac < b.mac ? -1 : 1;

function Table<D extends UnifiDevice | UnifiWaiting>({ list, state, buttons }:
  { list: D[]; state: (d: D) => [string, string]; buttons: (d: D) => [string, () => void][] }) {
  return <div class="tw"><table class="ctab">
    <tr>{["Device", "Model", "Address", "Network", "Firmware", "State", "Seen", ""].map((h) => <th>{h}</th>)}</tr>
    {[...list].sort(byMac).map((d) => {
      const [text, why] = state(d);
      return <tr key={d.mac}>
        <td>{d.hostname || <span class="muted">no name</span>}<small class="mono"> {d.mac}</small></td>
        <td>{d.model || "–"}</td><td class="mono">{d.ip ?? "–"}</td><td>{d.network || "–"}</td><td>{d.version || "–"}</td>
        <td title={why}><b>{text}</b></td><td>{seen(d.seen_s)}</td>
        <td>{buttons(d).map(([label, run]) => <button type="button" class={label.startsWith("Adopt") ? "" : "plain"} onClick={run}>{label}</button>)}</td>
      </tr>;
    })}
  </table></div>;
}

export function renderUnifi(st: Status) {
  const u = st.unifi, list = u?.waiting ?? [], ours = u?.devices ?? [], can = !!u?.can_adopt;
  $("unificard").hidden = !ours.length;
  render(<Table list={ours} state={adoptedState} buttons={(d) => [
    ...(d.state === "reset" && can ? [["Adopt again", () => adopt(d)] as [string, () => void]] : []),
    [d.state === "leaving" ? "Remove now" : "Forget", () => forget(d)],
  ]} />, $("unifiadopted"));
  render(!u ? <p class="hint">Off. Turn it on below to look for UniFi switches and access points.</p>
    : <>
      {list.length ? <Table list={list} state={waitingState} buttons={(d) => d.factory && can ? [["Adopt", () => adopt(d)]] : []} />
        : <p class="hint">No {ours.length ? "other " : ""}devices seen on {u.networks.join(", ")} yet. A device in factory state shows up within a minute; one that another controller manages has to be reset first.</p>}
      {u.can_adopt === false && <p class="hint">Devices cannot be adopted: this router has nowhere to keep their keys.</p>}
    </>,
  $("unifidevices"));
}
