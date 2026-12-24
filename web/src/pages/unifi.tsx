// UniFi devices (docs/unifi-devices.md): the ones seen on the networks that are not managed yet.
import { render } from "preact";
import { $, dur } from "../lib/util";
import type { Status, UnifiWaiting } from "../types/status";

/** What can be done with it. `reports`: it calls this router, not only announces itself. */
function state(d: UnifiWaiting): [string, string] {
  if (!d.factory) return ["Managed elsewhere", "It has another controller's key. Reset it to factory settings to use it here."];
  return d.reports ? ["Ready", "In factory state, and it calls this router."]
    : ["Found", "In factory state. It has not called this router yet."];
}

function Waiting({ list }: { list: UnifiWaiting[] }) {
  return <div class="tw"><table class="ctab">
    <tr>{["Device", "Model", "Address", "Network", "Firmware", "State", "Seen"].map((h) => <th>{h}</th>)}</tr>
    {[...list].sort((a, b) => a.mac < b.mac ? -1 : 1).map((d) => {
      const [name, why] = state(d);
      return <tr key={d.mac}>
        <td>{d.hostname || <span class="muted">no name</span>}<small class="mono"> {d.mac}</small></td>
        <td>{d.model || "–"}</td><td class="mono">{d.ip}</td><td>{d.network}</td><td>{d.version || "–"}</td>
        <td title={why}><b>{name}</b></td><td>{d.seen_s < 5 ? "now" : `${dur(d.seen_s)} ago`}</td>
      </tr>;
    })}
  </table></div>;
}

export function renderUnifi(st: Status) {
  const u = st.unifi, list = u?.waiting ?? [];
  render(!u ? <p class="hint">Off. Turn it on below to look for UniFi switches and access points.</p>
    : list.length ? <Waiting list={list} />
    : <p class="hint">No devices seen on {u.networks.join(", ")} yet. A device in factory state shows up within a minute; one that another controller manages has to be reset first.</p>,
  $("unifidevices"));
}
