// LAN & DHCP page: the first network's reservations (dhcp.static), a Preact list.
import { EditTable, List, Remove, Text, island } from "../components/edittable";
import { cfgOrig, getp, lanPath, updatePending } from "../config";
import { $ } from "../lib/util";
import { showLeases } from "./clients";
import type { StaticLease } from "../types/config";

const KEYS = ["mac", "ip", "hostname"];
// Trimmed; an empty field is left out, and a row with nothing in it is no reservation.
const statics = new List<StaticLease>(
  (s) => ({ mac: s.mac ?? "", ip: s.ip ?? "", hostname: s.hostname ?? "" }),
  (f, o) => {
    for (const k of KEYS) { const v = String(f[k] ?? "").trim(); if (v) o[k] = v; else delete o[k]; }
    return o;
  });
statics.draw = island(() => $("statics"), () =>
  <EditTable list={statics} head={["MAC", "IP address", "Name", ""]} path={(_, i) => lanPath(`dhcp.static[${i}]`)}>
    {() => <>
      <td><Text k="mac" placeholder="52:54:00:12:34:56" /></td>
      <td><Text k="ip" placeholder="192.168.1.10" /></td>
      <td><Text k="hostname" placeholder="name (optional)" /></td>
      {/* Clients shows which devices are reserved. */}
      <td><Remove then={showLeases} /></td>
    </>}
  </EditTable>);
export function renderStatics(list: StaticLease[]) { statics.set(list); }
export function readStatics(): StaticLease[] {
  return (statics.loaded ? statics.values() : getp(cfgOrig, lanPath("dhcp.static")) ?? []).filter((o) => Object.keys(o).length);
}
// A reservation for a device (Clients' Reserve).
export function addStatic(s: StaticLease) { statics.add(s, false); }
$("addstatic").onclick = () => {
  statics.add({ mac: "", ip: "" }, false);
  [...$("statics").rows].at(-1).querySelector('[data-key="mac"]').focus();
  updatePending();
};
