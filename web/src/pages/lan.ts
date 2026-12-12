// LAN & DHCP page: static leases ([[dhcp.static]]).
import { lanPath, updatePending } from "../config";
import { $ } from "../lib/util";
import { showLeases } from "./clients";
import type { StaticLease } from "../types/config";

export function staticRow(s = {}) {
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
export function staticHead() { $("statics").innerHTML = "<tr><th>MAC</th><th>IP address</th><th>Name</th><th></th></tr>"; }
function renumber() {
  [...$("statics").rows].slice(1).forEach((tr, i) => tr.querySelectorAll("input").forEach((inp) => {
    inp.dataset.path = lanPath(`dhcp.static[${i}].${inp.dataset.key}`);
  }));
}
export function readStatics(): StaticLease[] {
  return [...$("statics").rows].slice(1).map((tr) => {
    const o = {} as StaticLease;
    tr.querySelectorAll("input").forEach((i) => { if (i.value.trim()) o[i.dataset.key] = i.value.trim(); });
    return o;
  }).filter((o) => Object.keys(o).length);
}
$("addstatic").onclick = () => { staticRow(); updatePending(); };
