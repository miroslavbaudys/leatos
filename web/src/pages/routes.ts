// Routes page: static routes and the routing table in use.
import { cfgOrig, updatePending } from "../config";
import { $, el, esc, rows } from "../lib/util";
import { st } from "../status";
import type { Route } from "../types/config";

// ---- Static routes, and the routing table in use.
let routeOrig = [];
export function renderRoutes(list: Route[]) {
  routeOrig = list.map((r) => structuredClone(r));
  const t = $("routes");
  t.replaceChildren(el("tr", {}, ["On", "Name", "Destination", "Via router", "State", ""].map((h) => el("th", { textContent: h }))));
  list.forEach((r, i) => {
    const tr = el("tr", { dataset: { orig: String(i) } });
    const inp = (key, v, ph, size) => el("td", {}, [el("input", { value: v ?? "", placeholder: ph, size, dataset: { key } })]);
    tr.append(el("td", {}, [el("input", { type: "checkbox", checked: r.enabled !== false, dataset: { key: "enabled" } })]),
      inp("name", r.name, "lab", 12), inp("dst", r.dst, "10.20.0.0/24", 18), inp("via", r.via, "192.168.1.2", 15),
      el("td", { dataset: { rstate: r.name ?? "" } }),
      el("td", {}, [el("button", { type: "button", className: "plain", textContent: "Remove", onclick: () => { tr.remove(); updatePending(); } })]));
    t.append(tr);
  });
  routePaths();
  renderRouteTable();
}
function routePaths() {
  for (const tr of [...$("routes").rows].slice(1)) {
    const name = tr.querySelector('[data-key="name"]').value.trim();
    for (const e of tr.querySelectorAll("[data-key]")) e.dataset.path = `route.${name}.${e.dataset.key}`;
  }
}
export function readRoutes(): Route[] {
  if (!$("routes").rows.length) return cfgOrig?.route ?? [];
  return [...$("routes").rows].slice(1).map((tr) => {
    const o = structuredClone(routeOrig[Number(tr.dataset.orig)] ?? {});
    const v = (k) => tr.querySelector(`[data-key="${k}"]`);
    o.name = v("name").value.trim();
    if (v("enabled").checked) delete o.enabled; else o.enabled = false;
    o.dst = v("dst").value.trim();
    o.via = v("via").value.trim();
    return o;
  });
}
export function renderRouteTable() {
  const rs = st?.routes ?? [];
  $("rtab").innerHTML = rs.length
    ? "<tr><th>Destination</th><th>Via</th><th>Interface</th><th>Type</th><th>Route</th></tr>" +
      rs.map((r) => `<tr${r.active ? "" : " class=muted"}><td>${esc(r.dst === "0.0.0.0/0" || r.dst === "::/0" ? `default (${r.dst})` : r.dst)}</td><td>${esc(r.via ?? "direct")}</td><td>${esc(r.dev)}</td>` +
        `<td>${esc(r.kind)}${r.active ? "" : " (not in use)"}</td><td>${esc(r.name ?? "")}</td></tr>`).join("")
    : rows([["Routes", st ? "none (no address yet)" : "–"]]);
  const by = Object.fromEntries(rs.filter((r) => r.name).map((r) => [r.name, r]));
  for (const td of document.querySelectorAll<HTMLElement>("#routes [data-rstate]")) {
    const r = by[td.dataset.rstate];
    td.textContent = !r ? "–" : r.active ? `in use, via ${r.dev}`
      : r.dst.includes(":") ? "not in use: the router is in no network's unique local /64 (or IPv6 is off)"
      : "not in use: no network or WAN subnet holds the router";
  }
}
$("addroute").onclick = () => {
  const rs = readRoutes();
  rs.push({ name: "", dst: "", via: "" });
  renderRoutes(rs);
  [...$("routes").rows].at(-1).querySelector('[data-key="name"]').focus();
  updatePending();
};
$("routes").addEventListener("input", routePaths);
