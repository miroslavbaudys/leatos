// Routes page: static routes (a Preact list) and the routing table in use.
import { FormFoot, List, OpenTable, Switch, Text, island, openLast, openWith } from "../components/edittable";
import type { Row } from "../components/edittable";
import { cfgOrig, updatePending } from "../config";
import { $ } from "../lib/util";
import { status } from "../status";
import type { Route } from "../types/config";

// ---- Static routes. Their state comes from the table in use (/api/status `routes`, by name).
const routes = new List<Route>(
  (r) => ({ enabled: r.enabled !== false, name: r.name ?? "", dst: r.dst ?? "", via: r.via ?? "" }),
  (f, o) => {
    o.name = f.name.trim();
    if (f.enabled) delete o.enabled; else o.enabled = false;
    o.dst = f.dst.trim();
    o.via = f.via.trim();
    return o;
  });
function routeState(name: string) {
  const r = (status.value?.routes ?? []).find((x) => x.name && x.name === name.trim());
  return !r ? "–" : r.active ? `in use, via ${r.dev}`
    : r.dst.includes(":") ? "not in use: the router is in no network's unique local /64 (or IPv6 is off)"
    : "not in use: no network or WAN subnet holds the router";
}
const routePath = (r: Row<Route>) => `route.${r.f.name.trim()}`;
routes.draw = island(() => $("routes"), () =>
  <OpenTable list={routes} head={["On", "Route", "Destination", "Via router", "State"]} path={routePath} empty="None."
    summary={(r) => <>
      <td><Switch k="enabled" title="Route on" /></td>
      <td class="oname">{r.f.name.trim() || <i class="muted">new route</i>}</td>
      <td class="mono">{r.f.dst.trim() || "–"}</td>
      <td class="mono">{r.f.via.trim() || "–"}</td>
      <td class="muted">{routeState(r.f.name)}</td>
    </>}
    form={() => <>
      <div class="form">
        <label>Name<Text k="name" placeholder="lab" spellcheck={false} /></label>
        <label>Destination (subnet)<Text k="dst" placeholder="10.20.0.0/24" spellcheck={false} /></label>
        <label>Via router<Text k="via" placeholder="192.168.1.2" spellcheck={false} /></label>
      </div>
      <FormFoot what="route" />
    </>} />);
export function renderRoutes(list: Route[]) { routes.set(list); }
export function readRoutes(): Route[] {
  return routes.loaded ? routes.values() : cfgOrig?.route ?? [];
}
$("addroute").onclick = () => {
  routes.add({ name: "", dst: "", via: "" });
  openLast(routes, "routes", "name");
  updatePending();
};

// The router refused a setting: its route opens.
export function openRouteIssues(paths: string[]) { openWith(routes, routePath, paths); }

// ---- The routing table in use, redrawn by status.ts after each poll.
function RouteTable() {
  const st = status.value, rs = st?.routes ?? [];
  if (!rs.length) return <tr><th>Routes</th><td>{st ? "none (no address yet)" : "–"}</td></tr>;
  return <>
    <tr><th>Destination</th><th>Via</th><th>Interface</th><th>Type</th><th>Route</th></tr>
    {rs.map((r) => <tr class={r.active ? "" : "muted"}>
      <td>{r.dst === "0.0.0.0/0" || r.dst === "::/0" ? `default (${r.dst})` : r.dst}</td>
      <td>{r.via ?? "direct"}</td><td>{r.dev}</td>
      <td>{r.kind}{r.active ? "" : " (not in use)"}</td><td>{r.name ?? ""}</td>
    </tr>)}
  </>;
}
export const renderRouteTable = island(() => $("rtab"), () => <RouteTable />);
