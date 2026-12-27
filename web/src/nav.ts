// The pages: hash routing (#/wan) and the menu.
import { wantLeases } from "./api";
import { lastTop } from "./lib/tops";
import { drawConnection } from "./pages/connection";
import { loadLog } from "./pages/logs";
import { openTraffic } from "./pages/traffic";
import { cpuCores, drawCpu, drawLine, drawRate } from "./pages/overview";

// ================= Pages (hash routing) =================
const PAGES = [...document.querySelectorAll<HTMLElement>(".page")].map((p) => p.dataset.page);
export let page = "";
// Where the Traffic page was left: it is there again, its device still open. Ours alone: the
// browser's own would have moved the page before route() reads it.
let trafficTop = 0;
history.scrollRestoration = "manual";
/** The page a menu link leads to; the UniFi one's also names the tab left open there. */
export const linked = (a: Element) => a.getAttribute("href").replace(/^#\/?/, "").split("/")[0];
export function route() {
  let h = location.hash.replace(/^#\/?/, "").split(/[/?]/)[0];
  if (h === "lan") { h = "networks"; history.replaceState(null, "", "#/networks"); } // the old LAN & DHCP page
  const top = lastTop();
  const was = page;
  page = PAGES.includes(h) ? h : "";
  if (was === "traffic" && page !== was) trafficTop = window.scrollY;
  // Every page shares the window's scroll: another page starts at its top.
  if (page !== was) window.scrollTo(0, 0);
  for (const p of document.querySelectorAll<HTMLElement>(".page")) p.hidden = p.dataset.page !== page;
  for (const a of document.querySelectorAll("nav a")) {
    if (linked(a) === page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  const sec = document.querySelector<HTMLElement>(`.page[data-page="${page}"]`);
  document.title = (page ? sec.dataset.title + " · " : "") + "leatos";
  if (page === "") { cpuCores.forEach((_, c) => drawCpu(c)); drawRate(); drawLine("temp"); drawLine("mem"); }
  if (page === "connection") drawConnection();
  openTraffic(page === "traffic");
  if (page === "logs") loadLog();
  wantLeases(page === "clients" || page === "unifi"); // UniFi: the names and addresses of Wi-Fi clients
  // Once they are drawn.
  if (page === "traffic" && page !== was) window.scrollTo(0, trafficTop);
  if (page === "unifi" && page !== was) window.scrollTo(0, top);
}
window.addEventListener("hashchange", route);
// Config path → the page that edits it (validation issues link there).
export const pageOf = (path) => ({ wan: "wan", network: "networks", zone: "firewall", firewall: "firewall", mdns: "firewall", dns: "dns", shaping: "shaping", connection_quality: "connection", traffic: "traffic", route: "routes", time: "system", mgmt: "system", system: "system", wireguard: "wireguard", unifi: "unifi" })[path.split(/[.[]/)[0]] ?? "";
