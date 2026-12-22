// The pages: hash routing (#/wan) and the menu.
import { wantLeases } from "./api";
import { drawConnection } from "./pages/connection";
import { loadLog } from "./pages/logs";
import { cpuCores, drawCpu, drawLine, drawRate } from "./pages/overview";

// ================= Pages (hash routing) =================
const PAGES = [...document.querySelectorAll<HTMLElement>(".page")].map((p) => p.dataset.page);
export let page = "";
export function route() {
  let h = location.hash.replace(/^#\/?/, "").split(/[/?]/)[0];
  if (h === "lan") { h = "networks"; history.replaceState(null, "", "#/networks"); } // the old LAN & DHCP page
  const was = page;
  page = PAGES.includes(h) ? h : "";
  // Every page shares the window's scroll: another page starts at its top.
  if (page !== was) window.scrollTo(0, 0);
  for (const p of document.querySelectorAll<HTMLElement>(".page")) p.hidden = p.dataset.page !== page;
  for (const a of document.querySelectorAll("nav a")) {
    const target = a.getAttribute("href").replace(/^#\/?/, "");
    if (target === page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  const sec = document.querySelector<HTMLElement>(`.page[data-page="${page}"]`);
  document.title = (page ? sec.dataset.title + " · " : "") + "leatos";
  if (page === "") { cpuCores.forEach((_, c) => drawCpu(c)); drawRate(); drawLine("temp"); drawLine("mem"); }
  if (page === "connection") drawConnection();
  if (page === "logs") loadLog();
  wantLeases(page === "clients");
}
window.addEventListener("hashchange", route);
// Config path → the page that edits it (validation issues link there).
export const pageOf = (path) => ({ wan: "wan", network: "networks", zone: "firewall", firewall: "firewall", mdns: "firewall", dns: "dns", shaping: "shaping", connection_quality: "connection", route: "routes", time: "system", mgmt: "system", system: "system", wireguard: "wireguard" })[path.split(/[.[]/)[0]] ?? "";
