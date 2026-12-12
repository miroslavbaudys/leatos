// The pages: hash routing (#/wan) and the menu.
import { wantLeases } from "./api";
import { lanName } from "./config";
import { loadLog } from "./pages/logs";
import { cpuCores, drawCpu, drawLine, drawRate } from "./pages/overview";

// ================= Pages (hash routing) =================
const PAGES = [...document.querySelectorAll<HTMLElement>(".page")].map((p) => p.dataset.page);
export let page = "";
export function route() {
  const h = location.hash.replace(/^#\/?/, "").split(/[/?]/)[0];
  page = PAGES.includes(h) ? h : "";
  for (const p of document.querySelectorAll<HTMLElement>(".page")) p.hidden = p.dataset.page !== page;
  for (const a of document.querySelectorAll("nav a")) {
    const target = a.getAttribute("href").replace(/^#\/?/, "");
    if (target === page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  const sec = document.querySelector<HTMLElement>(`.page[data-page="${page}"]`);
  document.title = (page ? sec.dataset.title + " · " : "") + "leatos";
  if (page === "") { cpuCores.forEach((_, c) => drawCpu(c)); drawRate(); drawLine("temp"); drawLine("mem"); }
  if (page === "logs") loadLog();
  wantLeases(page === "clients");
}
window.addEventListener("hashchange", route);
// Config path → the page that edits it (validation issues link there).
export const pageOf = (path) => path === "dns.domain" || path.startsWith(`network.${lanName}.`) ? "lan"
  : ({ wan: "wan", network: "networks", zone: "firewall", firewall: "firewall", mdns: "firewall", dns: "dns", shaping: "shaping", time: "system", mgmt: "system", wireguard: "wireguard" })[path.split(/[.[]/)[0]] ?? "";
