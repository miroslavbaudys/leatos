import { $ } from "./lib/util";
// The page's script: each module wires its own page; this one starts it.
import "./lib/util";
import "./nav";
import "./components/dialogs";
import "./api";
import "./pages/overview";
import "./pages/disk";
import "./pages/dns";
import "./status";
import "./pages/clients";
import "./config";
import "./pages/networks";
import "./pages/firewall";
import "./pages/routes";
import "./pages/mdns";
import "./components/multiselect";
import "./components/selectmenu";
import "./pages/wan";
import "./pages/system";
import "./pages/logs";
import "./pages/traffic";
import "./pages/unifi";
import "./lib/x25519";
import "./lib/qr";
import "./pages/wireguard";
import { authAvailable, lock, setAuthAvailable, showLogin, startLive, token, unlock } from "./api";
import { loadConfig } from "./config";
import { route } from "./nav";
import { initTheme } from "./lib/theme";

initTheme();

// The menu sticks below the top bar, whose height depends on fonts and on
// how its status line wraps: --toph follows the bar's real height.
new ResizeObserver(([e]) => document.documentElement.style.setProperty("--toph",
  e.target.getBoundingClientRect().height + "px")).observe(document.querySelector(".top"));

// Start: ask whether there is a password (retrying while the router does
// not answer), then the login screen or the page.
(async () => {
  for (;;) {
    try {
      const r = await fetch("/api/info", { cache: "no-store" });
      setAuthAvailable(!!(await r.json()).auth);
      break;
    } catch { $("gatemsg").textContent = "The router does not answer. This page keeps trying."; }
    await new Promise((res) => setTimeout(res, 2000));
  }
  showLogin();
  if (authAvailable && !token) await lock();
  else unlock();
  route();
  loadConfig();
  startLive();
})();
