import { $ } from "./lib/util.js";
// The page's script: each module wires its own page; this one starts it.
import "./lib/util.js";
import "./nav.js";
import "./components/dialogs.js";
import "./api.js";
import "./pages/overview.js";
import "./pages/disk.js";
import "./pages/dns.js";
import "./status.js";
import "./pages/clients.js";
import "./config.js";
import "./pages/lan.js";
import "./pages/networks.js";
import "./pages/firewall.js";
import "./pages/routes.js";
import "./pages/mdns.js";
import "./components/multiselect.js";
import "./pages/wan.js";
import "./pages/system.js";
import "./pages/logs.js";
import "./lib/x25519.js";
import "./lib/qr.js";
import "./pages/wireguard.js";
import { authAvailable, lock, setAuthAvailable, showLogin, token, unlock } from "./api.js";
import { loadConfig } from "./config.js";
import { route } from "./nav.js";
import { refresh } from "./status.js";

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
  refresh();
  setInterval(refresh, 2000);
})();
