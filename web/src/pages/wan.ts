// WAN page: the connection type as buttons (they set the hidden <select> wan.mode, which the
// form reader and the change marks use), and the fields of that type.
import { $ } from "../lib/util";

const HINT = {
  dhcp: "The modem or the ISP's network hands out the address (DHCP client); IPv6 by DHCPv6 prefix delegation.",
  pppoe: "The router logs in to the ISP itself (DSL, many fibre lines; the modem bridges). IPv6 over the same session.",
  static: "A fixed address the ISP gave you.",
};

// Shows the fields of the chosen type and presses its button; also called after the form is
// filled from the router's config (config.tsx).
export function pppoeVisibility() {
  const m = $("wanmode").value;
  $("pppoefields").hidden = m !== "pppoe";
  $("staticfields").hidden = m !== "static";
  for (const b of $("wanseg").children) b.setAttribute("aria-pressed", String(b.dataset.mode === m));
  $("wanmodehint").textContent = HINT[m] ?? "";
}
$("wanmode").addEventListener("change", pppoeVisibility);
$("wanseg").addEventListener("click", (ev: Event) => {
  const b = (ev.target as HTMLElement).closest<HTMLElement>("[data-mode]");
  const s = $("wanmode");
  if (!b || s.value === b.dataset.mode) return;
  s.value = b.dataset.mode;
  s.dispatchEvent(new Event("input", { bubbles: true }));
  s.dispatchEvent(new Event("change", { bubbles: true }));
});
