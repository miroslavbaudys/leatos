// multiSelect(): the drop-down of check boxes.
import { el } from "../lib/util";

// ---- A drop-down of check boxes (UniFi-style) for every pick of several
// networks, zones or services, so they all look and work the same. items:
// [[value, label in the list, label on the button]]; a chosen value not
// among them stays, marked. empty: the button's text with nothing ticked;
// all: a footer link that clears the ticks (where none ticked means all),
// else "Select all" and "Clear". Reading: its data-key element's
// input[type=checkbox]:checked values. A tick, or a footer link, fires
// "change" on the form like any input.
// The element multiSelect returns: its controls hang on it as .msel.
type MselHost = HTMLElement & { msel: { open(on: boolean): void; place(): void } };
export function multiSelect({ key, items, chosen = [], empty = "None", all = "" }) {
  const have = new Set(items.map(([v]) => v));
  const gone = (v) => v === "wireguard" ? ["wireguard", "WireGuard peers (WireGuard off)", "WireGuard peers"] : [v, `${v} (gone)`, v];
  const list = [...items, ...chosen.filter((v) => !have.has(v)).map(gone)];
  const boxes = list.map(([v, text, short]) => el("label", { className: "check", dataset: { text: String(text).toLowerCase(), short: short ?? v } },
    [el("input", { type: "checkbox", value: v, checked: chosen.includes(v) }), text]));
  const nomatch = el("p", { textContent: "No match.", hidden: true });
  const search = el("input", { type: "search", placeholder: "Search", ariaLabel: "Search" });
  const pick = el("div", { className: "msel", dataset: { key } });
  const fire = () => { sync(); pick.dispatchEvent(new Event("change", { bubbles: true })); };
  const tick = (on) => { for (const b of boxes) b.firstChild.checked = on; fire(); };
  const link = (text, fn, title?) => el("button", { type: "button", className: "msel-link", textContent: text, title: title ?? "", onclick: fn });
  const foot = el("div", { className: "msel-foot" }, all ? [link(all, () => { tick(false); open(false); btn.focus(); }, `Nothing ticked: ${all.toLowerCase()}`)]
    : [link("Select all", () => tick(true)), link("Clear", () => tick(false))]);
  const panel = el("div", { className: "msel-panel", hidden: true }, [search, el("div", { className: "msel-list" }, [...boxes, nomatch]), foot]);
  const shown = el("span");
  const btn = el("button", { type: "button", className: "msel-btn", ariaHasPopup: "true", ariaExpanded: "false" }, [shown]);
  pick.append(btn, panel);
  // Below the button, or above it when the window has no room below.
  const place = () => {
    const r = btn.getBoundingClientRect();
    panel.style.minWidth = `${Math.max(r.width, 200)}px`;
    const h = panel.offsetHeight, w = panel.offsetWidth;
    panel.style.left = `${Math.max(8, Math.min(r.left, innerWidth - w - 8))}px`;
    panel.style.top = `${innerHeight - r.bottom < h + 8 && r.top > h + 8 ? r.top - h - 4 : r.bottom + 4}px`;
  };
  const open = (yes) => {
    panel.hidden = !yes; btn.ariaExpanded = String(yes);
    if (yes) { search.value = ""; filter(); place(); search.focus({ preventScroll: true }); }
  };
  const filter = () => {
    const q = search.value.trim().toLowerCase();
    for (const b of boxes) b.hidden = !!q && !b.dataset.text.includes(q);
    nomatch.hidden = boxes.some((b) => !b.hidden);
  };
  const sync = () => {
    const on = boxes.filter((b) => b.firstChild.checked).map((b) => b.dataset.short);
    shown.textContent = on.length ? on.join(", ") : empty;
    shown.className = on.length ? "" : "none";
    btn.title = shown.textContent;
  };
  btn.onclick = () => open(panel.hidden);
  search.oninput = filter;
  panel.addEventListener("change", sync);
  pick.addEventListener("keydown", (e) => { if (e.key === "Escape" && !panel.hidden) { e.stopPropagation(); open(false); btn.focus(); } });
  pick.addEventListener("focusout", (e) => { if (e.relatedTarget && !pick.contains(e.relatedTarget)) open(false); });
  pick.msel = { open, place, disable: (d) => { btn.disabled = d; if (d) open(false); } };
  sync();
  return pick;
}
// A click outside an open picker closes it; a scroll or resize moves it
// along with its button.
document.addEventListener("click", (e) => {
  for (const m of document.querySelectorAll<MselHost>(".msel")) if (!m.contains(e.target as Node) && !m.querySelector<HTMLElement>(".msel-panel").hidden) m.msel.open(false);
});
for (const ev of ["scroll", "resize"]) {
  addEventListener(ev, () => { for (const m of document.querySelectorAll<MselHost>(".msel")) if (!m.querySelector<HTMLElement>(".msel-panel").hidden) m.msel.place(); }, true);
}
