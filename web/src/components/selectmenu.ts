// Every single-choice <select> opens our own list (the MultiSelect panel's look) instead of the
// system's menu, so all drop-downs look and work the same. The <select> stays: it holds the
// value the form reader, the Preact lists and the change marks use; a choice sets it and fires
// "input" and "change" on it, as the system's menu would. Focus stays on the <select> (its
// keys move through the open list). Touch screens keep their own picker.

let sel: HTMLSelectElement | null = null; // the <select> whose list is open
let active = 0; // the highlighted option's index
let typed = "", typedAt = 0; // type-ahead
const panel = document.createElement("div");
panel.className = "msel-panel smenu";
panel.setAttribute("role", "listbox");
panel.hidden = true;
document.body.append(panel);

const coarse = () => !!globalThis.matchMedia?.("(pointer: coarse)").matches;
const ours = (t: EventTarget | null): HTMLSelectElement | null =>
  t instanceof HTMLSelectElement && !t.multiple && !t.disabled && !coarse() ? t : null;
const opts = (s = sel) => [...(s?.querySelectorAll("option") ?? [])] as HTMLOptionElement[];
const current = (s: HTMLSelectElement) => opts(s).findIndex((o) => o.value === s.value);

// Below the <select>, or above it when the window has no room below.
function place() {
  const r = sel.getBoundingClientRect();
  panel.style.minWidth = `${Math.max(r.width, 120)}px`;
  const h = panel.offsetHeight, w = panel.offsetWidth;
  panel.style.left = `${Math.max(8, Math.min(r.left, innerWidth - w - 8))}px`;
  panel.style.top = `${innerHeight - r.bottom < h + 8 && r.top > h + 8 ? r.top - h - 4 : r.bottom + 4}px`;
}
function draw() {
  const chosen = current(sel);
  panel.replaceChildren(...opts().map((o, i) => {
    const b = document.createElement("div");
    b.className = "smenu-opt" + (i === active ? " active" : "");
    b.setAttribute("role", "option");
    b.setAttribute("aria-selected", String(i === chosen));
    if (o.disabled) b.setAttribute("aria-disabled", "true");
    b.dataset.i = String(i);
    b.textContent = o.textContent;
    return b;
  }));
  panel.querySelector<HTMLElement>(".active")?.scrollIntoView?.({ block: "nearest" });
}
export function openMenu(s: HTMLSelectElement) {
  sel = s;
  // A modal dialog is drawn above the page (and makes the rest inert): the list goes in it.
  const host = s.closest("dialog") ?? document.body;
  if (panel.parentElement !== host) host.append(panel);
  active = Math.max(0, current(s));
  panel.hidden = false;
  s.setAttribute("aria-expanded", "true");
  draw();
  place();
}
export function closeMenu() {
  if (!sel) return;
  sel.removeAttribute("aria-expanded");
  sel = null;
  panel.hidden = true;
}
function choose(i: number) {
  const s = sel, o = opts()[i];
  if (!o || o.disabled) return;
  closeMenu();
  s.focus();
  if (current(s) === i) return;
  s.value = o.value;
  s.dispatchEvent(new Event("input", { bubbles: true }));
  s.dispatchEvent(new Event("change", { bubbles: true }));
}
// The next option that can be chosen from i in direction d (stays at the ends).
function step(i: number, d: number) {
  const os = opts();
  for (let j = i + d; j >= 0 && j < os.length; j += d) if (!os[j].disabled) return j;
  return i;
}

// A press on a <select> opens or closes our list instead of the system's.
document.addEventListener("mousedown", (e) => {
  const s = ours(e.target);
  if (s && (e as MouseEvent).button === 0) {
    e.preventDefault();
    s.focus();
    if (sel === s) closeMenu(); else openMenu(s);
    return;
  }
  if (!panel.contains(e.target as Node)) closeMenu();
  else e.preventDefault(); // keep the focus on the <select>
}, true);
panel.addEventListener("click", (e) => {
  const b = (e.target as HTMLElement).closest<HTMLElement>(".smenu-opt");
  if (b) choose(Number(b.dataset.i));
});
panel.addEventListener("mousemove", (e) => {
  const b = (e.target as HTMLElement).closest<HTMLElement>(".smenu-opt");
  if (b && Number(b.dataset.i) !== active) { active = Number(b.dataset.i); draw(); }
});
document.addEventListener("keydown", (e) => {
  const s = ours(e.target);
  if (!s) return;
  const k = e.key;
  if (sel !== s) {
    // The keys that open the system's menu open ours.
    if (k === "Enter" || k === " " || k === "ArrowDown" || k === "ArrowUp" || k === "F4") { e.preventDefault(); openMenu(s); }
    return;
  }
  if (k === "Escape") { e.preventDefault(); e.stopPropagation(); closeMenu(); }
  else if (k === "Tab") closeMenu();
  else if (k === "Enter" || k === " ") { e.preventDefault(); choose(active); }
  else if (k === "ArrowDown" || k === "ArrowUp") { e.preventDefault(); active = step(active, k === "ArrowDown" ? 1 : -1); draw(); }
  else if (k === "Home" || k === "End") { e.preventDefault(); active = k === "Home" ? step(-1, 1) : step(opts().length, -1); draw(); }
  else if (k.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
    // Type-ahead: the first option starting with what was typed in the last second.
    e.preventDefault();
    const now = Date.now();
    typed = (now - typedAt < 1000 ? typed : "") + k.toLowerCase();
    typedAt = now;
    const i = opts().findIndex((o) => !o.disabled && o.textContent.trim().toLowerCase().startsWith(typed));
    if (i >= 0) { active = i; draw(); }
  }
}, true);
document.addEventListener("focusout", (e) => { if (e.target === sel) closeMenu(); });
// A scroll or resize moves the list along with its <select>; a scroll inside the list does not.
for (const ev of ["scroll", "resize"]) {
  addEventListener(ev, (e) => { if (sel && e.target !== panel) place(); }, true);
}
