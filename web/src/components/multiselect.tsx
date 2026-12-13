// MultiSelect: the drop-down of check boxes every pick of several networks, zones or services
// uses (UniFi-style), so they all look and work the same.
import { render } from "preact";
import { useLayoutEffect, useRef } from "preact/hooks";

// items: [value, label in the list, label on the button]; a chosen value not among them stays,
// marked. empty: the button's text with nothing ticked; all: a footer link that clears the
// ticks (where none ticked means all), else "Select all" and "Clear". A tick or a footer link
// calls onChange and fires "change" on the picker (bubbling to the form, like any input).
export type Item = [string, string, string?];
export interface MselProps {
  items: Item[];
  value: string[];
  onChange(v: string[]): void;
  empty?: string;
  all?: string;
  disabled?: boolean;
}
// The picker element (.msel): its controls hang on it as .msel.
type MselHost = HTMLElement & { msel: { open(on: boolean): void; place(): void; disable(d: boolean): void } };

const gone = (v: string): Item => v === "wireguard" ? ["wireguard", "WireGuard peers (WireGuard off)", "WireGuard peers"] : [v, `${v} (gone)`, v];

// The button and the panel, rendered into a .msel element. Open / closed, the search and the
// panel's place are kept on the DOM (not rendered): they change on clicks and scrolling, and
// stay as they are while the list re-renders.
function MselBody({ items, value, onChange, empty = "None", all = "", disabled = false }: MselProps) {
  // Values chosen at first that are no longer offered stay in the list (unticked too).
  const first = useRef(value);
  const have = new Set(items.map(([v]) => v));
  const extra = [...new Set([...first.current, ...value])].filter((v) => !have.has(v)).map(gone);
  const list = [...items, ...extra];
  const btn = useRef<HTMLButtonElement>(null), panel = useRef<HTMLDivElement>(null);
  const search = useRef<HTMLInputElement>(null), nomatch = useRef<HTMLParagraphElement>(null);
  const boxes = () => [...panel.current.querySelectorAll<HTMLElement>(".msel-list label")];
  // Every word typed must start a word of the label ("lan" finds "lan", not "VLAN 2").
  const words = (s: string) => s.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const filter = () => {
    const q = words(search.current.value);
    for (const b of boxes()) {
      const w = words(b.dataset.text);
      b.hidden = !q.every((x) => w.some((y) => y.startsWith(x)));
    }
    nomatch.current.hidden = boxes().some((b) => !b.hidden);
  };
  // Below the button, or above it when the window has no room below.
  const place = () => {
    const r = btn.current.getBoundingClientRect(), p = panel.current;
    p.style.minWidth = `${Math.max(r.width, 200)}px`;
    const h = p.offsetHeight, w = p.offsetWidth;
    p.style.left = `${Math.max(8, Math.min(r.left, innerWidth - w - 8))}px`;
    p.style.top = `${innerHeight - r.bottom < h + 8 && r.top > h + 8 ? r.top - h - 4 : r.bottom + 4}px`;
  };
  const open = (yes: boolean) => {
    panel.current.hidden = !yes;
    btn.current.ariaExpanded = String(yes);
    if (yes) { search.current.value = ""; filter(); place(); search.current.focus({ preventScroll: true }); }
  };
  const host = () => btn.current.parentElement as MselHost;
  const set = (v: string[]) => { onChange(v); host().dispatchEvent(new Event("change", { bubbles: true })); };
  useLayoutEffect(() => {
    const h = host();
    h.msel = { open, place, disable: (d) => { btn.current.disabled = d; if (d) open(false); } };
    const key = (e: KeyboardEvent) => { if (e.key === "Escape" && !panel.current.hidden) { e.stopPropagation(); open(false); btn.current.focus(); } };
    const out = (e: FocusEvent) => { if (e.relatedTarget && !h.contains(e.relatedTarget as Node)) open(false); };
    h.addEventListener("keydown", key);
    h.addEventListener("focusout", out);
    return () => { h.removeEventListener("keydown", key); h.removeEventListener("focusout", out); };
  }, []);
  useLayoutEffect(() => { if (disabled) open(false); }, [disabled]);
  const on = list.filter(([v]) => value.includes(v)).map(([v, , short]) => short ?? v);
  const shown = on.length ? on.join(", ") : empty;
  const tick = (v: string, yes: boolean) => onChange(yes ? list.map(([x]) => x).filter((x) => x === v || value.includes(x)) : value.filter((x) => x !== v));
  const link = (text: string, fn: () => void, title = "") => <button type="button" class="msel-link" title={title} onClick={fn}>{text}</button>;
  return <>
    <button type="button" class="msel-btn" ref={btn} aria-haspopup="true" aria-expanded="false" title={shown} disabled={disabled}
      onClick={() => open(panel.current.hidden !== false)}>
      <span class={on.length ? "" : "none"}>{shown}</span>
    </button>
    <div class="msel-panel" ref={panel} hidden>
      <input type="search" ref={search} placeholder="Search" aria-label="Search" onInput={filter} />
      <div class="msel-list">
        {list.map(([v, text, short]) => <label key={v} class="check" data-text={String(text).toLowerCase()} data-short={short ?? v}>
          <input type="checkbox" value={v} checked={value.includes(v)} onChange={(e) => tick(v, (e.currentTarget as HTMLInputElement).checked)} />{text}
        </label>)}
        <p ref={nomatch} hidden>No match.</p>
      </div>
      <div class="msel-foot">
        {all ? link(all, () => { set([]); open(false); btn.current.focus(); }, `Nothing ticked: ${all.toLowerCase()}`)
          : <>{link("Select all", () => set(list.map(([v]) => v)))}{link("Clear", () => set([]))}</>}
      </div>
    </div>
  </>;
}

// In a Preact card: the picker with its data-key (and data-path, for the pending-changes marks).
export function MultiSelect({ dataKey, path, ...p }: MselProps & { dataKey: string; path?: string }) {
  return <div class="msel" data-key={dataKey} data-path={path}><MselBody {...p} /></div>;
}

// For the pages still built with el(): a .msel element holding its own value. Read it as its
// input[type=checkbox]:checked values.
export function multiSelect({ key, items, chosen = [], empty = "None", all = "" }: { key: string; items: Item[]; chosen?: string[]; empty?: string; all?: string }) {
  const host = document.createElement("div") as unknown as MselHost;
  host.className = "msel";
  host.dataset.key = key;
  let value = chosen;
  const draw = () => render(<MselBody items={items} value={value} empty={empty} all={all} onChange={(v) => { value = v; draw(); }} />, host);
  draw();
  return host;
}

// A click outside an open picker closes it; a scroll or resize moves it along with its button.
document.addEventListener("click", (e) => {
  for (const m of document.querySelectorAll<MselHost>(".msel")) if (!m.contains(e.target as Node) && !m.querySelector<HTMLElement>(".msel-panel").hidden) m.msel.open(false);
});
for (const ev of ["scroll", "resize"]) {
  addEventListener(ev, () => { for (const m of document.querySelectorAll<MselHost>(".msel")) if (!m.querySelector<HTMLElement>(".msel-panel").hidden) m.msel.place(); }, true);
}
