// Helpers for tests of the lists (components/edittable): rows that open (OpenTable) and plain
// rows (EditTable). Import after ./dom.mjs.

// Summary rows; a table without any: its rows under the header.
export const rows = (id: string): HTMLElement[] => {
  const t = document.getElementById(id);
  const o = [...t.querySelectorAll("tr.orow")] as HTMLElement[];
  return o.length ? o : ([...t.querySelectorAll("tr")] as HTMLElement[]).slice(1);
};
// A summary row's form (opened by a click on it if closed); a plain row is its own form.
export const form = (tr: HTMLElement): HTMLElement => {
  if (!tr.classList.contains("orow")) return tr;
  if (!tr.classList.contains("open")) tr.dispatchEvent(new Event("click", { bubbles: true }));
  return document.querySelector(`tr.orow[data-id="${tr.dataset.id}"]`).nextElementSibling as HTMLElement;
};
// A row's field: in the row, else in its form.
export const field = (tr: HTMLElement, key: string): any =>
  tr.querySelector(`[data-key="${key}"]`) ?? form(tr).querySelector(`[data-key="${key}"]`);
export const type = (e: HTMLInputElement, v: string) => { e.value = v; e.dispatchEvent(new Event("input", { bubbles: true })); };
export const choose = (e: HTMLSelectElement, v: string) => { e.value = v; e.dispatchEvent(new Event("change", { bubbles: true })); };
export const button = (tr: HTMLElement, text: string) => [...tr.querySelectorAll("button")].find((b) => b.textContent === text);
// Signals redraw after the event.
export const tick = () => new Promise((r) => setTimeout(r, 0));
