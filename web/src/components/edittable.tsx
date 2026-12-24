// Editable lists (firewall rules, port forwards, DNS names, WireGuard peers, …): the rows live in
// a signal, Preact draws their inputs, and the config is read back from the rows, not the DOM.
//
// A list redraws its table at once (synchronously) after each edit, so the DOM matches the rows
// before the form's own listeners (pending changes, their marks) look at it. Other cards that
// read the rows (another table's zone menus) follow through the signal.
import { signal } from "@preact/signals";
import { createContext, render } from "preact";
import type { ComponentChildren, JSX } from "preact";
import { useContext } from "preact/hooks";
import { MultiSelect } from "./multiselect";
import type { MselProps } from "./multiselect";

// A row's form: the fields as the inputs hold them (strings, booleans, lists of picks).
export type Form = Record<string, any>;
// orig: the entry as loaded (fields no input shows are kept from it); null for a new one.
export interface Row<T> { id: number; orig: T | null; f: Form }
let nextId = 0;

// Called after an edit the form's input / change events do not report (Remove, the arrows):
// config.ts sets it to its pending-changes update.
let edited = () => {};
export const setEdited = (f: () => void) => { edited = f; };

export class List<T> {
  readonly rows = signal<Row<T>[]>([]);
  // Filled from a config yet: until then readers fall back to the saved config.
  loaded = false;
  // Draws the list's table (set by its page).
  draw: () => void = () => {};
  // form: an entry → its fields; out: the fields onto (a copy of) the entry as loaded.
  form: (x: T) => Form;
  out: (f: Form, o: T) => T;
  constructor(form: (x: T) => Form, out: (f: Form, o: T) => T) { this.form = form; this.out = out; }
  row = (x: T): Row<T> => ({ id: ++nextId, orig: structuredClone(x), f: this.form(x) });
  set(list: T[]) {
    this.loaded = true;
    this.rows.value = list.map(this.row);
    this.draw();
  }
  // A new entry; orig = false: not loaded (nothing to keep, e.g. a peer's pre-shared key).
  add(x: T, orig = true) {
    this.rows.value = [...this.rows.value, { id: ++nextId, orig: orig ? structuredClone(x) : null, f: this.form(x) }];
    this.draw();
  }
  remove(id: number) {
    this.rows.value = this.rows.value.filter((r) => r.id !== id);
    this.draw();
    edited();
  }
  move(id: number, d: number) {
    const rs = [...this.rows.value], i = rs.findIndex((r) => r.id === id), j = i + d;
    if (i < 0 || j < 0 || j >= rs.length) return;
    [rs[i], rs[j]] = [rs[j], rs[i]];
    this.rows.value = rs;
    this.draw();
    edited();
  }
  update(id: number, k: string, v: any) {
    this.rows.value = this.rows.value.map((r) => r.id === id ? { ...r, f: { ...r.f, [k]: v } } : r);
    this.draw();
  }
  values(): T[] {
    return this.rows.value.map((r) => this.out(r.f, structuredClone(r.orig ?? ({} as T))));
  }
}

// Draws `view` into the element `where` names (looked up when drawn, not at load). `view` runs
// as a component, so the signals it reads (other lists, the status) redraw it later by
// themselves; a draw renders it now (`n` changes: @preact/signals skips a component whose props
// and signals did not change, and a list's own rows are read further down).
function View({ view }: { view: () => JSX.Element; n: number }) { return view(); }
let draws = 0;
export const island = (where: () => HTMLElement, view: () => JSX.Element) => () => render(<View view={view} n={++draws} />, where());

// What a row's fields need: the list, the row, and the row's path in the config.
const RowCtx = createContext<{ list: List<any>; row: Row<any>; path: string }>(null);
const useRow = () => useContext(RowCtx);

// Each row of `list` through `children`, with its path (`firewall.rule.web`, `dns.host[2]`).
export function Rows<T>({ list, path, children }: { list: List<T>; path: (r: Row<T>, i: number) => string; children: (r: Row<T>, i: number) => ComponentChildren }) {
  return <>{list.rows.value.map((r, i) => <RowCtx.Provider key={r.id} value={{ list, row: r, path: path(r, i) }}>{children(r, i)}</RowCtx.Provider>)}</>;
}
// A table of rows: the header, a <tr> per row, `empty` without rows. Rendered into the <table>.
export function EditTable<T>({ list, head, path, empty, children }: { list: List<T>; head: string[]; path: (r: Row<T>, i: number) => string; empty?: string; children: (r: Row<T>, i: number) => ComponentChildren }) {
  return <>
    <tr>{head.map((h) => <th>{h}</th>)}</tr>
    <Rows list={list} path={path}>{(r, i) => <tr>{children(r, i)}</tr>}</Rows>
    {empty && !list.rows.value.length ? <tr><td colSpan={head.length} class="muted">{empty}</td></tr> : null}
  </>;
}

// ---- A row's fields: data-key = the field, data-path = its path (the pending-changes marks and
// the router's validation messages find it by that).
// The attributes the fields use.
interface Attrs { placeholder?: string; size?: number; type?: "number" | "password"; min?: number; max?: number;
  title?: string; spellcheck?: boolean; autocomplete?: string; list?: string }
export function Text({ k, ...a }: { k: string } & Attrs) {
  const { list, row, path } = useRow();
  // `as any`: Preact types an input by its type (a union this pass-through cannot narrow).
  return <input {...(a as any)} value={row.f[k] ?? ""} data-key={k} data-path={`${path}.${k}`}
    onInput={(e) => list.update(row.id, k, (e.currentTarget as HTMLInputElement).value)} />;
}
export function Check({ k, ...a }: { k: string } & Attrs) {
  const { list, row, path } = useRow();
  return <input {...(a as any)} type="checkbox" checked={!!row.f[k]} data-key={k} data-path={`${path}.${k}`}
    onChange={(e) => list.update(row.id, k, (e.currentTarget as HTMLInputElement).checked)} />;
}
// A drop-down of `opts` ([value, text] or a value as both); a value not among them stays.
export function Choice({ k, opts }: { k: string; opts: (string | [string, string])[] }) {
  const { list, row, path } = useRow();
  const v = row.f[k] ?? "";
  const os = opts.map((o): [string, string] => typeof o === "string" ? [o, o] : o);
  if (!os.some(([x]) => x === v)) os.push([v, v]);
  return <select value={v} data-key={k} data-path={`${path}.${k}`} onChange={(e) => list.update(row.id, k, (e.currentTarget as HTMLSelectElement).value)}>
    {os.map(([x, t]) => <option value={x}>{t}</option>)}
  </select>;
}
export function Picks({ k, ...p }: { k: string } & Omit<MselProps, "value" | "onChange">) {
  const { list, row, path } = useRow();
  return <MultiSelect {...p} dataKey={k} path={`${path}.${k}`} value={row.f[k] ?? []} onChange={(v) => list.update(row.id, k, v)} />;
}
export function Remove({ text = "Remove", title, then }: { text?: string; title?: string; then?: () => void }) {
  const { list, row } = useRow();
  return <button type="button" class="plain" title={title} onClick={() => { list.remove(row.id); then?.(); }}>{text}</button>;
}
export function Move({ d }: { d: -1 | 1 }) {
  const { list, row } = useRow();
  return <button type="button" class="plain" title={d < 0 ? "Move up" : "Move down"} onClick={() => list.move(row.id, d)}>{d < 0 ? "↑" : "↓"}</button>;
}
// A choice of a few values as buttons (accept / reject / drop).
export function Seg({ k, opts }: { k: string; opts: string[] }) {
  const { list, row, path } = useRow();
  return <span class="seg" role="group" data-x data-path={`${path}.${k}`}>
    {opts.map((o) => <button type="button" class={"v-" + o} aria-pressed={row.f[k] === o} onClick={() => { list.update(row.id, k, o); edited(); }}>{o}</button>)}
  </span>;
}

// ---- Rows that open: each entry a summary row (plain text, a switch, the arrows); a click
// opens its form in a row right under it. The fields stay in the list's rows, so a closed
// form loses nothing. Dots: unsaved changes (amber), a setting the router refused (red).
export const openRows = signal<Set<number>>(new Set());
export const changedPaths = signal<string[]>([]);
export const issuePaths = signal<string[]>([]);
const under = (paths: string[], p: string) => paths.some((x) => x === p || x.startsWith(p + ".") || x.startsWith(p + "["));
export const setOpen = (id: number, on: boolean) => {
  const s = new Set(openRows.value);
  if (on) s.add(id); else s.delete(id);
  openRows.value = s;
};
// The rows of `list` whose path has a refused setting open (the router's messages).
export function openWith<T>(list: List<T>, path: (r: Row<T>) => string, paths: string[]) {
  const bad = list.rows.value.filter((r) => under(paths, path(r)));
  if (bad.length) { openRows.value = new Set([...openRows.value, ...bad.map((r) => r.id)]); list.draw(); }
}
// num: the headings of number columns (right-aligned, like their td.num cells).
export function OpenTable<T>({ list, head, path, summary, form, empty, num = [] }: {
  list: List<T>; head: string[]; path: (r: Row<T>) => string; empty?: ComponentChildren; num?: string[];
  summary: (r: Row<T>) => ComponentChildren; form: (r: Row<T>) => ComponentChildren;
}) {
  const open = openRows.value;
  return <>
    <tr>{head.map((h) => <th class={num.includes(h) ? "num" : undefined}>{h}</th>)}<th></th><th></th></tr>
    {list.rows.value.map((r) => {
      const p = path(r), on = open.has(r.id);
      const bad = under(issuePaths.value, p), pend = !r.orig || under(changedPaths.value, p);
      // A click on the row opens or closes it; not one on its switch or arrows.
      const click = (e: MouseEvent) => {
        if ((e.target as Element).closest("input, button, select, a, label")) return;
        setOpen(r.id, !on); list.draw();
      };
      return <RowCtx.Provider key={r.id} value={{ list, row: r, path: p }}>
        <tr class={"orow" + (on ? " open" : "") + (r.f.enabled === false ? " off" : "")} onClick={click} data-id={r.id}>
          {summary(r)}
          <td class="mkc">{bad ? <i class="mk bad" title="The router refused a setting here" aria-label="has an error"></i>
            : pend ? <i class="mk" title="Unsaved changes" aria-label="unsaved changes"></i> : null}</td>
          <td class="chevc"><Chevron open={on} label={rowLabel(r)} onClick={() => { setOpen(r.id, !on); list.draw(); }} /></td>
        </tr>
        {on ? <tr class="oedit"><td colSpan={head.length + 2}>
          {form(r)}
        </td></tr> : null}
      </RowCtx.Provider>;
    })}
    {empty && !list.rows.value.length ? <tr><td colSpan={head.length + 2} class="muted">{empty}</td></tr> : null}
  </>;
}
// What a row's chevron says to a screen reader: the entry's name (or address), and the action.
const rowLabel = (r: Row<any>) => String(r.f.name ?? r.f.ssid ?? r.f.url ?? r.f.dst ?? "").trim() || "new entry";
// The end of a row that opens: a chevron, down while closed, up while open. A real button (the
// row's click is for the mouse; Tab and screen readers reach this one), aria-expanded.
export function Chevron({ open, label, onClick }: { open: boolean; label: string; onClick: () => void }) {
  return <button type="button" class="chev" aria-expanded={open} aria-label={`${label}: ${open ? "close" : "open to edit"}`}
    title={open ? "Close" : "Open to edit"} onClick={(e) => { e.stopPropagation(); onClick(); }}>
    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6" /></svg>
  </button>;
}
// A row just added: its form open, field `k` focused (`table`: the id of the list's <table>).
export function openLast<T>(list: List<T>, table: string, k: string) {
  setOpen(list.rows.value.at(-1).id, true);
  list.draw();
  (document.getElementById(table)?.querySelector(`tr.oedit:last-child [data-key="${k}"]`) as HTMLInputElement)?.focus();
}
// A list's items as short text in a summary row ("none" for an empty list).
export const listText = (xs: string[], none: ComponentChildren = <span class="muted">none</span>) =>
  xs.length ? xs.join(", ") : none;
// A switch for an on / off field in a summary row.
export const Switch = ({ k, title }: { k: string; title?: string }) => <label class="check sw" title={title}><Check k={k} /></label>;
// The form's foot: Remove (with `then`) and Close.
export function FormFoot({ what, then, children }: { what: string; then?: () => void; children?: ComponentChildren }) {
  const { list, row } = useRow();
  return <div class="row ofoot">{children}<span class="grow"></span>
    <button type="button" class="plain dangertext" onClick={() => { setOpen(row.id, false); list.remove(row.id); then?.(); }}>Remove {what}</button>
    <button type="button" class="plain" onClick={() => { setOpen(row.id, false); list.draw(); }}>Close</button>
  </div>;
}

// The words of a comma-separated field.
export const words = (s: string) => String(s ?? "").split(",").map((x) => x.trim()).filter((x) => x);
