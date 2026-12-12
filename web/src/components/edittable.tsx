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
  set(list: T[]) {
    this.loaded = true;
    this.rows.value = list.map((x) => ({ id: ++nextId, orig: structuredClone(x), f: this.form(x) }));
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
// The words of a comma-separated field.
export const words = (s: string) => String(s ?? "").split(",").map((x) => x.trim()).filter((x) => x);
