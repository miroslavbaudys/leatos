// A router for the page under test: answers fetch() from a table, notes what was asked, and
// adds what linkedom lacks (dialogs, location.reload). Import after ./dom.mjs and before the
// page's modules.

export interface Asked { method: string; path: string; headers: Record<string, string>; body: any }
type Answer = { status?: number; headers?: Record<string, string>; json?: unknown; text?: string; body?: ReadableStream } | Promise<any>;
type Handler = (a: Asked) => Answer;

export const asked: Asked[] = [];
export const last = (path: string) => asked.filter((a) => a.path.split("?")[0] === path).at(-1);
export const count = (path: string) => asked.filter((a) => a.path.split("?")[0] === path).length;
const routes = new Map<string, Handler>();
/** `on("GET /api/status", () => ({ json: {} }))`; without a query. */
export const on = (what: string, h: Handler) => { routes.set(what, h); };

const g = globalThis as any;
g.fetch = async (path: string, o: any = {}) => {
  const a: Asked = { method: o.method ?? "GET", path, headers: o.headers ?? {}, body: o.body };
  asked.push(a);
  const h = routes.get(`${a.method} ${path.split("?")[0]}`);
  if (!h) throw new TypeError(`no answer for ${a.method} ${path}`);
  // A request without an answer ends when it is aborted.
  const cut = o.signal && new Promise<never>((_, no) => o.signal.addEventListener("abort", () => no(new Error("aborted"))));
  const r = await (cut ? Promise.race([h(a), cut]) : h(a)), status = r.status ?? 200;
  // An aborted stream breaks off, as in a browser.
  const body = r.body && o.signal ? r.body.pipeThrough(new TransformStream(), { signal: o.signal }) : r.body;
  const text = r.text ?? JSON.stringify(r.json ?? {});
  return { ok: status >= 200 && status < 300, status, headers: new Headers(r.headers ?? {}), body, text: async () => text, json: async () => JSON.parse(text) };
};

// A listener of api.ts that fails: the test fails, unless it takes this over.
g.reportError = (e: unknown) => { throw e; };
export const page = { reloads: 0 };
g.location = { hash: "", reload: () => { page.reloads++; } };
const proto = g.HTMLElement.prototype;
Object.defineProperty(proto, "open", {
  configurable: true,
  get() { return this.hasAttribute("open"); }, set(v) { this.toggleAttribute("open", !!v); },
});
proto.showModal = function () { this.open = true; };
proto.close = function () { this.open = false; };

/** Lets every answer that is ready through (promises only: also with mocked timers). */
export const settle = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
export const byId = (id: string): any => document.getElementById(id);
export const event = (e: Element, name: string) => e.dispatchEvent(new Event(name, { bubbles: true }));
/** Types into a field of the forms, found by its config path. */
export const enter = (path: string, v: string | boolean) => {
  const e = document.querySelector(`form.cfg [data-path="${path}"]`) as any;
  if (typeof v === "boolean") { e.checked = v; event(e, "change"); } else { e.value = v; event(e, "input"); }
};
export const login = async (pass: string) => {
  byId("loginpass").value = pass;
  await byId("loginform").onsubmit({ preventDefault() {} });
  await settle();
};

/** A clock the test turns: setTimeout / setInterval run only in `tick`. (Not node:test's
 * mock.timers: Node 18 before 18.19 lacks it.) */
export function fakeClock() {
  const real = { setTimeout: g.setTimeout, setInterval: g.setInterval, clearTimeout: g.clearTimeout, clearInterval: g.clearInterval };
  let now = 0, id = 0;
  const due = new Map<number, { at: number; every: number; fn: () => void }>();
  g.setTimeout = (fn: () => void, ms = 0) => { due.set(++id, { at: now + ms, every: 0, fn }); return id; };
  g.setInterval = (fn: () => void, ms: number) => { due.set(++id, { at: now + ms, every: ms, fn }); return id; };
  g.clearTimeout = g.clearInterval = (i: number) => { due.delete(i); };
  return {
    async tick(ms: number) {
      const end = now + ms;
      for (;;) {
        const next = [...due].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
        if (!next) break;
        const [i, t] = next;
        now = t.at;
        if (t.every) t.at += t.every; else due.delete(i);
        t.fn();
        await settle();
      }
      now = end;
    },
    restore() { Object.assign(g, real); },
  };
}
