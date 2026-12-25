// A DOM for the page's modules under node --test: linkedom with the page's own markup
// (src/index.html), set up as browser globals before any module of the page loads (import this
// first). No layout: sizes and positions are 0.
import { parseHTML } from "linkedom";
import { readFileSync } from "node:fs";

// Tests run bundled from web/.test-build/: the sources are one level up.
const html = readFileSync(new URL("../src/index.html", import.meta.url), "utf8");
const win = parseHTML(html);
const g = globalThis;
for (const k of ["window", "document", "Node", "Element", "HTMLElement", "HTMLInputElement",
  "HTMLSelectElement", "Event", "CustomEvent", "KeyboardEvent", "DocumentFragment"]) {
  if (win[k] !== undefined) g[k] = win[k];
}
g.addEventListener = win.addEventListener.bind(win);
g.location ??= { hash: "" };
g.scrollTo ??= () => {};
g.innerWidth = 1280;
g.innerHeight = 800;
g.history = { scrollRestoration: "auto", replaceState() {} };
const mem = new Map();
g.localStorage = {
  getItem: (k) => (mem.has(k) ? mem.get(k) : null),
  setItem: (k, v) => mem.set(k, String(v)),
  removeItem: (k) => mem.delete(k),
};
const proto = win.HTMLElement.prototype;
if (!proto.getBoundingClientRect) {
  proto.getBoundingClientRect = () => ({ x: 0, y: 0, top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 });
}
if (!proto.focus) proto.focus = () => {};
// table.rows (the page reads its list editors' rows): the table's own rows, through
// thead / tbody / tfoot, in order. linkedom gives a table the plain HTMLElement class.
if (!("rows" in proto)) {
  Object.defineProperty(proto, "rows", {
    get() {
      if (this.tagName !== "TABLE") return undefined;
      const out = [];
      for (const c of this.children) {
        if (c.tagName === "TR") out.push(c);
        else if (["THEAD", "TBODY", "TFOOT"].includes(c.tagName)) out.push(...[...c.children].filter((r) => r.tagName === "TR"));
      }
      return out;
    },
  });
}
// select.value as in a browser (linkedom's is read-only): the selected option's value, else
// the first option's; setting it selects the option with that value, or none.
const sel = win.HTMLSelectElement.prototype;
const opts = (s) => [...s.querySelectorAll("option")];
const optValue = (o) => (o.hasAttribute("value") ? o.getAttribute("value") : o.textContent);
// option.value = "" stays an empty value (linkedom drops the attribute: the text would count).
Object.defineProperty(Object.getPrototypeOf(win.document.createElement("option")), "value", {
  configurable: true,
  get() { return optValue(this); },
  set(v) { this.setAttribute("value", String(v)); },
});
Object.defineProperty(sel, "value", {
  configurable: true,
  get() {
    const all = opts(this);
    const on = all.find((o) => o.hasAttribute("selected")) ?? all[0];
    return on ? optValue(on) : "";
  },
  set(v) {
    for (const o of opts(this)) o.toggleAttribute("selected", optValue(o) === String(v));
  },
});
// input.checked mirrored by the attribute, so `:checked` selectors match what is ticked (a
// browser keeps them apart; the page only reads the property and the selector).
Object.defineProperty(win.HTMLInputElement.prototype, "checked", {
  configurable: true,
  get() { return this.hasAttribute("checked"); },
  set(v) { this.toggleAttribute("checked", !!v); },
});
// input.defaultValue (linkedom has none): the value until something else is put in, as in a
// browser.
const defaults = new WeakMap();
Object.defineProperty(win.HTMLInputElement.prototype, "defaultValue", {
  configurable: true,
  get() { return defaults.get(this) ?? ""; },
  set(v) {
    const untouched = this.value === (defaults.get(this) ?? "");
    defaults.set(this, String(v ?? ""));
    if (untouched) this.value = String(v ?? "");
  },
});
