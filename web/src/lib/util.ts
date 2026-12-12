// Small helpers every module uses: $ (by id), escaping, number and size formats,
// localStorage that never throws, el() (DOM builder).
// By id; `any` for now: the page reads .value, .rows, .checked, … from many kinds of elements
// (typed element lookups are a later step, docs/web-ui.md §6).
export const $ = (id: string): any => document.getElementById(id);
export const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
export const n = (x) => Number(x).toLocaleString();
export const rows = (pairs) => pairs.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`).join("");
export const dur = (s) => { const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return (d ? d + "d " : "") + h + "h " + m + "m " + (s % 60) + "s"; };
export const bits = (bps) => bps >= 1e9 ? (bps / 1e9).toFixed(2) + " Gbit/s" : bps >= 1e6 ? (bps / 1e6).toFixed(1) + " Mbit/s" : bps >= 1e3 ? (bps / 1e3).toFixed(0) + " kbit/s" : Math.round(bps) + " bit/s";
export const bytes = (b) => b >= 1 << 30 ? (b / (1 << 30)).toFixed(2) + " GiB" : b >= 1 << 20 ? (b / (1 << 20)).toFixed(1) + " MiB" : b >= 1024 ? (b / 1024).toFixed(0) + " KiB" : b + " B";
export const store = { get(k) { try { return localStorage.getItem(k); } catch { return null; } },
                set(k, v) { try { v === null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch {} } };

export const el = (tag: string, { dataset, style, ...props }: { dataset?: Record<string, string>; style?: string; [prop: string]: any } = {}, kids = []): any => {
  const e = Object.assign(document.createElement(tag), props);
  if (dataset) Object.assign(e.dataset, dataset);
  if (style) e.style.cssText = style;
  e.append(...kids);
  return e;
};
