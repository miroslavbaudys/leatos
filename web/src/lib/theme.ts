// Light or dark: the system's choice until the top bar's button picks one, kept in
// localStorage ("theme"); html[data-theme] switches the colours in style.css.
import { $, store } from "./util";

const dark = () => document.documentElement.dataset.theme === "dark"
  || (!document.documentElement.dataset.theme && matchMedia("(prefers-color-scheme: dark)").matches);

export function initTheme() {
  const t = store.get("theme");
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  $("themebtn").onclick = () => {
    const next = dark() ? "light" : "dark";
    // Back to following the system when the choice matches it.
    const sys = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    if (next === sys) { delete document.documentElement.dataset.theme; store.set("theme", null); }
    else { document.documentElement.dataset.theme = next; store.set("theme", next); }
  };
}
