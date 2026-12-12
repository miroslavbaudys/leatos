// ask(): a yes / no question in the page's own dialog.
import { $ } from "../lib/util.js";

// ================= Dialogs =================
export function ask(title, text, ok = "OK", danger = false) {
  return new Promise((resolve) => {
    $("asktitle").textContent = title; $("asktext").textContent = text;
    $("askok").textContent = ok; $("askok").className = danger ? "danger" : "";
    const d = $("askdlg");
    const done = (v) => { d.close(); $("askok").onclick = $("askcancel").onclick = null; resolve(v); };
    $("askok").onclick = () => done(true); $("askcancel").onclick = () => done(false);
    d.oncancel = () => done(false);
    d.showModal();
  });
}
