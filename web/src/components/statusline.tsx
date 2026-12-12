// Status rows (the key–value tables of the Status cards) and message lines, rendered by Preact:
// values are elements and text, never HTML strings.
import { signal } from "@preact/signals";
import type { Signal } from "@preact/signals";
import { render } from "preact";
import type { ComponentChildren } from "preact";

// Rendered into a <table class="kv">: a row per [label, value].
export function Kv({ rows }: { rows: [string, ComponentChildren][] }) {
  return <>{rows.map(([k, v]) => <tr><th>{k}</th><td>{v}</td></tr>)}</>;
}

// A message line: text (or elements), red when it reports an error.
export interface Line { text: ComponentChildren; err?: boolean }
export function StatusLine({ line, cls = "msg" }: { line: Signal<Line | null>; cls?: string }) {
  const l = line.value;
  return <p class={cls + (l?.err ? " err" : "")}>{l?.text}</p>;
}
// say(text, err?) for the line drawn into the element `where` names (drawn on first use; it
// follows its signal after that). say(null) empties it.
export function statusLine(where: () => HTMLElement, cls = "msg") {
  const line = signal<Line | null>(null);
  let drawn = false;
  return (text: ComponentChildren, err = false) => {
    line.value = text == null || text === "" ? null : { text, err };
    if (!drawn) { drawn = true; render(<StatusLine line={line} cls={cls} />, where()); }
  };
}
