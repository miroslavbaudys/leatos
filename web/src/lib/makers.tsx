// Who made a device, from the first half of its MAC address: something to show for one that tells
// no name. A guess (often the maker of its Wi-Fi chip), so never saved and never a DNS name.
// The table (kernel/src/net/makers.txt, scripts/makers-table.py) is asked for once, when needed.
import { signal } from "@preact/signals";
import { api } from "../api";

const table = signal<Map<string, string>>(null);
const RETRY_MS = 60_000;
let askedMs = 0;
export function parse(text: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const line of text.split("\n")) {
    const [name, ...lists] = line.split("\t");
    lists.forEach((l, i) => {
      let n = 0;
      if (l) for (const d of l.split(" ")) m.set((n += parseInt(d, 16)).toString(16).padStart([6, 7, 9][i], "0"), name);
    });
  }
  return m;
}
async function load() {
  askedMs = Date.now();
  try {
    const { r, j } = await api("GET", "/api/makers", { raw: true });
    if (r.ok) table.value = parse(j);
  } catch { /* names only, then; asked again later */ }
}
/** Made up by the device itself, as phones do for each network, so without a maker. */
export const madeUp = (mac: string) => (parseInt(mac.slice(0, 2), 16) & 2) !== 0;
export function maker(mac: string): string | undefined {
  if (madeUp(mac)) return undefined;
  if (!table.value && Date.now() - askedMs >= RETRY_MS) load();
  const hex = mac.toLowerCase().replaceAll(":", "");
  for (const n of [9, 7, 6]) { const name = table.value?.get(hex.slice(0, n)); if (name) return name; }
}
/** What to call one without a name; its end tells two of a kind apart. */
export function guess(mac: string): string | undefined {
  const of = madeUp(mac) ? "private address" : maker(mac);
  return of && `${of} · ${mac.slice(-5)}`;
}
/** In place of a name. */
export function Unnamed({ mac, none = "no name" }: { mac: string; none?: string }) {
  const text = guess(mac);
  return <span class="muted" title={!text ? "It tells no name." : madeUp(mac) ? "It tells no name, and made up its address: nobody knows its maker." : "It tells no name. This is who made it, or its network chip, by its address."}>{text ?? none}</span>;
}
