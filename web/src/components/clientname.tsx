// What a device is called, the same on every page. Who chose the name decides:
// 1. the user: on the UniFi page, else in a reservation;
// 2. a UniFi device of this router (or one that waits): what it told the router;
// 3. any other device: its DHCP hostname, else what its access point heard;
// 4. nobody: who made it (lib/makers), in grey; else its address.
import { signal } from "@preact/signals";
import { api } from "../api";
import { cfgOrig } from "../config";
import { guess, madeUp } from "../lib/makers";
import type { Status } from "../types/status";

export const leaseOf = (st: Status, mac: string) => st?.dhcp_leases?.find((l) => l.mac === mac);
export const reservation = (mac: string) => (cfgOrig?.network ?? []).flatMap((n) => n.dhcp?.static ?? []).find((s) => s.mac?.toLowerCase() === mac);
/** One of ours, which has a page. */
export const managed = (st: Status, mac: string) => st?.unifi?.devices?.find((d) => d.mac === mac);
export const devicePage = (mac: string) => `#/unifi/device/${mac}`;
/** The Wi-Fi clients the router remembers, gone ones too: GET /api/unifi/clients. */
export const onWifi = signal<ReadonlySet<string>>(new Set());
export const remembered = (list: { mac: string }[]) => { onWifi.value = new Set(list.map((c) => c.mac)); };
let askedMs = 0;
/** For a page that links them, at each status: asks once a minute. */
export async function askWifi(st: Status) {
  if (!st?.unifi || Date.now() - askedMs < 60_000) return;
  askedMs = Date.now();
  try { const { r, j } = await api("GET", "/api/unifi/clients"); if (r.ok) remembered(j.clients); } catch { /* those connected now are known from the status */ }
}
/** Its page: a UniFi device's settings, a Wi-Fi client's history; others have none. */
export function pageLink(st: Status, mac: string): string | undefined {
  if (managed(st, mac)) return devicePage(mac);
  const now = (st?.unifi?.devices ?? []).some((d) => (d.wifis ?? []).some((w) => !w.mesh && w.clients.some((c) => c.mac === mac)));
  return now || onWifi.value.has(mac) ? `#/unifi/client/${mac}` : undefined;
}
const given = (mac: string) => cfgOrig?.unifi?.device?.find((d) => d.mac?.toLowerCase() === mac)?.name;
/** Its real name, if it has any; `told`: what the caller heard it called; `own`: the name the user
 *  gave it on the UniFi page (there the one being typed, elsewhere the saved one). */
export function nameOf(st: Status, mac: string, told?: string | null, own = given(mac)): string | undefined {
  const heard = () => (st?.unifi?.devices ?? []).flatMap((d) => d.wifis ?? []).flatMap((w) => w.clients).find((c) => c.mac === mac)?.hostname;
  const u = managed(st, mac) ?? st?.unifi?.waiting?.find((d) => d.mac === mac), lease = leaseOf(st, mac)?.hostname;
  return own?.trim() || reservation(mac)?.hostname || u?.hostname || lease || told || heard() || u?.model || undefined;
}
/** As text, for a search or a label: a guess too. */
export const nameText = (st: Status, mac: string, told?: string | null) => nameOf(st, mac, told) || guess(mac);

interface Props { st: Status; mac: string; told?: string | null; /** For one of which nothing is known. */ none?: string; /** It leads to its page, if it has one. */ link?: boolean }
export function ClientName({ st, mac, told, none = "no name", link }: Props) {
  const name = nameOf(st, mac, told), href = link ? pageLink(st, mac) : undefined;
  if (name) {
    // DNS and the logs know it by its hostname.
    const host = leaseOf(st, mac)?.hostname || told, title = host && host.toLowerCase() !== name.toLowerCase() ? `Hostname: ${host}` : undefined;
    return href ? <a href={href} title={title}>{name}</a> : title ? <span title={title}>{name}</span> : <>{name}</>;
  }
  const text = guess(mac);
  const grey = <span class="muted" title={!text ? "It tells no name." : madeUp(mac) ? "It tells no name, and made up its address: nobody knows its maker." : "It tells no name. This is who made it, or its network chip, by its address."}>{text ?? none}</span>;
  return href ? <a href={href}>{grey}</a> : grey;
}
