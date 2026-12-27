// What a device is called, the same on every page: the name it told (DHCP, else its reservation,
// else its access point), else, for a UniFi device, what it told the router, else who made it
// (lib/makers), else its address.
import { cfgOrig } from "../config";
import { guess, madeUp } from "../lib/makers";
import type { Status } from "../types/status";

export const leaseOf = (st: Status, mac: string) => st?.dhcp_leases?.find((l) => l.mac === mac);
export const reservation = (mac: string) => (cfgOrig?.network ?? []).flatMap((n) => n.dhcp?.static ?? []).find((s) => s.mac?.toLowerCase() === mac);
/** One of ours, which has a page. */
export const managed = (st: Status, mac: string) => st?.unifi?.devices?.find((d) => d.mac === mac);
export const devicePage = (mac: string) => `#/unifi/device/${mac}`;
/** Its real name, if it has any; `told`: what the caller heard it called. */
export function nameOf(st: Status, mac: string, told?: string | null): string | undefined {
  const heard = () => (st?.unifi?.devices ?? []).flatMap((d) => d.wifis ?? []).flatMap((w) => w.clients).find((c) => c.mac === mac)?.hostname;
  const u = managed(st, mac) ?? st?.unifi?.waiting?.find((d) => d.mac === mac);
  return leaseOf(st, mac)?.hostname || reservation(mac)?.hostname || told || heard() || u?.hostname || u?.model || undefined;
}
/** As text, for a search or a label: a guess too. */
export const nameText = (st: Status, mac: string, told?: string | null) => nameOf(st, mac, told) || guess(mac);

interface Props { st: Status; mac: string; told?: string | null; /** For one of which nothing is known. */ none?: string; /** One of ours leads to its page. */ link?: boolean }
export function ClientName({ st, mac, told, none = "no name", link }: Props) {
  const name = nameOf(st, mac, told);
  if (name) return link && managed(st, mac) ? <a href={devicePage(mac)}>{name}</a> : <>{name}</>;
  const text = guess(mac);
  return <span class="muted" title={!text ? "It tells no name." : madeUp(mac) ? "It tells no name, and made up its address: nobody knows its maker." : "It tells no name. This is who made it, or its network chip, by its address."}>{text ?? none}</span>;
}
