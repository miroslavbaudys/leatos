// A firewall action as a badge (zones, the zone matrix, rules): one look for each action.
import type { Action as ActionName } from "../types/config";
export function Action({ a }: { a: ActionName }) {
  return <span class={"act " + a}>{a}</span>;
}
