// What is wrong with the UniFi devices (docs/unifi-devices.md §25): on the Overview only while there is
// something, on the UniFi page all that is kept.
import { when } from "../components/signalchart";
import { about } from "./unifichannels";
import type { UnifiProblem } from "../types/status";

const rate = (mbit: number) => mbit >= 1000 ? `${mbit / 1000} Gbit/s` : `${mbit} Mbit/s`;
/** What it is, and what usually is the reason. */
export function problemText(p: UnifiProblem): [string, string] {
  switch (p.what) {
    case "offline": return ["Does not report", "No power, no cable, or it cannot reach this router."];
    case "restarted": return ["Restarted by itself", `It ran for ${about(p.a)} before. Usually its power was gone for a moment.`];
    case "hot": return ["Too hot", "Give it more air, or a cooler place."];
    case "config": return ["Its settings are not in place", "Its page says why."];
    case "by radio": return ["Its cable does not work", "It uses the mesh instead, which is slower. Look at the cable and the port it is plugged into."];
    case "errors": return [`${p.a} damaged packets in an hour`, "Usually the cable or a plug."];
    case "drops": return [`Link lost ${p.a} times in an hour`, "The cable, a plug, or the device there restarts or sleeps."];
    case "slow": return [`Only ${rate(p.a)}, ${rate(p.b)} before`, "Usually one bad wire in the cable, or a plug."];
    case "blocked": return ["Port blocked by the spanning tree", "There is a second way to the same place (a loop). Right for a spare cable; otherwise unplug one of the two."];
    default: return [p.what, ""]; // a newer router
  }
}
/** Now, or over for less than a day. */
export const recent = (list: UnifiProblem[]) => list.filter((p) => p.to_s === null || p.to_s < 86400);

export function Problems({ list, name, port }: { list: UnifiProblem[]; name: (mac: string) => string; port: (mac: string, port: number) => string }) {
  return <div class="tw"><table class="etab uproblems">
    <tr>{["Device", "Problem", "Since", "Lasted"].map((h) => <th>{h}</th>)}</tr>
    {list.map((p) => {
      const [text, why] = problemText(p), now = p.to_s === null;
      return <tr><td><a href={`#/unifi/device/${p.device}`}>{name(p.device)}</a>{p.port > 0 && <small>{port(p.device, p.port)}</small>}</td>
        <td><span class={now ? "pill bad" : "pill"}>{now ? "Now" : "Over"}</span> {text}<small>{why}</small></td>
        <td class="nowrap">{when(p.from_s)}</td><td class="nowrap">{p.what === "restarted" ? "–" : about(Math.max(0, p.from_s - (p.to_s ?? 0)))}</td></tr>;
    })}
  </table></div>;
}
