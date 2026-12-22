// Smaller status polls (docs/web-ui.md §5 A): after the first answer the page asks
// /api/status only for the history samples it lacks (?since=, ?rate_since=) and leaves the
// lease list out unless a page shows it (?leases=0). mergeStatus puts an answer together
// with the previous status, so the pages see a whole status as before.
//
// A whole status (the first answer, or a merged one) has cpu.since and the WAN's rate_since
// null. One that could not be merged keeps the answer's, so the next poll asks for the whole
// histories again.
import type { Status } from "../types/status";

/** Samples kept per history: the kernel's (cpuload::HISTORY, 5 min at 1 s). */
export const KEEP = 300;

/** The query for the poll after `prev` (null: the first, everything). */
export function statusQuery(prev: Status | null, leases: boolean): string {
  const q: string[] = [];
  if (prev?.cpu && prev.cpu.since == null) q.push(`since=${prev.cpu.seq}`);
  const wan = prev?.interfaces?.[0];
  if (wan?.rate_seq != null && wan.rate_since == null) q.push(`rate_since=${wan.rate_seq}`);
  if (!leases) q.push("leases=0");
  return q.length ? "?" + q.join("&") : "";
}

/**
 * `old` (whole, its newest sample numbered `seq`) followed by `add` (the samples after
 * number `since`), the last KEEP; null if they do not meet (`since` after `seq`, or before
 * what `old` holds).
 */
export function join<T>(old: T[], seq: number, since: number, add: T[]): T[] | null {
  const overlap = seq - since;
  if (overlap < 0 || overlap > old.length) return null;
  const all = old.slice(0, old.length - overlap).concat(add);
  return all.length > KEEP ? all.slice(all.length - KEEP) : all;
}

/**
 * `next` (an answer to statusQuery(prev, …)) with the history samples and leases it left out
 * taken from `prev`. A router that restarted meanwhile (uptime went back) may have answered a
 * `since` from before the restart with samples of the new boot: then nothing of `prev` is
 * kept. Returns a new object; neither argument is changed.
 */
export function mergeStatus(prev: Status | null, next: Status): Status {
  const fresh = !prev || next.uptime_s < prev.uptime_s;
  const out: Status = { ...next };
  if (next.dhcp_leases == null) out.dhcp_leases = fresh ? [] : prev.dhcp_leases ?? [];
  if (fresh) return out;
  const [pc, nc] = [prev.cpu, next.cpu];
  if (pc && nc && nc.since != null && pc.since == null && pc.cores.length === nc.cores.length) {
    const j = <T>(a: T[], b: T[]) => join(a, pc.seq, nc.since, b);
    const cores = nc.cores.map((c, i) => j(pc.cores[i], c));
    const temp = next.temp && prev.temp ? j(prev.temp.history_mc, next.temp.history_mc) : [];
    const mem = next.memory && prev.memory ? j(prev.memory.history_used_kib, next.memory.history_used_kib) : [];
    // Just turned on: nothing before it.
    const connection = next.connection ? j(prev.connection?.history_us ?? [], next.connection.history_us) : [];
    if (cores.every((c) => c) && temp && mem && connection) {
      out.cpu = { ...nc, since: null, cores };
      if (next.temp && prev.temp) out.temp = { ...next.temp, history_mc: temp };
      if (next.memory && prev.memory) out.memory = { ...next.memory, history_used_kib: mem };
      if (next.connection) out.connection = { ...next.connection, history_us: connection };
    }
  }
  const [pw, nw] = [prev.interfaces?.[0], next.interfaces?.[0]];
  if (pw && nw && pw.name === nw.name && nw.rate_since != null && pw.rate_since == null && pw.rate_seq != null) {
    const r = join(pw.rate_history_kbit ?? [], pw.rate_seq, nw.rate_since, nw.rate_history_kbit ?? []);
    if (r) out.interfaces = [{ ...nw, rate_since: null, rate_history_kbit: r }, ...next.interfaces.slice(1)];
  }
  return out;
}

/**
 * A patch from the event stream (`GET /api/events`, docs/web-ui.md §6 step 7;
 * proto_http::json_patch) applied to the status the line before described: an object patches
 * an object member by member and an array item by item (its names are indexes); anything else
 * (an array, null, a number, a string) replaces. Gives the status this line describes, which
 * mergeStatus then merges like a poll's answer. Neither argument is changed.
 */
export function applyPatch<T>(doc: T, patch: unknown): T {
  const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
  if (!isObj(patch)) return patch as T;
  if (Array.isArray(doc)) {
    const out = [...doc];
    for (const [k, v] of Object.entries(patch)) out[+k] = applyPatch(out[+k], v);
    return out as T;
  }
  if (!isObj(doc)) return patch as T;
  const out: Record<string, unknown> = { ...doc };
  for (const [k, v] of Object.entries(patch)) out[k] = applyPatch(out[k], v);
  return out as T;
}
