#!/usr/bin/env bash
# Soak test (M9): watch a running leatos for days and judge whether it
# leaks, resets or stops doing its periodic work. The load must come from
# real use (the apu4 as the home router) or from something else driving the
# lab router; the soak itself only adds a few small probes per sample.
#
# Every --interval seconds it reads /api/status into lab/cache/soak-LABEL.csv
# (gitignored): uptime, heap, packet pool, connections, forwarded/dropped
# packets, the longest conntrack pass, CPU temperature, neighbor counters,
# the DNS cache, and since 2026-12-05 the blocklists (names, bytes, fetches,
# failures, time since the last good fetch), DNS SERVFAILs / timeouts, DoT
# connects / failures, the data partition's log ring, disk health (bytes
# written, media + link errors, age of the last poll), NTP, PPPoE sessions,
# the IPv6 prefix, WireGuard handshakes, the ingress stage's drops and
# failsafe releases, NIC receive misses. It also probes the router (unless
# --no-probes): a DNS name nobody asked before (the upstream path), a cached
# one, a blocked one (--block-probe NAME: a random label under NAME must get
# 0.0.0.0), an NTP query and GET /api/info, each timed (3 s limit).
#
# At the end (or on Ctrl-C, or with --report on an existing CSV) it checks:
#   reboot   uptime never went backwards (panic, watchdog or power loss)
#   heap     the *lowest* heap use in the last window is not above the lowest
#            in the first window (after warm-up) by more than 5 % + 256 KiB.
#            Heap use follows the connection count, so the quiet-time minimum
#            is what a leak raises. The DNS cache only grows (serve-stale, up
#            to 4096 entries) and the blocklist set changes size with every
#            refresh, so the check uses heap_used - dns_cached x
#            --dns-entry-bytes (900; the apu4 measured ~940) - block_bytes.
#            The report prints the per-entry cost fitted to the run.
#   pool     the *highest* free packet count in the last window is not below
#            the first window's by more than 1 %.
#   probes   no probe failed --probe-fails (10) samples in a row.
#   blocklist  no list went longer than --block-max-hours (26) without a good
#            fetch (refresh 24 h plus the retries at 5, 15, 60 min).
#   log      the data partition's log ring got a batch at least every
#            --log-max-min (60) minutes (one every 5 min while running).
#   disk     no new media or link errors; disk health polled at least every
#            2 h (every 30 min while running).
#   ntp      synchronised (a stratum) except for at most 60 min in a row.
#   ipv6     the delegated prefix bound except for at most 60 min in a row.
# (ntp, ipv6 and log skip each boot's first hour; a column the router does
# not report is skipped.) The run is INVALID (not passed) unless it covered
# at least 90 % of --hours with samples, forwarded at least --min-forwarded
# packets and left room for both windows after the warm-up. A judgement of
# part of a run: --report CSV --hours H. With a host, the end also saves the
# router's log from the data partition next to the CSV and counts the lines
# that look like trouble (info only).
#
# Usage:
#   scripts/soak-test.sh [--host H] [--hours 72] [--interval 60] [--label NAME]
#                        [--warmup-hours 1] [--window-hours 6] [--min-forwarded N]
#                        [--dns-entry-bytes 900] [--block-probe NAME] [--no-probes]
#                        [--probe-fails 10] [--block-max-hours 26] [--log-max-min 60]
#   scripts/soak-test.sh --report lab/cache/soak-NAME.csv [--hours H] ...
#   scripts/soak-test.sh --controls   (synthetic runs: each check must catch its fault)
# Defaults: host from $LEATOS_HOST, password from $LEATOS_PASS or
# target/apu4/mgmt-pass (none: the router has no password, reads are public).
# Exit: 0 pass, 1 fail, 2 usage, 3 invalid.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

HOST="${LEATOS_HOST:-}"
PASS="${LEATOS_PASS:-}"
HOURS=72
INTERVAL=60
LABEL=""
WARMUP_H=1
WINDOW_H=6
MIN_FWD=1000000
DNS_B=900
REPORT=""
BLOCK_PROBE=""
PROBES=1
PROBE_FAILS=10
BLOCK_MAX_H=26
LOG_MAX_MIN=60
CONTROLS=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="$2"; shift ;;
    --pass) PASS="$2"; shift ;;
    --hours) HOURS="$2"; shift ;;
    --interval) INTERVAL="$2"; shift ;;
    --label) LABEL="$2"; shift ;;
    --warmup-hours) WARMUP_H="$2"; shift ;;
    --window-hours) WINDOW_H="$2"; shift ;;
    --min-forwarded) MIN_FWD="$2"; shift ;;
    --dns-entry-bytes) DNS_B="$2"; shift ;;
    --block-probe) BLOCK_PROBE="$2"; shift ;;
    --no-probes) PROBES="" ;;
    --probe-fails) PROBE_FAILS="$2"; shift ;;
    --block-max-hours) BLOCK_MAX_H="$2"; shift ;;
    --log-max-min) LOG_MAX_MIN="$2"; shift ;;
    --report) REPORT="$2"; shift ;;
    --controls) CONTROLS=1 ;;
    -h | --help) sed -n '2,58p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

COLS="ts,uptime_s,build,heap_used,heap_free,pool_free,pool_cap,pool_fail,conntrack,early_drops,forwarded,dropped,pass_us_max,temp_mc,hk_us_max,heap_live,alloc_n,alloc_avg_ns,alloc_max_ns,dealloc_n,dealloc_avg_ns,dealloc_max_ns,dns_cached,neigh_drops,neigh_probes,local_dropped,block_names,block_bytes,block_fetches,block_failed,block_last_ok_s,block_step_us,dns_cache_bytes,dns_servfails,dns_timeouts,dot_connects,dot_failures,dot_down,log_seq,disk_written,disk_errors,disk_read_s_ago,ntp_stratum,ntp_delay_ms,pppoe_sessions,wan6_bound,wg_handshakes,ingress_dropped,ingress_failsafe,rx_missed,p_dns_miss_ms,p_dns_hit_ms,p_dns_block,p_ntp_ms,p_web_ms"

report() { # csv
  python3 -I - "$1" "$HOURS" "$WARMUP_H" "$WINDOW_H" "$MIN_FWD" "$DNS_B" "$PROBE_FAILS" "$BLOCK_MAX_H" "$LOG_MAX_MIN" <<'PY'
import csv, sys
path, hours, warm_h, win_h, min_fwd = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5])
dns_b, probe_fails, block_max_h, log_max_min = int(sys.argv[6]), int(sys.argv[7]), float(sys.argv[8]), float(sys.argv[9])
all_rows = list(csv.DictReader(open(path)))
rows = [r for r in all_rows if r["uptime_s"] != ""]
missed = len(all_rows) - len(rows)
if len(rows) < 2:
    print("SOAK: INVALID: fewer than two samples"); sys.exit(3)
def num(r, k):
    v = r.get(k)
    if v in (None, "", "null", "None"):
        return None
    try:
        return int(float(v))
    except ValueError:
        return None
has = lambda k: any(num(r, k) is not None for r in rows)
t0, t1 = int(rows[0]["ts"]), int(rows[-1]["ts"])
span_h = (t1 - t0) / 3600
fails, notes = [], []
# Reboots: uptime going backwards between samples.
reboots = [r["ts"] for a, r in zip(rows, rows[1:]) if num(r, "uptime_s") < num(a, "uptime_s")]
if reboots:
    fails.append(f"reboot: {len(reboots)} (first at ts {reboots[0]})")
# Counters restart with a reboot: sum the deltas per boot.
def delta(k):
    d = 0
    for a, r in zip(rows, rows[1:]):
        x, y = num(a, k), num(r, k)
        if x is None or y is None:
            continue
        d += y if y < x else y - x
    return d
fwd = delta("forwarded")
# Leak checks on the longest stretch without a reboot.
seg, cur = [], [rows[0]]
for a, r in zip(rows, rows[1:]):
    if num(r, "uptime_s") < num(a, "uptime_s"):
        seg.append(cur); cur = []
    cur.append(r)
seg.append(cur)
run = max(seg, key=len)
s0 = int(run[0]["ts"]) + warm_h * 3600
# The DNS cache only grows and the blocklist set changes with each refresh:
# take both out of the heap (older CSVs lack the columns: raw heap).
has_dns = all(num(r, "dns_cached") is not None for r in run)
has_block = any(num(r, "block_bytes") is not None for r in run)
def heap(r):
    h = num(r, "heap_used")
    if has_dns:
        h -= num(r, "dns_cached") * dns_b
    if has_block:
        h -= num(r, "block_bytes") or 0
    return h
if has_dns:
    pts = [(num(r, "dns_cached"), num(r, "heap_used") - ((num(r, "block_bytes") or 0) if has_block else 0))
           for r in run if int(r["ts"]) >= s0]
    fit = ""
    if len(pts) > 1:
        mx = sum(c for c, _ in pts) / len(pts)
        my = sum(h for _, h in pts) / len(pts)
        var = sum((c - mx) ** 2 for c, _ in pts)
        if var > 0:
            k = sum((c - mx) * (h - my) for c, h in pts) / var
            fit = f", fitted {k:.0f} B per entry"
    notes.append(f"DNS cache: {num(run[0], 'dns_cached')} -> {num(run[-1], 'dns_cached')} entries; "
                 f"heap check subtracts {dns_b} B per entry{fit}"
                 + ("; and the blocklist set (block_bytes)" if has_block else ""))
first = [r for r in run if s0 <= int(r["ts"]) < s0 + win_h * 3600]
last = [r for r in run if int(r["ts"]) >= int(run[-1]["ts"]) - win_h * 3600]
leak_checked = bool(first and last and int(last[0]["ts"]) >= s0 + win_h * 3600)
if not leak_checked:
    notes.append(f"leak checks skipped: need warm-up {warm_h} h + two {win_h} h windows without a reboot")
else:
    h0 = min(heap(r) for r in first)
    h1 = min(heap(r) for r in last)
    allow = h0 * 0.05 + 256 * 1024
    ok = h1 - h0 <= allow
    what = "lowest use without the DNS cache" if has_dns else "lowest use"
    if has_block:
        what += " and blocklists"
    (notes if ok else fails).append(f"heap: {what} {h0 >> 10} KiB -> {h1 >> 10} KiB (allowed +{int(allow) >> 10} KiB)")
    p0 = max(num(r, "pool_free") for r in first)
    p1 = max(num(r, "pool_free") for r in last)
    ok = p0 - p1 <= max(1, p0 // 100)
    (notes if ok else fails).append(f"pool: highest free {p0} -> {p1} of {run[-1]['pool_cap']}")

# Longest time (s) a condition held, over consecutive samples; `skip` rows
# (e.g. a boot's first hour) end a stretch without counting.
def longest(cond, skip=lambda r: False):
    best, start, at = 0, None, None
    for r in rows:
        ts = int(r["ts"])
        if skip(r) or not cond(r):
            start = None
            continue
        if start is None:
            start = ts
        if ts - start > best:
            best, at = ts - start, start
    return best, at
young = lambda r: (num(r, "uptime_s") or 0) < 3600
hm = lambda s: f"{s // 3600} h {s % 3600 // 60} min" if s >= 3600 else f"{s // 60} min"

# Probes: a run of failures; latency percentiles when they answer.
probe_cols = [("p_dns_miss_ms", "dns upstream"), ("p_dns_hit_ms", "dns cached"),
              ("p_dns_block", "dns blocked"), ("p_ntp_ms", "ntp"), ("p_web_ms", "web")]
interval = max(1, (t1 - t0) // max(1, len(rows) - 1))
for col, name in probe_cols:
    vals = [r.get(col, "") for r in rows]
    if not any(v not in ("", None) for v in vals):
        continue  # probe off, or an older CSV
    bad = (lambda v: v != "ok") if col == "p_dns_block" else (lambda v: v in ("", None))
    streak = worst = nbad = 0
    for v in vals:
        if bad(v):
            streak += 1; nbad += 1; worst = max(worst, streak)
        else:
            streak = 0
    lat = sorted(int(v) for v in vals if v not in ("", None) and v.isdigit())
    pct = (lambda p: lat[min(len(lat) - 1, len(lat) * p // 100)]) if lat else None
    line = f"probe {name}: {nbad} of {len(vals)} failed, longest run {worst}"
    if pct:
        line += f"; {pct(50)} / {pct(99)} / {lat[-1]} ms (p50 / p99 / max)"
    (fails if worst >= probe_fails else notes).append(line + (f" (limit {probe_fails})" if worst >= probe_fails else ""))

# Blocklists: overdue fetch.
if has("block_last_ok_s"):
    worst = max(num(r, "block_last_ok_s") or 0 for r in rows)
    line = (f"blocklist: longest without a good fetch {hm(worst)}, fetches +{delta('block_fetches')}, "
            f"failed +{delta('block_failed')}, longest step max {max(num(r, 'block_step_us') or 0 for r in rows)} us")
    (fails if worst > block_max_h * 3600 else notes).append(line + (f" (limit {block_max_h:g} h)" if worst > block_max_h * 3600 else ""))
# The log ring: a batch at least every log_max_min.
if has("log_seq"):
    best, start, prev = 0, None, None
    for r in rows:
        s, ts = num(r, "log_seq"), int(r["ts"])
        if s is None or young(r):
            start, prev = None, s
            continue
        if s != prev or start is None:
            start = ts
        best = max(best, ts - start)
        prev = s
    line = f"log ring: longest without a new batch {hm(best)}, batches +{delta('log_seq')}"
    (fails if best > log_max_min * 60 else notes).append(line + (f" (limit {log_max_min:g} min)" if best > log_max_min * 60 else ""))
# Disk: new errors, polling alive, writes per day.
if has("disk_errors"):
    errs = delta("disk_errors")
    (fails if errs else notes).append(f"disk: media + link errors +{errs}")
if has("disk_read_s_ago"):
    age = max(num(r, "disk_read_s_ago") or 0 for r in rows)
    (fails if age > 7200 else notes).append(f"disk: health polled, oldest reading {hm(age)}" + (" (limit 2 h)" if age > 7200 else ""))
if has("disk_written") and span_h > 0:
    notes.append(f"disk: {delta('disk_written') / span_h * 24 / 2**20:.0f} MiB written per day")
# NTP and the IPv6 prefix: lost for long.
if has("ntp_stratum"):
    best, at = longest(lambda r: not num(r, "ntp_stratum"), young)
    (fails if best > 3600 else notes).append(f"ntp: longest unsynchronised {hm(best)}" + (" (limit 60 min)" if best > 3600 else ""))
if has("wan6_bound"):
    best, at = longest(lambda r: num(r, "wan6_bound") == 0, young)
    (fails if best > 3600 else notes).append(f"ipv6: prefix longest unbound {hm(best)}" + (" (limit 60 min)" if best > 3600 else ""))
# Info: counters over the run.
info = []
for k, name in [("dns_servfails", "servfails"), ("dns_timeouts", "dns timeouts"), ("dot_connects", "DoT connects"),
                ("dot_failures", "DoT failures"), ("pppoe_sessions", "PPPoE sessions"), ("wg_handshakes", "wg handshakes"),
                ("ingress_dropped", "ingress drops"), ("ingress_failsafe", "failsafe releases"), ("rx_missed", "NIC rx missed")]:
    if has(k):
        info.append(f"{name} +{delta(k)}")
if info:
    notes.append("; ".join(info))
temps = [num(r, "temp_mc") for r in rows if num(r, "temp_mc") is not None]
notes.append(
    f"samples {len(rows)} (missed {missed}) over {span_h:.1f} h; forwarded {fwd}; "
    f"pool alloc failures +{delta('pool_fail')}; early drops +{delta('early_drops')}; "
    f"connections max {max(num(r, 'conntrack') or 0 for r in rows)}; "
    f"conntrack pass max {max(num(r, 'pass_us_max') or 0 for r in rows)} us"
    + (f"; CPU max {max(temps) / 1000:.1f} °C" if temps else "")
)
for n in notes:
    print("  " + n)
for f in fails:
    print("  FAIL " + f)
invalid = []
if span_h < 0.9 * hours:
    invalid.append(f"covered {span_h:.1f} h of {hours:g} h")
if fwd < min_fwd:
    invalid.append(f"forwarded {fwd} < {min_fwd} packets (no load)")
if not leak_checked:
    invalid.append("no leak check")
if fails:
    print("SOAK: FAIL"); sys.exit(1)
if invalid:
    print("SOAK: INVALID: " + "; ".join(invalid)); sys.exit(3)
print("SOAK: PASS"); sys.exit(0)
PY
}

# --controls: synthetic runs, each with one fault the report must catch
# (the clean run must pass). The negative controls of the checks above.
controls() {
  local dir out rc want case fails=0
  dir=$(mktemp -d "${TMPDIR:-/tmp}/soak-controls.XXXXXX")
  python3 -I - "$dir" "$COLS" <<'PY'
import sys, random
d, cols = sys.argv[1], sys.argv[2].split(",")
H, step = 30, 60
def run(name, fault=None):
    rnd = random.Random(1)
    out = [",".join(cols)]
    up, seq, fetches, written = 7200, 100, 1, 0
    last_ok, read_ago = 0, 0
    for i in range(H * 3600 // step):
        t, h = i * step, i * step / 3600
        r = dict.fromkeys(cols, "")
        up += step
        if fault == "reboot" and i == 600:
            up = 30
        block = 2_000_000 + (1_500_000 if fault in ("block-grows", "block-grows-unsubtracted") and h > 10 else 0)
        heap = 20_000_000 + rnd.randint(0, 300_000) + block + (int(100_000 * h) if fault == "leak" else 0)
        last_ok += step
        if last_ok >= 3600 and not (fault == "block-overdue" and h > 2):
            last_ok, fetches = 0, fetches + 1
        if not (fault == "log-stuck" and 10 < h < 12.5) and i % 5 == 0:
            seq += 1
        read_ago += step
        if read_ago >= 1800 and not (fault == "disk-poll" and h > 5):
            read_ago = 0
        written += 50 * 2**20 // (24 * 60)
        r.update(ts=1_800_000_000 + t, uptime_s=up, build="x", heap_used=heap, heap_free=1 << 30,
                 pool_free=8000 - rnd.randint(0, 900), pool_cap=8192, pool_fail=0, conntrack=500, early_drops=0,
                 forwarded=i * 2000, dropped=0, pass_us_max=40, temp_mc=50000, dns_cached=1000,
                 block_names=200000, block_bytes="" if fault == "block-grows-unsubtracted" else block,
                 block_fetches=fetches, block_failed=0, block_last_ok_s=last_ok, block_step_us=500,
                 log_seq=seq, disk_written=written, disk_errors=1 if fault == "disk-error" and h > 20 else 0,
                 disk_read_s_ago=read_ago, ntp_stratum="" if fault == "ntp-lost" and 8 < h < 10.5 else 2,
                 ntp_delay_ms=18, pppoe_sessions=1, wan6_bound=0 if fault == "ipv6-lost" and 8 < h < 10.5 else 1,
                 p_dns_miss_ms="" if fault == "probe" and 15 < h < 15.25 else 30, p_dns_hit_ms=1,
                 p_dns_block="bad" if fault == "block-probe" and 15 < h < 15.25 else "ok", p_ntp_ms=1, p_web_ms=5)
        out.append(",".join(str(r[c]) for c in cols))
    open(f"{d}/{name}.csv", "w").write("\n".join(out) + "\n")
run("clean")
for f in ["reboot", "leak", "block-grows", "block-grows-unsubtracted", "block-overdue", "log-stuck", "disk-error",
          "disk-poll", "ntp-lost", "ipv6-lost", "probe", "block-probe"]:
    run(f, f)
PY
  for case in "clean:PASS:" "block-grows:PASS:" "reboot:FAIL:FAIL reboot" "leak:FAIL:FAIL heap" \
    "block-grows-unsubtracted:FAIL:FAIL heap" "block-overdue:FAIL:FAIL blocklist" "log-stuck:FAIL:FAIL log ring" \
    "disk-error:FAIL:FAIL disk: media" "disk-poll:FAIL:FAIL disk: health polled" "ntp-lost:FAIL:FAIL ntp" \
    "ipv6-lost:FAIL:FAIL ipv6" "probe:FAIL:FAIL probe dns upstream" "block-probe:FAIL:FAIL probe dns blocked"; do
    IFS=: read -r name want msg <<<"$case"
    set +e
    out=$(HOURS=30 report "$dir/$name.csv"); rc=$?
    set -e
    if [[ "$out" == *"SOAK: $want"* && ( -z "$msg" || "$out" == *"$msg"* ) ]]; then
      echo "  control $name: $want${msg:+ ($msg)}"
    else
      echo "  CONTROL $name: expected $want${msg:+ with \"$msg\"}, got exit $rc:"; echo "$out" | sed 's/^/    /'
      fails=$((fails + 1))
    fi
  done
  rm -rf "$dir"
  [[ $fails == 0 ]] && { echo "soak controls: all caught"; return 0; }
  echo "soak controls: $fails wrong"; return 1
}

if [[ -n "$CONTROLS" ]]; then
  HOURS=30 MIN_FWD=1000
  controls
  exit $?
fi
if [[ -n "$REPORT" ]]; then
  [[ -f "$REPORT" ]] || { echo "no such file: $REPORT" >&2; exit 2; }
  report "$REPORT"
  exit $?
fi

[[ -n "$HOST" ]] || { echo "no router: --host ADDR or LEATOS_HOST" >&2; exit 2; }
if [[ -z "$PASS" && -f target/apu4/mgmt-pass ]]; then PASS="$(cat target/apu4/mgmt-pass)"; fi
AUTH=()
[[ -n "$PASS" ]] && AUTH=(-u "admin:$PASS")
[[ -n "$LABEL" ]] || LABEL="$HOST-$(date +%Y%m%d-%H%M)"
mkdir -p lab/cache
CSV="lab/cache/soak-$LABEL.csv"
[[ -e "$CSV" ]] && { echo "$CSV exists: pick another --label" >&2; exit 2; }
# The blocked probe must be blocked now, or its failures mean nothing.
if [[ -n "$PROBES" && -n "$BLOCK_PROBE" ]]; then
  v=$(curl -s -m 10 ${AUTH[@]+"${AUTH[@]}"} "http://$HOST/api/dns/block/test?name=probe.$BLOCK_PROBE" || true)
  [[ "$v" == *'"verdict":"blocked"'* ]] || { echo "--block-probe $BLOCK_PROBE is not blocked now: $v" >&2; exit 2; }
fi
echo "$COLS" >"$CSV"
NCOLS=$(echo "$COLS" | awk -F, '{ print NF }')

sample() {
  local now json
  now="$(date +%s)"
  json="$(curl -s -m 10 ${AUTH[@]+"${AUTH[@]}"} "http://$HOST/api/status" 2>/dev/null || true)"
  printf '%s' "$json" | python3 -I -c '
import json, sys, socket, random, time, struct, urllib.request
now, host, probes, block_probe, ncols = sys.argv[1], sys.argv[2], sys.argv[3] == "1", sys.argv[4], int(sys.argv[5])
def ms(f):
    t = time.monotonic()
    try:
        ok = f()
    except Exception:
        return ""
    if ok is False:
        return ""
    return str(int((time.monotonic() - t) * 1000))
def dns(name, want_null=False):
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(q, (host, 53)); a = s.recv(4096)
    finally:
        s.close()
    rcode, an = a[3] & 15, struct.unpack(">H", a[6:8])[0]
    if not want_null:
        return rcode in (0, 3)  # NOERROR / NXDOMAIN: the path works; SERVFAIL does not
    i = 12
    while a[i]: i += a[i] + 1
    i += 5
    for _ in range(an):
        if a[i] & 0xC0 == 0xC0: i += 2
        else:
            while a[i]: i += a[i] + 1
            i += 1
        t, _, _, n = struct.unpack(">HHIH", a[i:i + 10]); i += 10
        if t == 1 and a[i:i + n] == b"\0\0\0\0":
            return True
        i += n
    return False
def ntp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(b"\x23" + b"\0" * 47, (host, 123)); a = s.recv(512)
    finally:
        s.close()
    return a[0] & 7 == 4 and 1 <= a[1] <= 15
def web():
    with urllib.request.urlopen(f"http://{host}/api/info", timeout=3) as r:
        return r.status == 200
g = lambda o, *ks: next((o for k in ks for o in [o.get(k) if isinstance(o, dict) else None]), None)
try:
    d = json.load(sys.stdin)
    t = d.get("temp") or {}
    v = [d["uptime_s"], d["build"], d["heap"]["used"], d["heap"]["free"], d["pool"]["free"],
         d["pool"]["capacity"], d["pool"]["alloc_failures"], d["conntrack"], d.get("early_drops", 0),
         d["forwarded"], d["dropped"], (d.get("conntrack_pass_us") or {}).get("max", 0), t.get("cpu_mc", "")]
    h = d["heap"]
    a, f = h.get("alloc") or {}, h.get("dealloc") or {}
    dn = d.get("dns") or {}
    v += [(d.get("housekeeping_us") or {}).get("max", ""), h.get("live", ""),
          a.get("count", ""), a.get("avg_ns", ""), a.get("max_ns", ""),
          f.get("count", ""), f.get("avg_ns", ""), f.get("max_ns", ""), dn.get("cached", "")]
    v += [(d.get("drop_reasons") or {}).get("neighbor", ""), d.get("neigh_probes", ""),
          (d.get("lan_nd") or {}).get("local_dropped", "")]
    b = dn.get("block") or {}
    lists = [s for s in b.get("sources") or [] if "state" in s]
    oks = [s.get("last_ok_secs_ago") for s in lists if s.get("last_ok_secs_ago") is not None]
    v += [b.get("names", ""), b.get("bytes", ""),
          sum(s.get("downloads", 0) + s.get("not_modified", 0) for s in lists) if lists else "",
          sum(s.get("failed", 0) for s in lists) if lists else "", max(oks) if oks else "",
          b.get("longest_step_us", "")]
    tls = dn.get("tls") or []
    v += [(dn.get("cache") or {}).get("bytes", ""), dn.get("servfails", ""), dn.get("timeouts", ""),
          sum(x.get("connects", 0) for x in tls) if tls else "", sum(x.get("failures", 0) for x in tls) if tls else "",
          sum(1 for x in tls if x.get("error")) if tls else ""]
    data = d.get("data") or {}
    ring = next((x for x in data.get("areas") or [] if x.get("kind") == "ring"), {})
    disks = d.get("disk_health") or []
    dk = next((x for x in disks if x.get("store")), disks[0] if disks else {})
    tm = d.get("time") or {}
    w6 = d.get("wan_ipv6")
    v += [ring.get("next_seq", ""), dk.get("bytes_written", ""),
          (dk.get("media_errors") or 0) + (dk.get("link_errors") or 0) if dk else "", dk.get("read_s_ago", ""),
          tm.get("stratum") or "", tm.get("delay_ms", ""), (d.get("pppoe") or {}).get("sessions", ""),
          ("" if not w6 else int(w6.get("state") == "bound")), (d.get("wg") or {}).get("handshakes", ""),
          (d.get("ingress") or {}).get("dropped", ""), (d.get("ingress") or {}).get("failsafe_releases", ""),
          sum((x.get("rx_missed") or 0) + (x.get("rx_no_buf") or 0) for x in d.get("interfaces") or [])]
    row = [now] + ["%s" % ("" if x is None else x) for x in v]
except Exception:
    row = [now] + [""] * (ncols - 6)
if probes:
    tag = "%08x" % random.getrandbits(32)
    blk = ""
    if block_probe:
        try:
            blk = "ok" if dns(f"s{tag}.{block_probe}", True) else "bad"
        except Exception:
            blk = ""
    row += [ms(lambda: dns(f"soak-{tag}.example.org")), ms(lambda: dns("example.com")), blk, ms(ntp), ms(web)]
else:
    row += [""] * 5
print(",".join(row))
' "$now" "$HOST" "${PROBES:-0}" "$BLOCK_PROBE" "$NCOLS" >>"$CSV"
}

# The router's log from the data partition (newest page first), saved next to
# the CSV; lines that look like trouble are counted (info only).
save_log() {
  local out="${CSV%.csv}-log.txt" before="" page n=0
  : >"$out.pages"
  while [[ $n -lt 400 ]]; do
    page=$(curl -s -m 20 ${AUTH[@]+"${AUTH[@]}"} "http://$HOST/api/log/disk${before:+?before=$before}" 2>/dev/null || true)
    [[ -n "$page" ]] || break
    before=$(printf '%s' "$page" | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
open(sys.argv[1], "a").write(json.dumps(d.get("text", "")) + "\n")
o = d.get("older")
print("" if o is None else o)' "$out.pages" 2>/dev/null || true)
    n=$((n + 1))
    [[ -n "$before" ]] || break
  done
  python3 -I - "$out.pages" "$out" <<'PY'
import json, re, sys
pages = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
text = "".join(reversed(pages))
open(sys.argv[2], "w").write(text)
pat = re.compile(r"fail|error|timed out|warn|disagree|lost|refused|overflow|reset|retry", re.I)
skip = re.compile(r"^\S+ +(qdisc|ecn|cpu) |self-test +: ok|uptime \d+ s$")
hits = {}
benign = re.compile(r"\b0 [a-z ]*(fail\w*|errors?|drops?)\b|failsafe|\bno error\b", re.I)
for l in text.splitlines():
    if skip.search(l) or not pat.search(benign.sub("", l)):
        continue
    key = re.sub(r"\d+", "N", re.sub(r"^[\d\-T:.Z\[\] ]+", "", l))[:110]
    hits[key] = hits.get(key, 0) + 1
print(f"  log: {len(text.splitlines())} lines saved to {sys.argv[2]}; lines that look like trouble:")
for k, n in sorted(hits.items(), key=lambda x: -x[1])[:20]:
    print(f"    {n:6d}  {k}")
PY
  rm -f "$out.pages"
}

finish() {
  trap - INT TERM
  echo
  echo "soak: $CSV"
  set +e
  save_log
  report "$CSV"
  exit $?
}
trap finish INT TERM

END=$(awk -v now="$(date +%s)" -v h="$HOURS" 'BEGIN { printf "%d", now + h * 3600 }')
echo "soak: $HOST for $HOURS h, every $INTERVAL s -> $CSV (Ctrl-C for the report so far)"
while [[ $(date +%s) -lt $END ]]; do
  sample
  tail -1 "$CSV" | awk -F, '$2 == "" { print "  no answer"; next }
    { printf "  up %ds  heap %d KiB  pool %d/%d  conns %d  dns %s  block %s  log %s  probes %s/%s/%s/%s/%s  fwd %d\n",
      $2, $4 / 1024, $6, $7, $9, $23, $27, $39, $51, $52, $53, $54, $55, $11 }'
  sleep "$INTERVAL" &
  wait $! || true
done
finish
