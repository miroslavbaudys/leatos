#!/usr/bin/env bash
# The full backup moves a router to another machine (docs/backup.md): an
# x86_64 router (config with secrets, 3 leases) is backed up over HTTP and
# restored on an aarch64 one with an empty store and another WAN MAC.
#
#   scripts/backup-test.sh
#   BACKUP_TEST_FROM=aarch64 BACKUP_TEST_TO=x86_64 ...   the other way round
#   LAB_VERBOSE=1 ...                                    print the consoles
#   QEMU_STORE_BUS, QEMU_NIC, QEMU_SMP, QEMU_ACCEL as scripts/qemu-run.sh
#
# Backup: needs the password itself (401 without, and with a session token
#   that opens everything else); holds the keys, the leases, the derived ULA.
# Check: says what fits and changes nothing; a config.toml, a newer format, a
#   broken config and a backup without its WireGuard key are refused (422),
#   the store unchanged.
# Restore and power off: the machine goes off; its next boot runs the config
#   without a trial, has the leases, the same ULA and WireGuard key, and gives
#   the same backup again.
# Restore and reboot: a trial; not confirmed, the config before it is back;
#   confirmed, it stays.
# Controls (run here): the second machine's own ULA differs; a config.toml
#   export + import gives another WireGuard key; with restore_hold=0 the
#   running leases overwrite the restored ones on the way down.
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)

FROM="${BACKUP_TEST_FROM:-x86_64}"
TO="${BACKUP_TEST_TO:-aarch64}"
for a in "$FROM" "$TO"; do
  case "$a" in aarch64 | x86_64) ;; *) echo "BACKUP_TEST_FROM / _TO: aarch64 or x86_64" >&2; exit 2 ;; esac
done
PORT="${STORE_TEST_PORT:-18081}"
URL="http://127.0.0.1:$PORT"
WORK="$(mktemp -d -t leatos-backup.XXXXXX)"
LOG=
QPID=
stop() {
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  QPID=
  if [[ "${LAB_VERBOSE:-0}" == 1 && -n "$LOG" && -f "$LOG" ]]; then sed 's/^/  | /' "$LOG" >&2; fi
}
cleanup() { stop; rm -rf "$WORK"; }
trap cleanup EXIT
FAILED=0
check() { # name expected actual
  if [[ "$2" == "$3" ]]; then echo "  [PASS] $1"; else echo "  [FAIL] $1: expected '$2', got '$3'"; FAILED=1; fi
}
count() { grep -ac -- "$1" "$LOG" || true; }
wait_for() { # count pattern seconds
  local i
  for i in $(seq 1 "$3"); do
    [[ "$(count "$2")" -ge "$1" ]] && return 0
    sleep 1
  done
  return 1
}

echo "== build ($FROM -> $TO)"
for a in "$FROM" "$TO"; do
  cargo build -p leatos-kernel --target "$a-unknown-none" --release --quiet
  cp "$CARGO_OUT/$a-unknown-none/release/leatos" "$WORK/$a.elf" # the build may change under us
done
cargo build -p leatstore --release --quiet
LEATSTORE="$CARGO_OUT"/release/leatstore

# boot ARCH IMG NAME WAN-MAC [append]: start, wait for the API.
boot() {
  LOG="$WORK/$3.log"
  env QEMU_STORE="$2" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" QEMU_WAN_MAC="$4" \
    QEMU_APPEND="mgmt=wan mgmt_pass=test trial_secs=20 ${5:-}" scripts/qemu-run.sh "$WORK/$1.elf" >"$LOG" 2>&1 &
  QPID=$!
  up 1 || { echo "  [FAIL] $3: no web interface"; tail -20 "$LOG"; exit 1; }
}
up() { wait_for "$1" "dhcp lease" 120; } # the router's boot number $1 (in $LOG) has its WAN address
code() { curl -s -m 30 -o "$WORK/resp" -w '%{http_code}' "$@" || true; }
json() { python3 -I -c 'import json,sys
v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v=v[k] if not isinstance(v,list) else v[int(k)]
print(json.dumps(v) if isinstance(v,(dict,list,bool)) or v is None else v)' "$@" 2>/dev/null || true; }
AUTH=admin:test
status() { curl -s -m 10 -u "$AUTH" -o "$WORK/status" "$URL/api/status" || true; json "$WORK/status" "$1"; }
post() { code -u "$AUTH" -X POST -H 'Content-Type: application/toml' --data-binary @"$1" "$URL$2"; } # file path
leases() { status dhcp_leases | python3 -I -c 'import json,sys; print(*sorted(x["network"]+":"+x["mac"][-2:]+":"+x["ip"]+":"+str(x["hostname"]) for x in json.load(sys.stdin)))' 2>/dev/null || true; }
record() { "$LEATSTORE" get "$1" config 2>&1 >/dev/null | sed -n 's/.*seq \([0-9]*\), version [0-9]*, flags \([0-9]*\).*/\1 \2/p'; }
# A backup without who made it and when.
body() { grep -v -e '^build = ' -e '^arch = ' -e '^created = ' "$1"; }

# The router to move: two networks, a reservation, WireGuard with a peer.
"$LEATSTORE" wg-key >"$WORK/key"
KEY="$(grep -oE '[A-Za-z0-9+/]{43}=' "$WORK/key" | sed -n 1p)"
PEER="$("$LEATSTORE" wg-key | grep -oE '[A-Za-z0-9+/]{43}=' | sed -n 2p)"
PSK="$("$LEATSTORE" wg-key | grep -oE '[A-Za-z0-9+/]{43}=' | sed -n 1p)"
cat >"$WORK/seed.toml" <<TOML
[backup]
format = 1
wan_prefix = "2001:db8:910::/60"

[[lease]]
network = "lan"
mac = "52:54:00:00:00:a1"
ip = "10.40.0.120"
hostname = "laptop"

[[lease]]
network = "lan"
mac = "52:54:00:00:00:a2"
ip = "10.40.0.10"

[[lease]]
network = "iot"
mac = "52:54:00:00:00:a3"
ip = "10.41.0.133"
hostname = "boiler"

[config]
version = 2

[[config.network]]
name = "lan"
ipv4 = "10.40.0.1/24"

[[config.network.dhcp.static]]
mac = "52:54:00:00:00:a2"
ip = "10.40.0.10"
hostname = "nas"

[[config.network]]
name = "iot"
vlan = 2
ipv4 = "10.41.0.1/24"

[config.wireguard]
private_key = "$KEY"
address = "10.99.0.1/24"

[[config.wireguard.peer]]
name = "phone"
public_key = "$PEER"
preshared_key = "$PSK"
allowed_ips = ["10.99.0.2/32"]
TOML
"$LEATSTORE" create "$WORK/from.img" --mib 32 --force >/dev/null
"$LEATSTORE" restore "$WORK/from.img" "$WORK/seed.toml" >/dev/null
"$LEATSTORE" create "$WORK/to.img" --mib 32 --force >/dev/null
WANT="iot:a3:10.41.0.133:boiler lan:a1:10.40.0.120:laptop lan:a2:10.40.0.10:nas"

echo "== backup ($FROM)"
boot "$FROM" "$WORK/from.img" from 52:54:00:00:00:01
check "the router has its 3 leases" "$WANT" "$(leases)"
ULA="$(status networks.0.ipv6)"
check "without password -> 401" 401 "$(code "$URL/api/backup")"
TOKEN="$(curl -s -m 10 -u "$AUTH" -X POST "$URL/api/login" | sed -n 's/.*"token":"\([0-9a-f]*\)".*/\1/p')"
check "with a session only -> 401 (the same session reads the config: 200)" "401 200" \
  "$(code -H "Authorization: Bearer $TOKEN" "$URL/api/backup") $(code -H "Authorization: Bearer $TOKEN" "$URL/api/config")"
check "  ... no secret in the answers" 0 "$(grep -c -F "$KEY" "$WORK/resp" || true)"
check "with the password -> 200" 200 "$(code -u "$AUTH" "$URL/api/backup")"
cp "$WORK/resp" "$WORK/backup.toml"
check "holds the private and pre-shared keys" "1 1" \
  "$(grep -c -F "private_key = \"$KEY\"" "$WORK/backup.toml" || true) $(grep -c -F "preshared_key = \"$PSK\"" "$WORK/backup.toml" || true)"
check "holds 3 leases, the IPv6 prefix, the derived ULA prefix" "3 1 1" \
  "$(grep -c '^\[\[lease\]\]' "$WORK/backup.toml" || true) $(grep -c '^wan_prefix = "2001:db8:910::/60"' "$WORK/backup.toml" || true) $(grep -c '^ula_prefix = "fd' "$WORK/backup.toml" || true)"
code -u "$AUTH" "$URL/api/config" >/dev/null
cp "$WORK/resp" "$WORK/config.toml"
stop

echo "== check and refusals ($TO, empty store)"
boot "$TO" "$WORK/to.img" to 52:54:00:00:00:77
OWN="$(status networks.0.ipv6)"
check "control: this machine's own ULA is another" yes "$([[ -n "$OWN" && -n "$ULA" && "$OWN" != "$ULA" ]] && echo yes || echo "no ($OWN / $ULA)")"
check "check without password -> 401" 401 "$(code -X POST --data-binary @"$WORK/backup.toml" "$URL/api/restore/check")"
check "check -> 200" 200 "$(post "$WORK/backup.toml" /api/restore/check)"
check "  ... origin, leases, trial, address" "$FROM 3 3 true 10.40.0.1" \
  "$(json "$WORK/resp" arch) $(json "$WORK/resp" leases) $(json "$WORK/resp" leases_fit) $(json "$WORK/resp" trial) $(json "$WORK/resp" lan)"
check "a config.toml -> 422" 422 "$(post "$WORK/config.toml" /api/restore)"
sed 's/^format = 1/format = 2/' "$WORK/backup.toml" >"$WORK/newer.toml"
check "a newer format -> 422, named" "422 1" "$(post "$WORK/newer.toml" /api/restore) $(grep -c 'newer than this LeatOS' "$WORK/resp" || true)"
sed 's|10.41.0.1/24|10.40.0.9/24|' "$WORK/backup.toml" >"$WORK/broken.toml"
check "networks that overlap -> 422 with an issue" "422 yes" \
  "$(post "$WORK/broken.toml" /api/restore) $([[ -n "$(json "$WORK/resp" issues.0.path)" ]] && echo yes || echo no)"
grep -v '^private_key' "$WORK/backup.toml" >"$WORK/nokey.toml"
check "without the WireGuard key -> 422" 422 "$(post "$WORK/nokey.toml" /api/restore)"
check "then=lunch -> 400" 400 "$(post "$WORK/backup.toml" "/api/restore?then=lunch")"
check "the store is still empty" "" "$(record "$WORK/to.img")"

echo "== restore and power off"
check "restore -> 200, no trial" "200 false true" \
  "$(post "$WORK/backup.toml" "/api/restore?then=poweroff") $(json "$WORK/resp" trial) $(json "$WORK/resp" power_off)"
for _ in $(seq 1 30); do kill -0 "$QPID" 2>/dev/null || break; sleep 1; done
check "the machine went off by itself" off "$(kill -0 "$QPID" 2>/dev/null && echo on || echo off)"
check "the config is stored for good" "1 0" "$(record "$WORK/to.img")"
stop
boot "$TO" "$WORK/to.img" moved 52:54:00:00:00:77
check "boots the restored config, no trial" "1 0 null" \
  "$(count 'config          : stored (slot A, seq 1), lan 10.40.0.1/24') $(count 'config          : trial (') $(status trial)"
check "the leases are back" "$WANT" "$(leases)"
check "the ULA moved with them" "$ULA" "$(status networks.0.ipv6)"
check "its backup is the same again" 200 "$(code -u "$AUTH" "$URL/api/backup")"
check "  ... but for who made it" same "$(cmp -s <(body "$WORK/resp") <(body "$WORK/backup.toml") && echo same || diff <(body "$WORK/resp") <(body "$WORK/backup.toml") | grep -v _key | head -5)"

echo "== restore and reboot (a trial)"
sed 's/10\.40\.0\./10.50.0./' "$WORK/backup.toml" >"$WORK/other.toml"
check "another LAN address -> 200, a trial" "200 true 10.50.0.1" \
  "$(post "$WORK/other.toml" /api/restore) $(json "$WORK/resp" trial) $(json "$WORK/resp" lan)"
up 2 || true
check "runs as a trial with its leases" "1 yes" \
  "$(count 'config          : trial (slot B, seq 2)') $([[ "$(leases)" == *10.50.0.120* ]] && echo yes || echo no)"
check "a restore during a trial -> 409" 409 "$(post "$WORK/backup.toml" /api/restore)"
up 3 || true
check "not confirmed: the config before it is back" 1 "$([[ "$(status config)" == "stored (slot A, seq 1)" ]] && echo 1 || status config)"
post "$WORK/other.toml" /api/restore >/dev/null
up 4 || true
check "restored again and confirmed -> 200" 200 "$(code -u "$AUTH" -X POST "$URL/api/config/confirm")"
check "  ... for good" "null 0" "$(status trial) $(record "$WORK/to.img" | cut -d' ' -f2)"
stop

echo "== controls"
"$LEATSTORE" create "$WORK/old.img" --mib 32 --force >/dev/null
boot "$TO" "$WORK/old.img" old 52:54:00:00:00:77 "restore_hold=0"
check "control: a config.toml import makes another WireGuard key, and says so" "200 yes" \
  "$(post "$WORK/config.toml" /api/config) $([[ "$(json "$WORK/resp" new_wireguard_key)" == *= ]] && echo yes || echo no)"
stop
"$LEATSTORE" create "$WORK/old.img" --mib 32 --force >/dev/null
boot "$TO" "$WORK/old.img" hold 52:54:00:00:00:77 "restore_hold=0"
post "$WORK/backup.toml" "/api/restore?then=poweroff" >/dev/null
for _ in $(seq 1 30); do kill -0 "$QPID" 2>/dev/null || break; sleep 1; done
stop
boot "$TO" "$WORK/old.img" hold2 52:54:00:00:00:77
check "control: restore_hold=0 loses the restored leases" "" "$(leases)"
stop

if [[ "$FAILED" == 0 ]]; then echo "BACKUP TEST ($FROM -> $TO): PASS"; else echo "BACKUP TEST ($FROM -> $TO): FAIL"; exit 1; fi
