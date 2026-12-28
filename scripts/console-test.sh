#!/usr/bin/env bash
# The serial console next to the web interface (UART fed from a FIFO as
# scripts/cli-test.sh, API over a forwarded port):
#
#   1. a password set on the console ends the web sessions (control: another
#      setting saved there leaves them alone)
#   2. no console save while a config trial waits: it would overwrite the confirmed
#      config, and the trial's revert would have nothing to go back to
#
#   scripts/console-test.sh
#   LEATOS_ARCH=x86_64 scripts/console-test.sh
#   CONSOLE_TEST_SKIP_SAVE=1 ...                  # negative control: 1's password is never
#                                                 # saved on the console, its check must fail
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
T=20; [[ "$ARCH" == x86_64 ]] && T=60
PORT="${STORE_TEST_PORT:-18181}"
URL="http://127.0.0.1:$PORT"
WORK="$(mktemp -d -t leatos-console.XXXXXX)"
IMG="$WORK/store.img"; LOG="$WORK/console.log"; FIFO="$WORK/stdin"; QPID=
cleanup() {
  exec 3>&- 2>/dev/null || true
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  if [[ "${CONSOLE_TEST_VERBOSE:-0}" == 1 ]]; then tr -d '\r' <"$LOG" | sed 's/^/  | /'; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
FAILED=0
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }
is() { if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1: expected '$2', got '$3'"; fi; }
count() { tr -d '\r' <"$LOG" | grep -ac -- "$1" || true; }
wait_count() { local i; for i in $(seq 1 $(($3 * 5))); do [[ "$(count "$2")" -ge "$1" ]] && return 0; sleep 0.2; done; return 1; }
send() { local n; n=$(count "leatos> "); printf '%s\r' "$1" >&3; wait_count $((n + 1)) "leatos> " "$T" || true; sleep 0.2; }
check() { if wait_count "$2" "$3" "$4"; then pass "$1"; else fail "$1 (want $2 x '$3', have $(count "$3"))"; fi; }
code() { curl -s -m 10 -o "$WORK/resp" -w '%{http_code}' "$@" || true; }
get() { python3 -I -c 'import json,sys
v=json.load(open(sys.argv[1]))
print(eval(sys.argv[2],{"v":v}))' "$WORK/resp" "$1" 2>/dev/null || true; }

cargo build -p leatos-kernel --target "$TARGET" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$TARGET/debug/leatos" "$WORK/leatos.elf"
"$CARGO_OUT"/release/leatstore create "$IMG" --mib 32 >/dev/null
printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "192.168.1.1/24"\n' >"$WORK/a.toml"
"$CARGO_OUT"/release/leatstore put "$IMG" config "$WORK/a.toml" >/dev/null
mkfifo "$FIFO"
QEMU_APPEND="mgmt=wan trial_secs=20 ntp=" QEMU_STORE="$IMG" QEMU_NET=user \
  QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" scripts/qemu-run.sh "$WORK/leatos.elf" <"$FIFO" >"$LOG" 2>&1 &
QPID=$!
exec 3>"$FIFO"
wait_count 1 "serial console ready" $((T * 2)) && wait_count 1 "dhcp lease [0-9]" "$T" || { fail "router up"; exit 1; }

echo "== 1. the password changed on the console"
send 'config set mgmt.password = "first-password"'
send "config save"
is "log in with it" 200 "$(code -u admin:first-password -X POST "$URL/api/login")"
TOKEN="$(get 'v["token"]')"
api() { code -H "Authorization: Bearer $TOKEN" "$@"; }
is "the session works" 200 "$(api "$URL/api/status")"
send "config set dns.cache_entries = 1000"
send "config save"
is "still after another setting's save (control)" 200 "$(api "$URL/api/status")"
send 'config set mgmt.password = "second-password"'
[[ "${CONSOLE_TEST_SKIP_SAVE:-0}" == 1 ]] || send "config save"
is "not after a new password" 401 "$(api "$URL/api/status")"
AUTH=admin:second-password; [[ "${CONSOLE_TEST_SKIP_SAVE:-0}" == 1 ]] && AUTH=admin:first-password

echo "== 2. a console save during a config trial"
sed 's/192.168.1.1/192.168.7.1/' "$WORK/a.toml" >"$WORK/b.toml"
printf '\n[mgmt]\npassword = "second-password"\n' >>"$WORK/b.toml"
is "a LAN change from the web" 200 "$(code -u "$AUTH" -X POST -H 'Content-Type: application/toml' --data-binary @"$WORK/b.toml" "$URL/api/config")"
is "  ... is a trial" True "$(get 'v["trial"]')"
check "boots into it" 2 "serial console ready" $((T * 2))
check "on the new address" 1 "config .*, lan 192.168.7.1/24" "$T"
send "config set dns.cache_entries = 500"
saved=$(count "cli .*: config saved")
send "config save"
sleep 1
is "the console save is refused" "$saved" "$(count "cli .*: config saved")"
check "  ... and says why" 1 "a config trial is running" 2
check "the trial is reverted" 1 "not confirmed within 20 s: reverting" 40
check "reboots" 3 "serial console ready" $((T * 2))
last=$(tr -d '\r' <"$LOG" | grep -a "  config          : .*, lan " | tail -1 | sed 's/.*, lan \([0-9./]*\).*/\1/')
is "back on the confirmed LAN address" "192.168.1.1/24" "$last"

if [[ "$FAILED" == 0 ]]; then echo "CONSOLE TEST ($ARCH): PASS"; else echo "CONSOLE TEST ($ARCH): FAIL"; exit 1; fi
