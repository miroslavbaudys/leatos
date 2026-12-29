#!/usr/bin/env bash
# WireGuard against peers that do what Linux's never do (tools/wg-peer, on the raw
# WAN link; LAB_WG=1 of scripts/lab-test.sh has a real Linux peer):
#
#   packets: fragmented WireGuard datagrams are counted (`status`); a flood of
#     handshakes from one address, with a valid cookie, leaves other peers theirs;
#     malformed inner packets under an outer congestion mark do not crash the router
#   timers (4 min, as WireGuard's timers are): a key past 180 s is no key, so a packet
#     starts a handshake; a persistent keepalive outlives the key and connects by
#     itself; an endpoint name whose addresses change places keeps its server
#
#   shaping: small packets through the tunnel, more than both shapers' 5 Mbit/s (1 on an
#     emulated CPU) allow with the tunnel's 60 bytes and less without: the WAN carries no
#     more than that, both ways
#
#   scripts/wg-test.sh                            # packets
#   WG_TEST_PART=shaping scripts/wg-test.sh
#   WG_TEST_PART=timers scripts/wg-test.sh
#   LEATOS_ARCH=x86_64 QEMU_SMP=4 scripts/wg-test.sh
#   WG_TEST_FLOOD=N ...                           # handshakes/s of the flood: 30000, or 3000
#                                                 # on an emulated CPU (x86_64 without KVM)
#   WG_TEST_VERBOSE=1 ...                         # print the console
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
PART="${WG_TEST_PART:-packets}"
case "$PART" in packets | timers | shaping) ;; *) echo "WG_TEST_PART must be packets, timers or shaping" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
T=20; [[ "$ARCH" == x86_64 ]] && T=60
if [[ "$ARCH" == x86_64 && "${QEMU_ACCEL:-tcg}" == tcg || "${QEMU_ACCEL:-}" == tcg ]]; then rate=3000; else rate=30000; fi
export WG_TEST_FLOOD="${WG_TEST_FLOOD:-$rate}"
LAN_PORT="${LAB_LAN_PORT:-12303}"
WAN_PORT="${LAB_WAN_PORT:-12305}"
WORK="$(mktemp -d -t leatos-wg.XXXXXX)"
IMG="$WORK/store.img"; LOG="$WORK/console.log"; FIFO="$WORK/stdin"; QPID=
cleanup() {
  exec 3>&- 2>/dev/null || true
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  if [[ "${WG_TEST_VERBOSE:-0}" == 1 ]]; then tr -d '\r' <"$LOG" | sed 's/^/  | /'; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
FAILED=0
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }
count() { tr -d '\r' <"$LOG" | grep -ac -- "$1" || true; }
wait_count() { local i; for i in $(seq 1 $(($3 * 5))); do [[ "$(count "$2")" -ge "$1" ]] && return 0; sleep 0.2; done; return 1; }

cargo build -p leatos-kernel --target "$TARGET" --quiet
cargo build -p leatstore -p wg-peer --release --quiet
cp "$CARGO_OUT/$TARGET/debug/leatos" "$WORK/leatos.elf"
"$CARGO_OUT"/release/wg-peer config "$PART" >"$WORK/config.toml"
"$CARGO_OUT"/release/leatstore create "$IMG" --mib 32 >/dev/null
"$CARGO_OUT"/release/leatstore put "$IMG" config "$WORK/config.toml" >/dev/null
mkfifo "$FIFO"
QEMU_STORE="$IMG" QEMU_NET=lab LAB_LAN_PORT="$LAN_PORT" LAB_WAN_PORT="$WAN_PORT" \
  scripts/qemu-run.sh "$WORK/leatos.elf" <"$FIFO" >"$LOG" 2>&1 &
QPID=$!
exec 3>"$FIFO"
wait_count 1 "wireguard .*: listening on udp" $((T * 2)) || { fail "router up"; exit 1; }
rc=0
"$CARGO_OUT"/release/wg-peer "$PART" "$WAN_PORT" "$LAN_PORT" || rc=$?
if [[ "$rc" -gt 1 ]]; then echo "WG TEST ($ARCH, $PART): INVALID"; exit 1; fi
FAILED=$rc
boots=$(count "wireguard .*: listening on udp")
if [[ "$boots" == 1 && "$(count "PANIC\|panicked")" == 0 ]]; then pass "no crash"; else
  fail "the router crashed: $(tr -d '\r' <"$LOG" | grep -a -A1 'PANIC\|panicked' | head -2 | tr '\n' ' ')"
fi
if [[ "$PART" == packets && "$boots" == 1 ]]; then
  sleep 1; printf 'status\r' >&3
  if wait_count 1 " 1 fragmented message(s) dropped" 5; then pass "fragments are counted"; else fail "fragments are counted"; fi
fi
if [[ "$FAILED" == 0 ]]; then echo "WG TEST ($ARCH, $PART): PASS"; else echo "WG TEST ($ARCH, $PART): FAIL"; exit 1; fi
