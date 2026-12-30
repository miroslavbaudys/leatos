#!/usr/bin/env bash
# A network card that stops sending under load (igb's `check_tx` and `restart`): both ports of the
# router stop after STALL frames (boot argument igb_tx_stall=), and must send again within seconds,
# with their interrupts. Hosts on both wires: scripts/lab/nic-peer.py.
#
#   scripts/nic-test.sh                      # also LEATOS_ARCH=x86_64, QEMU_SMP=1, QEMU_ACCEL=tcg
#   NIC_TEST_WATCH=0 scripts/nic-test.sh     # negative control: no check, the ports stay silent: FAIL
#   NIC_TEST_RESETS=2 scripts/nic-test.sh    # the first 2 resets do not finish (igb_reset_fails=): sends
#                                            #   again after the third, tried 2 and 4 s apart
#   NIC_TEST_RESETS=1000 ...                 # a dead card: few tries, few log lines, none says "restarted"
#   NIC_VERBOSE=1 ...                        # print the console
#
# QEMU emulates neither the Realtek card nor the Pi's own port: their restarts are not tested here.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
T=40; [[ "$ARCH" == x86_64 ]] && T=120
STALL=300
LAN_PORT="${LAB_LAN_PORT:-12503}"
WAN_PORT="${LAB_WAN_PORT:-12505}"
WORK="$(mktemp -d -t leatos-nic.XXXXXX)"
IMG="$WORK/store.img"; LOG="$WORK/console.log"; FIFO="$WORK/stdin"; QPID=
cleanup() {
  exec 3>&- 2>/dev/null || true
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  if [[ "${NIC_VERBOSE:-0}" == 1 ]]; then tr -d '\r' <"$LOG" | sed 's/^/  | /'; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

cargo build -p leatos-kernel --target "$TARGET" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$TARGET/debug/leatos" "$WORK/leatos.elf"
cat >"$WORK/config.toml" <<'CFG'
version = 2

[wan]
mode = "static"
[wan.static]
ipv4 = "192.0.2.2/24"
gateway = "192.0.2.1"

[[network]]
name = "lan"
ipv4 = "192.168.1.1/24"
CFG
"$CARGO_OUT"/release/leatstore create "$IMG" --mib 32 >/dev/null
"$CARGO_OUT"/release/leatstore put "$IMG" config "$WORK/config.toml" >/dev/null
mkfifo "$FIFO"
QEMU_NIC=igb QEMU_SMP="${QEMU_SMP:-4}" QEMU_STORE="$IMG" QEMU_NET=lab \
  QEMU_APPEND="ntp= igb_tx_stall=$STALL igb_tx_watch=${NIC_TEST_WATCH:-1} igb_reset_fails=${NIC_TEST_RESETS:-0}" \
  LAB_LAN_PORT="$LAN_PORT" LAB_WAN_PORT="$WAN_PORT" scripts/qemu-run.sh "$WORK/leatos.elf" <"$FIFO" >"$LOG" 2>&1 &
QPID=$!
exec 3>"$FIFO"
for _ in $(seq $((T * 5))); do grep -aq "serial console ready" "$LOG" && break; sleep 0.2; done
rc=0
python3 -I scripts/lab/nic-peer.py "$LAN_PORT" "$WAN_PORT" "$LOG" "$STALL" "${NIC_TEST_RESETS:-0}" || rc=$?
if grep -aq 'PANIC\|panicked' "$LOG"; then echo "  [FAIL] the router crashed"; rc=1; fi
case "$rc" in
  0) echo "NIC TEST ($ARCH): PASS" ;;
  1) echo "NIC TEST ($ARCH): FAIL"; exit 1 ;;
  *) echo "NIC TEST ($ARCH): INVALID"; exit 1 ;;
esac
