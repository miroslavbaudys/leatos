#!/usr/bin/env bash
# What the datapath may let through for a moment, seen from the wire (scripts/lab/datapath-peer.py:
# hosts on the LAN port, untagged and on VLAN 20, and a server on the WAN):
#
#   1. IP fragments: a guest's fragment with another network's source address does not become part of
#      that host's datagram, held or not, nor does a false first one end it
#   2. a zone removed, so the others get new numbers, under load: no packet meets the old policy with
#      the new numbers (60,000 tracked connections make the change take long enough to hit)
#   3. a network removed and a trusted one in its slot in one save, under load: nothing from the old
#      VLAN is judged as the new network's
#
#   scripts/datapath-test.sh                      # four cores: the changes race with the receivers
#   LEATOS_ARCH=x86_64 scripts/datapath-test.sh   # also QEMU_NIC=igb
#   DATAPATH_VERBOSE=1 ...                        # print the console
#
# Controls: inside (a host's own fragments pass, the trusted network reaches lan); kernels before
# 2026-12-29 fail 1 to 3.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
T=40; [[ "$ARCH" == x86_64 ]] && T=120
LAN_PORT="${LAB_LAN_PORT:-12503}"
WAN_PORT="${LAB_WAN_PORT:-12505}"
WORK="$(mktemp -d -t leatos-dp.XXXXXX)"
IMG="$WORK/store.img"; LOG="$WORK/console.log"; FIFO="$WORK/stdin"; QPID=
cleanup() {
  exec 3>&- 2>/dev/null || true
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  if [[ "${DATAPATH_VERBOSE:-0}" == 1 ]]; then tr -d '\r' <"$LOG" | sed 's/^/  | /'; fi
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

[[network]]
name = "guest"
vlan = 20
ipv4 = "10.20.0.1/24"
zone = "guest"

[[zone]]
name = "trusted"
input = "accept"
forward_to = ["wan", "lan"]

[[zone]]
name = "guest"
input = "drop"
forward_to = ["wan"]
CFG
"$CARGO_OUT"/release/leatstore create "$IMG" --mib 32 >/dev/null
"$CARGO_OUT"/release/leatstore put "$IMG" config "$WORK/config.toml" >/dev/null
mkfifo "$FIFO"
QEMU_SMP="${QEMU_SMP:-4}" QEMU_APPEND="ntp= conn_per_host=4096 shape_up=0 shape_down=0" QEMU_STORE="$IMG" QEMU_NET=lab \
  LAB_LAN_PORT="$LAN_PORT" LAB_WAN_PORT="$WAN_PORT" scripts/qemu-run.sh "$WORK/leatos.elf" <"$FIFO" >"$LOG" 2>&1 &
QPID=$!
exec 3>"$FIFO"
for _ in $(seq $((T * 5))); do grep -aq "serial console ready" "$LOG" && break; sleep 0.2; done
rc=0
python3 -I scripts/lab/datapath-peer.py "$LAN_PORT" "$WAN_PORT" "$FIFO" "$LOG" || rc=$?
if grep -aq 'PANIC\|panicked' "$LOG"; then echo "  [FAIL] the router crashed"; rc=1; fi
case "$rc" in
  0) echo "DATAPATH TEST ($ARCH): PASS" ;;
  1) echo "DATAPATH TEST ($ARCH): FAIL"; exit 1 ;;
  *) echo "DATAPATH TEST ($ARCH): INVALID"; exit 1 ;;
esac
