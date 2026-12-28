#!/usr/bin/env bash
# Networks and the WAN changed on a running router, seen from the wire: a peer
# (scripts/lab/live-net-peer.py) reads every frame with its VLAN tag. Driven through the
# serial CLI (UART fed from a FIFO, as scripts/vlan-test.sh).
#
#   1. a VLAN network removed while a new one takes its slot in the same save: its last RA
#      (router lifetime 0) goes out on its own VLAN, none on the new one's
#   2. one removed: its last RA on its own VLAN, not untagged, where the hosts of another
#      network would drop their IPv6 route
#   3. new networks in free slots: no RA of theirs untagged (from before the datapath set the
#      slot up: a race between cores, so four of them)
#   4. IPv6 switched off for a network that moves to another VLAN in the same save: the
#      last RA on the VLAN its hosts are on
#   5. a static WAN moved to another VLAN whose gateway has the same address and another
#      MAC: the pings go to the new one at once
#
#   scripts/live-net-test.sh
#   LEATOS_ARCH=x86_64 scripts/live-net-test.sh   # also QEMU_SMP=4, QEMU_NIC=igb
#   LIVE_NET_SKIP_SAVE=1 scripts/live-net-test.sh # negative control: edits never saved,
#                                                 # the checks of the changes must fail
#   LIVE_NET_VERBOSE=1 ...                        # print what the peer saw
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
T=20; [[ "$ARCH" == x86_64 ]] && T=60
LAN_PORT="${LAB_LAN_PORT:-12103}"
WAN_PORT="${LAB_WAN_PORT:-12105}"
WORK="$(mktemp -d -t leatos-live.XXXXXX)"
IMG="$WORK/store.img"; LOG="$WORK/console.log"; SEEN="$WORK/peer.log"; FIFO="$WORK/stdin"; QPID=; PEER=
cleanup() {
  exec 3>&- 2>/dev/null || true
  for p in $QPID $PEER; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  if [[ "${LIVE_NET_VERBOSE:-0}" == 1 ]]; then
    tr -d '\r' <"$LOG" | grep -aE "net wan0|net ping|lan services|cli  |network" | sed 's/^/  r| /' || true
    sed 's/^/  p| /' "$SEEN"
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
FAILED=0
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }
count_in() { tr -d '\r' <"$1" | grep -ac -- "$2" || true; }
wait_in() { local i; for i in $(seq 1 $(($4 * 5))); do [[ "$(count_in "$1" "$3")" -ge "$2" ]] && return 0; sleep 0.2; done; return 1; }
send() { local n; n=$(count_in "$LOG" "leatos> "); printf '%s\r' "$1" >&3; wait_in "$LOG" $((n + 1)) "leatos> " "$T" || true; sleep 0.2; }
save() { [[ "${LIVE_NET_SKIP_SAVE:-0}" == 1 ]] || send "config save"; }
check() { # name file n pattern seconds
  if wait_in "$2" "$3" "$4" "$5"; then pass "$1"; else fail "$1 (want $3 x '$4', have $(count_in "$2" "$4"))"; fi
}
none() { # name pattern: the peer never saw it
  if [[ "$(count_in "$SEEN" "$2")" == 0 ]]; then pass "$1"; else fail "$1 (the peer saw $(count_in "$SEEN" "$2") x '$2')"; fi
}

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
name = "home"
ipv4 = "192.168.1.1/24"

[[network]]
name = "guest"
vlan = 20
ipv4 = "10.20.0.1/24"
zone = "guest"

[[network]]
name = "iot"
vlan = 21
ipv4 = "10.21.0.1/24"
zone = "guest"

[[zone]]
name = "guest"
input = "drop"
forward_to = ["wan"]
CFG
"$CARGO_OUT"/release/leatstore create "$IMG" --mib 32 >/dev/null
"$CARGO_OUT"/release/leatstore put "$IMG" config "$WORK/config.toml" >/dev/null
python3 -I scripts/lab/live-net-peer.py "$WAN_PORT" "$LAN_PORT" >"$SEEN" 2>&1 &
PEER=$!
wait_in "$SEEN" 1 "^ready" 10 || { cat "$SEEN"; fail "peer started"; exit 1; }
mkfifo "$FIFO"
QEMU_APPEND="ntp= wan6_ip=2001:db8:1::2/64 wan6_gw=2001:db8:1::1 lan6_prefix=2001:db8:100::/56" \
  QEMU_STORE="$IMG" QEMU_NET=lab LAB_LAN_PORT="$LAN_PORT" LAB_WAN_PORT="$WAN_PORT" \
  scripts/qemu-run.sh "$WORK/leatos.elf" <"$FIFO" >"$LOG" 2>&1 &
QPID=$!
exec 3>"$FIFO"
wait_in "$LOG" 1 "serial console ready" $((T * 2)) || { fail "cli started"; exit 1; }

echo "== before: every network advertises itself as a default router"
check "home, untagged" "$SEEN" 1 "^ra tag=0 life=1800" "$T"
check "guest on VLAN 20" "$SEEN" 1 "^ra tag=20 life=1800" "$T"
check "iot on VLAN 21" "$SEEN" 1 "^ra tag=21 life=1800" "$T"
check "the old gateway answers" "$LOG" 1 "net ping .*: 192.0.2.1 seq=2" "$T"
[[ "$FAILED" == 0 ]] || { echo "LIVENET TEST ($ARCH): INVALID (the network never came up as the checks need it)"; exit 1; }

echo "== 1. guest (VLAN 20) removed, cam (VLAN 30) in its slot"
send "config unset network.guest"
send 'config set network.cam = { ipv4 = "10.30.0.1/24", vlan = 30, zone = "guest" }'
save
check "guest removed live" "$LOG" 1 "lan services .*guest: removed" "$T"
check "cam on VLAN 30" "$SEEN" 1 "^ra tag=30 life=1800" "$T"
check "guest's last RA on VLAN 20" "$SEEN" 1 "^ra tag=20 life=0" 5
none "no last RA on cam's VLAN" "^ra tag=30 life=0"

echo "== 2. iot (VLAN 21) removed"
send "config unset network.iot"
save
check "its last RA on VLAN 21" "$SEEN" 1 "^ra tag=21 life=0" "$T"
none "no last RA untagged (home keeps its IPv6)" "^ra tag=0 life=0"

echo "== 3. new networks in free slots"
for v in 40 41 42 43; do
  send "config set network.new$v = { ipv4 = \"10.$v.0.1/24\", vlan = $v, zone = \"guest\" }"
  save
  check "new$v on VLAN $v" "$SEEN" 1 "^ra tag=$v life=1800" "$T"
done
none "no new network's prefix untagged (on home)" "^ra tag=0 .*net=.*[1-9]"

echo "== 4. cam moves to VLAN 31 and loses IPv6"
send "config set network.cam.vlan = 31"
send "config set network.cam.ipv6 = false"
save
check "its last RA on VLAN 30" "$SEEN" 1 "^ra tag=30 life=0" "$T"
none "no RA on VLAN 31" "^ra tag=31"
none "still no last RA untagged" "^ra tag=0 life=0"

echo "== 5. the WAN moves to VLAN 848, its gateway has the same address"
send "config set wan.vlan = 848"
save
check "applied live" "$LOG" 1 "now vlan 848 (pcp 0), restarting static" "$T"
check "pings go to the new gateway" "$SEEN" 1 "^ping tag=848 to=new" 10
check "it answers" "$LOG" 2 "net ping .*: 192.0.2.1 seq=2" 10
none "none to the old gateway's MAC" "^ping tag=848 to=old"

if [[ "$FAILED" == 0 ]]; then echo "LIVENET TEST ($ARCH): PASS"; else echo "LIVENET TEST ($ARCH): FAIL"; exit 1; fi
