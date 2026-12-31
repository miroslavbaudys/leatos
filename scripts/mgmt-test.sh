#!/usr/bin/env bash
# The web interface against clients that misbehave: raw TCP on the router's
# LAN link (scripts/lab/mgmt-peer.py), about a minute; one router per part, at
# the same time:
#
#   1. eight connections held with a body that never comes, or answers never
#      taken (also from three addresses): another client still gets in
#   2. wrong passwords count against who sent them, also right after another
#      address's aborted connection
#   3. an answer that takes 3 s to deliver ends without a reset
#   4. an imported password hash ends the sessions, also for requests let in before; wrong
#      passwords from many addresses do not keep out who logged in before
#   5. saves whose bodies arrive while another is written: each answered
#   6. a config longer than the next boot would read is refused
#   7. no save between a trial's save and its reboot; the revert finds the
#      confirmed config
#   8. a client that is gone before the answer: the reboot happens
#   9. a second confirm is answered
#  10. non-ASCII characters in Accept-Encoding do not crash the router
#  11. the router's own WireGuard key as a peer's is refused (the next boot refused the whole
#      config); a refused config's values are not in the log
#
#   scripts/mgmt-test.sh
#   LEATOS_ARCH=x86_64 scripts/mgmt-test.sh     # also QEMU_SMP=4, QEMU_NIC=igb
#   MGMT_TEST_EVICT=0 ...                       # negative control: mgmt_evict=0, 1 must fail
#   MGMT_TEST_PARTS="clients saves trial gone key"  # 1-3 and 10, 4-6, 7, 8-9, 11
#   MGMT_TEST_VERBOSE=1                         # print the console log
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
LAN_PORT="${LAB_LAN_PORT:-10110}" WAN_PORT="${LAB_WAN_PORT:-10130}" # two per part from each
WORK="$(mktemp -d -t leatos-mgmt.XXXXXX)"
PARTS="${MGMT_TEST_PARTS:-clients saves trial gone key}" PIDS=()
cleanup() {
  local p
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${MGMT_TEST_VERBOSE:-0}" == 1 ]]; then
    for p in $PARTS; do tr -d '\r' <"$WORK/$p.log" | sed "s/^/  $p| /"; done
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

cargo build -p leatos-kernel --target "$TARGET" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$TARGET/debug/leatos" "$WORK/leatos.elf"
LEATSTORE="$CARGO_OUT/release/leatstore"
{
  printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "192.168.1.1/24"\n'
  printf '\n[mgmt]\npassword_hash = "%s"\n' "$("$LEATSTORE" hash first-password | tail -1)"
} >"$WORK/a.toml"
HASH2="$("$LEATSTORE" hash second-password | tail -1)"
CHECKS=() n=0
for part in $PARTS; do
  "$LEATSTORE" create "$WORK/$part.img" --mib 32 >/dev/null
  "$LEATSTORE" put "$WORK/$part.img" config "$WORK/a.toml" >/dev/null
  QEMU_APPEND="wan_mode=static wan_ip=192.0.2.2/24 wan_gw=192.0.2.1 ntp= trial_secs=20 mgmt_evict=${MGMT_TEST_EVICT:-1}" \
    QEMU_STORE="$WORK/$part.img" QEMU_STORE_WRITES=4 QEMU_NET=lab LAB_LAN_PORT=$((LAN_PORT + n)) LAB_WAN_PORT=$((WAN_PORT + n)) \
    scripts/qemu-run.sh "$WORK/leatos.elf" </dev/null >"$WORK/$part.log" 2>&1 &
  PIDS+=($!)
  python3 -I scripts/lab/mgmt-peer.py $((LAN_PORT + n)) "$WORK/$part.log" "$HASH2" "$part" >"$WORK/$part.out" 2>&1 &
  CHECKS+=($!)
  n=$((n + 2))
done
FAILED=0 n=0
for part in $PARTS; do
  wait "${CHECKS[$n]}" || FAILED=1
  cat "$WORK/$part.out"
  n=$((n + 1))
done
if [[ "$FAILED" == 0 ]]; then echo "MGMT TEST ($ARCH): PASS"; else echo "MGMT TEST ($ARCH): FAIL"; exit 1; fi
