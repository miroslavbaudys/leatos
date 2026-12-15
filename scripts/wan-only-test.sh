#!/usr/bin/env bash
# A router with one NIC, its WAN, as on a VPS (WireGuard gateway) or a
# board with one port: no network, so no DHCP server, but NTP, DNS for the
# WireGuard peers and live config changes must work. The lab ISP VM is the
# peer and checks (lab/isp/usr/sbin/lab-wanonly), all through the tunnel:
#   - ping to 10.99.0.1, the web interface there
#   - SNTP synced (server by name, so the router's own DNS works)
#   - a peer's DNS: an outside name, router.home.arpa
#   - the router starts a session to a peer known by name, wanted before the
#     clock was set (the ISP's NTP server starts once the name resolved)
#   - live: a new tunnel address, then a zone without dns
#
#   scripts/wan-only-test.sh        (also LEATOS_ARCH=x86_64, QEMU_ACCEL=tcg,
#                                    QEMU_SMP=4, QEMU_NIC=igb)
#   LAB_VERBOSE=1 prints the consoles, LAB_KEEP_LOGS=1 keeps them
# Negative controls, each failing only the checks named:
#   WAN_ONLY_CONTROL=ntp    no NTP servers: "ntp" and "handshake"
#   WAN_ONLY_CONTROL=dns    the peer's zone refuses dns: "dns", "live: no dns"
#   WAN_ONLY_CONTROL=live   the posted configs are the running one: "live",
#                           "firewall"
#   WAN_ONLY_KERNEL=ELF     another kernel (one from before 2026-12-15 fails
#                           everything but the WAN address and the ping)
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
export LC_ALL=C
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
CONTROL="${WAN_ONLY_CONTROL:-}"
case "$CONTROL" in "" | ntp | dns | live) ;; *) echo "WAN_ONLY_CONTROL must be ntp, dns or live" >&2; exit 2 ;; esac
WAN_PORT="${LAB_WAN_PORT:-10045}"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/leatos-wanonly.XXXXXX")
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${LAB_KEEP_LOGS:-0}" == "1" ]]; then echo "logs: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

source scripts/lab/common.sh
lab_cpu_flags

echo "== build"
KERNEL="${WAN_ONLY_KERNEL:-}"
if [[ -z "$KERNEL" ]]; then
  cargo build -q -p leatos-kernel --target "$ARCH-unknown-none"
  KERNEL="$CARGO_OUT/$ARCH-unknown-none/debug/leatos"
fi
cp "$KERNEL" "$WORK/leatos.elf"
cargo build -q -p leatstore --release
ALPINE_DIR=$(scripts/lab/fetch-alpine.sh modloop | tail -1)
ISP_INITRD=$(scripts/lab/build-initrd.sh isp | tail -1)

wgkey() { "$CARGO_OUT"/release/leatstore wg-key; }
priv() { sed -n 's/^private_key = "\(.*\)"/\1/p' <<<"$1"; }
pub() { sed -n 's/^# public key: //p' <<<"$1"; }
ROUTER=$(wgkey); ISP=$(wgkey); ISP2=$(wgkey)
toml() { # tunnel-address zone
  cat <<CFG
version = 2

[time]
ntp_servers = [$([[ "$CONTROL" == ntp ]] || echo '"ntp.isp.example"')]

[wireguard]
private_key = "$(priv "$ROUTER")"
address = "$1/24"
zone = "$2"

[[wireguard.peer]]
name = "phone"
public_key = "$(pub "$ISP")"
allowed_ips = ["10.99.0.2/32"]

[[wireguard.peer]]
name = "named"
public_key = "$(pub "$ISP2")"
allowed_ips = ["10.99.0.4/32"]
endpoint = "wg2.isp.example:51821"

[[zone]]
name = "closed"
input = "drop"
allow = ["ping", "mgmt"]
forward_to = []
CFG
}
zone=lan; [[ "$CONTROL" == dns ]] && zone=closed
toml 10.99.0.1 "$zone" >"$WORK/config.toml"
mkdir -p "$WORK/isp/etc/wg" "$WORK/isp/etc/wanonly"
if [[ "$CONTROL" == live ]]; then
  cp "$WORK/config.toml" "$WORK/isp/etc/wanonly/moved.toml"
  cp "$WORK/config.toml" "$WORK/isp/etc/wanonly/closed.toml"
else
  toml 10.99.0.3 "$zone" >"$WORK/isp/etc/wanonly/moved.toml"
  toml 10.99.0.3 closed >"$WORK/isp/etc/wanonly/closed.toml"
fi
priv "$ISP" >"$WORK/isp/etc/wg/isp.key"
priv "$ISP2" >"$WORK/isp/etc/wg/isp2.key"
pub "$ROUTER" >"$WORK/isp/etc/wg/router.pub"
( cd "$WORK/isp" && find etc | cpio -o -H newc 2>/dev/null | gzip -9 ) >"$WORK/isp.cpio.gz"
cat "$ISP_INITRD" "$WORK/isp.cpio.gz" >"$WORK/isp-initrd.img"
ISP_INITRD="$WORK/isp-initrd.img"
"$CARGO_OUT"/release/leatstore create "$WORK/store.img" --mib 32 >/dev/null
"$CARGO_OUT"/release/leatstore put "$WORK/store.img" config "$WORK/config.toml" >/dev/null

echo "== start the ISP (the router's peer)"
: >"$WORK/isp.log"
ISP_WG=1 start_isp "$WAN_PORT" "$WORK/isp.log" || exit 1
echo "== start leatos with one NIC${CONTROL:+ (control: $CONTROL)}"
QEMU_STORE="$WORK/store.img" QEMU_NET=wan LAB_WAN_PORT="$WAN_PORT" QEMU_ACCEL="$QEMU_ACCEL" \
  QEMU_APPEND="mgmt_pass=lab-pass ${QEMU_APPEND:-}" scripts/qemu-run.sh "$WORK/leatos.elf" >"$WORK/router.log" 2>&1 </dev/null &
PIDS+=($!)
done=1
wait_for "$WORK/isp.log" "LAB DONE" 420 || { echo "the checks did not finish"; done=0; }

if [[ "${LAB_VERBOSE:-0}" == "1" ]]; then
  for f in router isp; do echo "== $f"; tr -d '\r' <"$WORK/$f.log" | sed "s/^/  ${f:0:1}| /"; done
fi
echo "== results"
fails=0
# Proof of the condition: one port, no network.
if tr -d '\r' <"$WORK/router.log" | grep -aq "network lan left out: no port lan0"; then
  echo "  LAB PASS: wan only: the router has no LAN port"
else
  echo "  LAB FAIL: wan only: INVALID, the router did not say lan0 is missing"; fails=1
fi
if tr -d '\r' <"$WORK/router.log" | grep -aq "KERNEL PANIC"; then echo "  LAB FAIL: wan only: the router panicked"; fails=1; fi
tr -d '\r' <"$WORK/isp.log" | grep -a "LAB \(PASS\|FAIL\)" | sed 's/^/  /' || true
if [[ $fails == 0 && $done == 1 ]] && tr -d '\r' <"$WORK/isp.log" | grep -aq "LAB DONE fails=0"; then
  echo "WANONLY TEST ($ARCH): PASS"
else
  echo "WANONLY TEST ($ARCH): FAIL"
  exit 1
fi
