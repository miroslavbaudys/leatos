#!/usr/bin/env bash
# DNS on several networks, seen from the wire (scripts/lab/dns-net-peer.py: hosts on the LAN port,
# untagged and on VLAN 20): an answer goes to the network its question came from, from the address
# asked (a route through one network around another's subnet; IPv6 unique local, link-local); each
# network gets its own names although the config's first network has no port here; names in
# `dns.domain` when every network has a domain of its own; what a DHCP client may not call itself;
# mDNS from one network to another (reflector, DNS): right networks, no name of the zone taken
# over, a saved config forgets nothing.
#
#   scripts/dns-net-test.sh
#   LEATOS_ARCH=x86_64 scripts/dns-net-test.sh
#   DNS_NET_VERBOSE=1 ...                      # print the console
#
# Controls: inside (a host behind the route, an honest client's IPv6 name, the name asked on the
# network that may not see it); kernels before 2026-12-29 fail most of them.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: lan2 must be missing, lan1 is not used
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
T=40; [[ "$ARCH" == x86_64 ]] && T=120
LAN_PORT="${LAB_LAN_PORT:-12403}"
WAN_PORT="${LAB_WAN_PORT:-12405}"
WORK="$(mktemp -d -t leatos-dns-net.XXXXXX)"
IMG="$WORK/store.img"; LOG="$WORK/console.log"; FIFO="$WORK/stdin"; QPID=
cleanup() {
  exec 3>&- 2>/dev/null || true
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  if [[ "${DNS_NET_VERBOSE:-0}" == 1 ]]; then tr -d '\r' <"$LOG" | sed 's/^/  | /'; fi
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

[dns]
domain = "home.arpa"

[[network]]
name = "gone"
ports = ["lan2"]
ipv4 = "10.9.0.1/24"
domain = "gone.home.arpa"

[[network]]
name = "lan"
ipv4 = "192.168.1.1/24"
domain = "lan.home.arpa"
[[network.dhcp.static]]
mac = "02:00:00:00:00:99"
ip = "192.168.1.20"
hostname = "printer"

[[network]]
name = "iot"
vlan = 20
ipv4 = "10.20.0.1/24"
domain = "iot.home.arpa"

[[route]]
name = "lab"
dst = "10.0.0.0/8"
via = "192.168.1.2"

[[mdns.reflect]]
name = "lamps"
from = "iot"
to = ["lan"]
services = ["_hap._tcp"]

[[mdns.proxy]]
name = "lamps-dns"
from = "iot"
to = ["lan"]
services = ["_hap._tcp"]

[[dns.host]]
name = "camera.iot.home.arpa"
ip = "10.20.0.9"
networks = ["iot"]

[[dns.host]]
name = "desk.lan.home.arpa"
ip = "192.168.1.30"
networks = ["lan"]

[[dns.host]]
name = "nas"
ip = "192.168.1.10"
CFG
"$CARGO_OUT"/release/leatstore create "$IMG" --mib 32 >/dev/null
"$CARGO_OUT"/release/leatstore put "$IMG" config "$WORK/config.toml" >/dev/null
mkfifo "$FIFO"
QEMU_APPEND="ntp= wan6_ip=2001:db8:1::2/64 wan6_gw=2001:db8:1::1 lan6_prefix=2001:db8:100::/56" \
  QEMU_STORE="$IMG" QEMU_NET=lab LAB_LAN_PORT="$LAN_PORT" LAB_WAN_PORT="$WAN_PORT" \
  scripts/qemu-run.sh "$WORK/leatos.elf" <"$FIFO" >"$LOG" 2>&1 &
QPID=$!
exec 3>"$FIFO"
for _ in $(seq $((T * 5))); do grep -aq "serial console ready" "$LOG" && break; sleep 0.2; done
rc=0
python3 -I scripts/lab/dns-net-peer.py "$LAN_PORT" "$FIFO" "$LOG" || rc=$?
if [[ "$rc" -gt 1 ]]; then echo "DNSNET TEST ($ARCH): INVALID"; exit 1; fi
if grep -aq 'PANIC\|panicked' "$LOG"; then echo "  [FAIL] the router crashed"; rc=1; fi
if [[ "$rc" == 0 ]]; then echo "DNSNET TEST ($ARCH): PASS"; else echo "DNSNET TEST ($ARCH): FAIL"; exit 1; fi
