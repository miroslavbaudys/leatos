#!/usr/bin/env bash
# DNS over TLS against servers that misbehave: raw frames on the router's WAN
# (scripts/lab/dot-peer.py), about a minute; one router per part, at the same time:
#
#   dead     the path loses an open connection: the question is still answered
#   slow     a server that acknowledges but does not answer for 6 s: the
#            connection is kept
#   mute     a server that closes after the handshake without an answer: it counts
#            as failing and is not dialled for every question
#   poison   a server that closes at one question only: the others are answered
#   full     a server that no longer reads: the connection is given up
#   noipv6   an IPv6 server, a WAN with an IPv6 router but
#            only a link-local address: not dialled
#   address  the WAN's IPv6 address changes: new connection, no old backoff
#   ca       the right dns.tls_ca after a wrong one works at once; a second server
#            at the same address is not saved
#   clock    x86_64: an RTC two days late, held as the time, and a certificate
#            of today: DNS works
#
#   scripts/dot-test.sh
#   LEATOS_ARCH=x86_64 scripts/dot-test.sh  # also QEMU_SMP=4, QEMU_NIC=igb
#   DOT_TEST_PARTS="dead mute"              # only these
#   DOT_TEST_CA=0                           # negative control: the servers' CA is not
#                                           # trusted, every part but ca must fail
#   DOT_TEST_VERBOSE=1                      # print the console logs
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64) ALL="" ;; x86_64) ALL=" clock" ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
LAN_PORT="${LAB_LAN_PORT:-10210}" WAN_PORT="${LAB_WAN_PORT:-10230}" # two per part from each, up to 18
WORK="$(mktemp -d -t leatos-dot.XXXXXX)"
PARTS="${DOT_TEST_PARTS:-dead slow mute poison full noipv6 address ca$ALL}" PIDS=()
cleanup() {
  local p
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${DOT_TEST_VERBOSE:-0}" == 1 ]]; then
    for p in $PARTS; do tr -d '\r' <"$WORK/$p.log" | sed "s/^/  $p| /"; done
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

cargo build -p leatos-kernel --target "$TARGET" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$TARGET/debug/leatos" "$WORK/leatos.elf"
LEATSTORE="$CARGO_OUT/release/leatstore"
for ca in ca other; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$WORK/$ca.key" -out "$WORK/$ca.pem" -days 30 \
    -subj "/CN=$ca" 2>/dev/null
done
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$WORK/srv.key" -out "$WORK/srv.csr" -subj "/CN=dns" 2>/dev/null
printf 'subjectAltName=DNS:dns.test\nbasicConstraints=CA:FALSE\n' >"$WORK/ext.cnf"
openssl x509 -req -in "$WORK/srv.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 30 \
  -extfile "$WORK/ext.cnf" -out "$WORK/srv.pem" 2>/dev/null
CHECKS=() n=0
for part in $PARTS; do
  ups='"192.0.2.53#dns.test"' args="" extra="" ca=ca
  case "$part" in
    noipv6) ups='"2001:db8:53::53#dns.test", "192.0.2.53#dns.test"' ;;
    address) ups='"2001:db8:53::53#dns.test"' args="wan6_ip=2001:db8:1::2/64 wan6_gw=2001:db8:1::1" ;;
    ca) ca=other ;;
    clock) extra="-rtc base=$(date -u -r $(($(date +%s) - 172800)) +%FT%T)" ;;
  esac
  [[ "${DOT_TEST_CA:-1}" == 1 ]] || ca=other
  {
    printf 'version = 2\n\n[wan]\nmode = "static"\n[wan.static]\nipv4 = "192.0.2.2/24"\ngateway = "192.0.2.1"\n'
    printf '\n[[network]]\nname = "lan"\nipv4 = "192.168.1.1/24"\n\n[dns]\ntls = true\nupstreams = [%s]\n' "$ups"
    printf 'tls_ca = """\n%s\n"""\n' "$(cat "$WORK/$ca.pem")"
  } >"$WORK/$part.toml"
  "$LEATSTORE" create "$WORK/$part.img" --mib 32 >/dev/null
  "$LEATSTORE" put "$WORK/$part.img" config "$WORK/$part.toml" >/dev/null
  if [[ "$part" == clock ]]; then
    # No networks, no prefix, then the RTC's mark: an hour before the RTC (holdover-test.sh).
    perl -e 'print pack("CCCq>C", 0, 0, 1, time - 172800 - 3600, 2)' >"$WORK/leases.bin"
    "$LEATSTORE" put "$WORK/$part.img" leases "$WORK/leases.bin" --raw --version 3 >/dev/null
  fi
  mkfifo "$WORK/$part.in"
  : >"$WORK/$part.log"
  # Read-write, so neither side waits for the other to open it.
  QEMU_APPEND="ntp= $args" QEMU_EXTRA="$extra" QEMU_STORE="$WORK/$part.img" QEMU_NET=lab LAB_LAN_PORT=$((LAN_PORT + n)) \
    LAB_WAN_PORT=$((WAN_PORT + n)) scripts/qemu-run.sh "$WORK/leatos.elf" <>"$WORK/$part.in" >"$WORK/$part.log" 2>&1 &
  PIDS+=($!)
  python3 -I scripts/lab/dot-peer.py $((WAN_PORT + n)) $((LAN_PORT + n)) "$WORK" "$part" >"$WORK/$part.out" 2>&1 &
  CHECKS+=($!)
  n=$((n + 2))
done
FAILED=0 n=0
for part in $PARTS; do
  wait "${CHECKS[$n]}" || FAILED=1
  cat "$WORK/$part.out"
  n=$((n + 1))
done
if [[ "$FAILED" == 0 ]]; then echo "DOT TEST ($ARCH): PASS"; else echo "DOT TEST ($ARCH): FAIL"; exit 1; fi
