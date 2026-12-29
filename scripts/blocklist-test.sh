#!/usr/bin/env bash
# Blocklist downloads from servers that misbehave, and what the config changes about them: DNS and
# HTTPS on this computer (scripts/lab/blocklist-peer.py), about a minute; one router per part, at
# the same time:
#
#   interim    a flood of 1xx heads in one record: refused, no crash
#   wan        the WAN's address changes during a download: it starts again at once
#   addresses  the first of two addresses is dead: the second serves the list
#   keep       200 with a web page or a compressed body: refused, the names stay
#   settings   the right dns.tls_ca after a wrong one, a shorter refresh_hours, an allow entry while
#              a list downloads: at once
#   clock      an expired certificate taken before the time was known: fetched again after NTP
#              (aarch64: no RTC there; UDP port 123 of this computer for a minute, so only one
#              of these at a time)
#
#   scripts/blocklist-test.sh
#   LEATOS_ARCH=x86_64 scripts/blocklist-test.sh   # also QEMU_SMP=4, QEMU_NIC=igb
#   BLOCKLIST_TEST_PARTS="keep wan"                # only these
#   BLOCKLIST_TEST_VERBOSE=1                       # print the console logs
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64) ALL=" clock" ;; x86_64) ALL="" ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
PORT="${STORE_TEST_PORT:-18081}" # + 20000: three per part (test-matrix.sh: below the next lane)
WORK="$(mktemp -d -t leatos-blocklist.XXXXXX)"
PARTS="${BLOCKLIST_TEST_PARTS:-interim wan addresses keep settings$ALL}" PIDS=()
cleanup() {
  local p
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${BLOCKLIST_TEST_VERBOSE:-0}" == 1 ]]; then
    for p in $PARTS; do tr -d '\r' <"$WORK/$p.log" | sed "s/^/  $p| /"; done
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

cargo build -p leatos-kernel --target "$ARCH-unknown-none" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$ARCH-unknown-none/debug/leatos" "$WORK/leatos.elf"
LEATSTORE="$CARGO_OUT/release/leatstore"
key() { openssl req "$@" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes 2>/dev/null; }
for ca in ca other; do key -x509 -keyout "$WORK/$ca.key" -out "$WORK/$ca.pem" -days 3650 -subj "/CN=$ca" -not_before 20200101000000Z; done
printf 'subjectAltName=DNS:lists.isp.example,DNS:two.isp.example,DNS:dead.isp.example\nbasicConstraints=CA:FALSE\n' >"$WORK/ext.cnf"
# Before the time is known, dates are checked at the issue time (not before the build): a certificate
# of now that ends in 25 s passes then, and no longer when NTP answers.
utc() { python3 -I -c 'import sys, time; print(time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + int(sys.argv[1]))))' "$1"; }
for c in srv expired; do
  dates="-days 30"; [[ "$c" == srv ]] || dates="-not_before $(utc 0) -not_after $(utc 25)"
  key -keyout "$WORK/$c.key" -out "$WORK/$c.csr" -subj "/CN=lists"
  # shellcheck disable=SC2086
  openssl x509 -req -in "$WORK/$c.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial $dates \
    -extfile "$WORK/ext.cnf" -out "$WORK/$c.pem" 2>/dev/null
done
CHECKS=() n=0
for part in $PARTS; do
  P=$((PORT + 20000 + n * 3))
  python3 -I scripts/lab/blocklist-peer.py "$part" "$WORK" 0 $((P + 1)) $((P + 2)) >"$WORK/$part.toml"
  "$LEATSTORE" create "$WORK/$part.img" --mib 32 >/dev/null
  "$LEATSTORE" put "$WORK/$part.img" config "$WORK/$part.toml" >/dev/null
  : >"$WORK/$part.log"
  python3 -I scripts/lab/blocklist-peer.py "$part" "$WORK" "$P" $((P + 1)) $((P + 2)) >"$WORK/$part.out" 2>&1 &
  CHECKS+=($!)
  for _ in $(seq 50); do [[ -e "$WORK/$part.ready" ]] && break; sleep 0.1; done
  QEMU_APPEND="mgmt_pass=test" QEMU_STORE="$WORK/$part.img" QEMU_NET=user \
    QEMU_LAN_USER="net=192.168.1.0/24,host=192.168.1.2,hostfwd=tcp:127.0.0.1:$P-192.168.1.1:80" \
    scripts/qemu-run.sh "$WORK/leatos.elf" </dev/null >"$WORK/$part.log" 2>&1 &
  PIDS+=($!)
  n=$((n + 1))
done
FAILED=0 n=0
for part in $PARTS; do
  rc=0; wait "${CHECKS[$n]}" || rc=$?
  cat "$WORK/$part.out"
  if [[ "$rc" != 0 ]]; then FAILED=1; fi
  n=$((n + 1))
done
if [[ "$FAILED" == 0 ]]; then echo "BLOCKLIST TEST ($ARCH): PASS"; else echo "BLOCKLIST TEST ($ARCH): FAIL"; exit 1; fi
