#!/usr/bin/env bash
# Peers that misbehave towards the router's own services: a DNS client that
# does not read its answer, failed handshakes on port 53, many truncated
# upstream answers, dns.tls switched on during a plain TCP query, a PPPoE
# server with a huge LCP request; and a trial config the kernel cannot read.
# A small router per case, scripts/lab/net-cases.py says what each checks.
#
#   scripts/net-case-test.sh                   # LEATOS_ARCH=x86_64 too
#   NET_CASES="pppoe_options"  # only these
#   SMALL_LAB_JOBS=N        # N routers at a time
#   NET_CASE_KEEP=dir       # keep images and console logs there
# Control: the kernel before 2026-12-30 fails every case but good_trial.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C LEATOS_ARCH="${LEATOS_ARCH:-aarch64}"
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
WORK="${NET_CASE_KEEP:-$(mktemp -d -t leatos-net-case.XXXXXX)}"
mkdir -p "$WORK"
cleanup() { [[ -n "${NET_CASE_KEEP:-}" ]] || rm -rf "$WORK"; }
trap cleanup EXIT
cargo build -p leatos-kernel --target "$LEATOS_ARCH-unknown-none" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$LEATOS_ARCH-unknown-none/debug/leatos" "$WORK/leatos.elf"
# shellcheck disable=SC2086 # a list of cases
if PYTHONDONTWRITEBYTECODE=1 python3 scripts/lab/net-cases.py "$WORK/leatos.elf" "$CARGO_OUT/release/leatstore" "$WORK" \
  "${LAB_LAN_PORT:-10610}" "${LAB_WAN_PORT:-10650}" ${NET_CASES:-}; then
  echo "NETCASE TEST ($LEATOS_ARCH): PASS"
else
  echo "NETCASE TEST ($LEATOS_ARCH): FAIL"; exit 1
fi
